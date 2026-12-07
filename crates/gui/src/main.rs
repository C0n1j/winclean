#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleanup;
mod locale;
mod state;

use cleanup::Review;
use eframe::egui;
use locale::Locale;
use state::{GuiState, Msg, Status};
use std::{sync::mpsc, thread};
use winclean_core::{Category, CleanMode};
use winclean_platform_win::{list_fixed_drives, query_drive_space};

#[derive(Default)]
struct App {
    state: GuiState,
    review: Option<Review>,
    worker: Option<mpsc::Receiver<Msg>>,
    drives: Vec<(String, u64)>,
    locale: Locale,
}

impl App {
    fn start_worker(
        &mut self,
        ctx: &egui::Context,
        job: impl FnOnce(&dyn Fn(Msg)) + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        let notify = ctx.clone();
        self.worker = Some(receiver);
        // Dropping the sender also wakes the UI if the worker aborts before sending completion.
        let result = thread::Builder::new().spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                job(&|msg| {
                    let _ = sender.send(msg);
                    notify.request_repaint();
                })
            }));
            drop(sender);
            notify.request_repaint();
        });
        if let Err(error) = result {
            self.worker = None;
            self.state.apply(Msg::ScanDone(Err(error.to_string())));
            self.state.cleaning = false;
        }
    }

    fn refresh_drives(&mut self) {
        self.drives = list_fixed_drives()
            .into_iter()
            .filter_map(|root| query_drive_space(&root).map(|space| (root, space.free_bytes)))
            .collect();
    }

    fn confirmation(&mut self, ctx: &egui::Context) {
        let Some(review) = self.review.as_ref() else {
            return;
        };
        let l = self.locale;
        let response = egui::Modal::new(egui::Id::unique("confirm-cleanup")).show(ctx, |ui| {
            ui.set_max_width(580.0);
            ui.heading(l.text("Confirm cache cleanup", "Confirmar limpieza de cachés"));
            let bytes = review
                .0
                .iter()
                .fold(0u64, |sum, action| sum.saturating_add(action.total_bytes));
            ui.label(format!(
                "{} {}",
                l.text(
                    "Estimated recoverable space:",
                    "Espacio recuperable estimado:"
                ),
                l.bytes(bytes)
            ));
            ui.strong(l.text(
                "This permanently deletes cache data in the paths shown below.",
                "Se eliminarán permanentemente las cachés de las rutas que figuran abajo.",
            ));
            egui::ScrollArea::vertical()
                .max_height(280.0)
                .show(ui, |ui| {
                    for action in &review.0 {
                        ui.strong(format!(
                            "{} · {}",
                            l.rule(&action.rule_id, &action.rule_name),
                            l.risk(action.risk)
                        ));
                        for target in &action.targets {
                            ui.monospace(target.path.display().to_string());
                        }
                    }
                });
            ui.horizontal(|ui| {
                if ui.button(l.text("Cancel", "Cancelar")).clicked() {
                    Some(false)
                } else if ui
                    .button(l.text("Delete selected caches", "Eliminar cachés seleccionadas"))
                    .clicked()
                {
                    Some(true)
                } else {
                    None
                }
            })
            .inner
        });
        let decision = if response.should_close() {
            Some(false)
        } else {
            response.inner
        };
        if let Some(actions) = decision.and_then(|confirmed| self.review.take()?.finish(confirmed))
        {
            self.state.cleaning = true;
            self.state.status = Status::Cleaning;
            self.state.log.clear();
            self.start_worker(ctx, move |emit| cleanup::clean(actions, emit));
        }
    }

    fn controls(&mut self, ui: &mut egui::Ui) {
        let l = self.locale;
        ui.horizontal_wrapped(|ui| {
            let scan = egui::Button::new(
                egui::RichText::new(l.text("Scan caches", "Analizar cachés"))
                    .strong()
                    .color(ui.visuals().selection.stroke.color),
            )
            .fill(ui.visuals().selection.bg_fill);
            if ui.add(scan).clicked() {
                self.state.scanning = true;
                self.state.needs_rescan = true;
                self.state.status = Status::Scanning;
                self.start_worker(ui.ctx(), |emit| {
                    emit(Msg::ScanDone(cleanup::scan_default()))
                });
            }
            let filter = &mut self.state.category_filter;
            egui::ComboBox::from_id_salt("category")
                .selected_text(l.category(filter.as_ref()))
                .show_ui(ui, |ui| {
                    ui.selectable_value(filter, None, l.category(None));
                    for category in [
                        Category::Temp,
                        Category::Updaters,
                        Category::Gpu,
                        Category::Dev,
                    ] {
                        let label = l.category(Some(&category));
                        ui.selectable_value(filter, Some(category), label);
                    }
                });
            if ui
                .button(l.text("Select visible", "Seleccionar visibles"))
                .clicked()
            {
                self.state.select_all_visible();
            }
            if ui
                .button(l.text("Clear selection", "Quitar selección"))
                .clicked()
            {
                self.state.select_none();
            }
        });
        let estimated = self.state.selected_bytes();
        if ui
            .add_enabled(
                !self.state.needs_rescan && estimated > 0,
                egui::Button::new(l.text("Review cleanup…", "Revisar limpieza…")),
            )
            .clicked()
        {
            self.review = Some(Review(self.state.selected_actions()));
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, _: &egui::Context, _: &mut eframe::Frame) {
        let Some(receiver) = self.worker.as_ref() else {
            return;
        };
        loop {
            match receiver.try_recv() {
                Ok(msg) => {
                    let done = !matches!(msg, Msg::CleanLog(_));
                    self.state.apply(msg);
                    if done {
                        self.worker = None;
                        self.refresh_drives();
                        break;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.worker = None;
                    self.state.apply(Msg::ScanDone(Err(
                        "background operation ended unexpectedly".into(),
                    )));
                    self.state.status = Status::Interrupted;
                    self.state.cleaning = false;
                    break;
                }
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(ui.style()).inner_margin(18))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(10.0, 9.0);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("winclean").size(30.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.selectable_value(&mut self.locale, Locale::Spanish, "Español");
                        ui.selectable_value(&mut self.locale, Locale::English, "English");
                    });
                });
                let l = self.locale;
                ui.label(l.text("Windows cache analyzer", "Analizador de cachés de Windows"));
                let visible = self
                    .state
                    .actions
                    .iter()
                    .filter(|a| self.state.is_visible(a))
                    .count();
                ui.columns(2, |cols| {
                    metric(
                        &mut cols[0],
                        l.text("Selected · estimated space", "Selección · espacio estimado"),
                        &l.bytes(self.state.selected_bytes()),
                    );
                    metric(
                        &mut cols[1],
                        l.text("Visible cache groups", "Grupos de caché visibles"),
                        &visible.to_string(),
                    );
                });
                if !self.drives.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(l.text("Free space:", "Espacio libre:"));
                        for (root, free) in &self.drives {
                            ui.label(format!("{root}  {}", l.bytes(*free)));
                        }
                    });
                }
                ui.separator();
                ui.add_enabled_ui(self.worker.is_none() && self.review.is_none(), |ui| {
                    self.controls(ui)
                });
                ui.horizontal_wrapped(|ui| {
                    if self.worker.is_some() {
                        ui.spinner();
                    }
                    ui.label(self.state.status.label(l));
                });
                ui.separator();
                ui.heading(l.text("Cache groups", "Grupos de caché"));
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if visible == 0 && !self.state.actions.is_empty() {
                        ui.weak(l.text(
                            "No results in this category.",
                            "No hay resultados en esta categoría.",
                        ));
                    }
                    for action in &self.state.actions {
                        if !self.state.is_visible(action) {
                            continue;
                        }
                        let mut selected = self.state.selected.contains(&action.rule_id);
                        card(ui).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                let label =
                                    egui::RichText::new(l.rule(&action.rule_id, &action.rule_name))
                                        .strong();
                                if ui
                                    .add_enabled(
                                        GuiState::can_select(action)
                                            && self.worker.is_none()
                                            && self.review.is_none(),
                                        egui::Checkbox::new(&mut selected, label),
                                    )
                                    .changed()
                                {
                                    if selected {
                                        self.state.selected.insert(action.rule_id.clone());
                                    } else {
                                        self.state.selected.remove(&action.rule_id);
                                    }
                                }
                                ui.strong(l.bytes(action.total_bytes));
                            });
                            ui.weak(format!(
                                "{} · {}",
                                l.category(Some(&action.category)),
                                l.risk(action.risk)
                            ));
                            if action.is_blocked() {
                                ui.label(format!(
                                    "{} {}",
                                    l.text("Close:", "Cierra:"),
                                    action.running_blockers.join(", ")
                                ));
                            }
                            if action.mode == CleanMode::CommandOnly {
                                ui.label(l.text(
                                    "Scan only: requires an external tool.",
                                    "Solo análisis: requiere una herramienta externa.",
                                ));
                            }
                        });
                    }
                    if !self.state.log.is_empty() {
                        ui.separator();
                        ui.heading(l.text("Cleanup results", "Resultados de la limpieza"));
                        for line in &self.state.log {
                            ui.label(line.label(l));
                        }
                    }
                });
            });
        self.confirmation(ui.ctx());
    }
}

fn card(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::new()
        .inner_margin(12)
        .corner_radius(10)
        .fill(ui.visuals().faint_bg_color)
}

fn metric(ui: &mut egui::Ui, label: &str, value: &str) {
    card(ui).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.weak(label);
        ui.label(egui::RichText::new(value).size(24.0).strong());
    });
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([850.0, 640.0])
            .with_min_inner_size([580.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "winclean",
        options,
        Box::new(|_| {
            let mut app = App::default();
            app.refresh_drives();
            Ok(Box::new(app))
        }),
    )
}

#[cfg(test)]
#[test]
fn escape_dismisses_nonempty_review_without_starting_worker() {
    let ctx = egui::Context::default();
    let mut app = App {
        review: Some(Review(vec![winclean_core::PlannedAction {
            rule_id: "fixture-not-in-catalog".into(),
            rule_name: "Fixture".into(),
            category: Category::Temp,
            risk: winclean_core::RiskLevel::Safe,
            mode: winclean_core::CleanMode::ClearContents,
            command: None,
            protected_paths: vec![],
            targets: vec![],
            total_bytes: 0,
            running_blockers: vec![],
        }])),
        ..Default::default()
    };
    ctx.run_ui(Default::default(), |ui| app.confirmation(ui.ctx()))
        .textures_delta
        .clear();
    assert!(app.review.is_some());
    ctx.run_ui(
        egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ui| app.confirmation(ui.ctx()),
    )
    .textures_delta
    .clear();
    assert!(app.review.is_none());
    assert!(app.worker.is_none());
    assert!(!app.state.cleaning);
}
