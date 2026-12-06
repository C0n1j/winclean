#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleanup;
mod state;

use cleanup::Review;
use eframe::egui;
use state::{GuiState, Msg};
use std::{sync::mpsc, thread};
use winclean_core::{format_bytes, Category};
use winclean_platform_win::{list_fixed_drives, query_drive_space};

#[derive(Default)]
struct App {
    state: GuiState,
    review: Option<Review>,
    worker: Option<mpsc::Receiver<Msg>>,
    drives: Vec<String>,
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
            .filter_map(|root| {
                query_drive_space(&root)
                    .map(|space| format!("{root} {} free", format_bytes(space.free_bytes)))
            })
            .collect();
    }

    fn confirmation(&mut self, ctx: &egui::Context) {
        let Some(review) = self.review.as_ref() else {
            return;
        };
        let response = egui::Modal::new(egui::Id::unique("confirm-cleanup")).show(ctx, |ui| {
            ui.heading("Confirm cache cleanup");
            let bytes = review
                .0
                .iter()
                .fold(0u64, |sum, action| sum.saturating_add(action.total_bytes));
            ui.label(format!(
                "Estimated recoverable space: {}",
                format_bytes(bytes)
            ));
            ui.label("This permanently deletes cache data in the paths shown below.");
            egui::ScrollArea::vertical()
                .max_height(280.0)
                .show(ui, |ui| {
                    for action in &review.0 {
                        ui.strong(format!("{} ({})", action.rule_name, action.risk));
                        for target in &action.targets {
                            ui.label(target.path.display().to_string());
                        }
                    }
                });
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    Some(false)
                } else if ui.button("Delete selected caches").clicked() {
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
            self.state.status = "Cleaning reviewed caches…".into();
            self.state.log.clear();
            self.start_worker(ctx, move |emit| cleanup::clean(actions, emit));
        }
    }

    fn controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Scan caches").clicked() {
                self.state.scanning = true;
                self.state.needs_rescan = true;
                self.state.status = "Scanning caches…".into();
                self.start_worker(ui.ctx(), |emit| {
                    emit(Msg::ScanDone(cleanup::scan_default()))
                });
            }
            let filter = &mut self.state.category_filter;
            egui::ComboBox::from_id_salt("category")
                .selected_text(
                    filter
                        .as_ref()
                        .map_or_else(|| "All categories".into(), ToString::to_string),
                )
                .show_ui(ui, |ui| {
                    ui.selectable_value(filter, None, "All categories");
                    for category in [
                        Category::Temp,
                        Category::Updaters,
                        Category::Gpu,
                        Category::Dev,
                    ] {
                        let label = category.to_string();
                        ui.selectable_value(filter, Some(category), label);
                    }
                });
            if ui.button("Select visible").clicked() {
                self.state.select_all_visible();
            }
            if ui.button("Clear selection").clicked() {
                self.state.select_none();
            }
        });
        let estimated = self.state.selected_bytes();
        if ui
            .add_enabled(
                !self.state.needs_rescan && estimated > 0,
                egui::Button::new(format!("Review cleanup · {}", format_bytes(estimated))),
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
                    self.state.cleaning = false;
                    break;
                }
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("winclean · Cache analyzer");
            ui.label(self.drives.join("    "));
            ui.add_enabled_ui(self.worker.is_none() && self.review.is_none(), |ui| {
                self.controls(ui)
            });
            ui.label(&self.state.status);
            if self.worker.is_some() {
                ui.spinner();
            }
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                for action in &self.state.actions {
                    if !self.state.is_visible(action) {
                        continue;
                    }
                    let mut selected = self.state.selected.contains(&action.rule_id);
                    let label = format!(
                        "{} · {} · {} · {}",
                        action.rule_name,
                        action.category,
                        action.risk,
                        format_bytes(action.total_bytes)
                    );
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
                    if action.is_blocked() {
                        ui.label(format!("Close: {}", action.running_blockers.join(", ")));
                    }
                    if action.mode == winclean_core::CleanMode::CommandOnly {
                        ui.label("Analysis only: this cache requires an external tool.");
                    }
                }
                if !self.state.log.is_empty() {
                    ui.separator();
                    ui.heading("Cleanup results");
                    for line in &self.state.log {
                        ui.label(line);
                    }
                }
            });
        });
        self.confirmation(ui.ctx());
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([740.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "winclean",
        options,
        Box::new(|_| {
            let mut app = App::default();
            app.refresh_drives();
            app.state.status = "Scan caches to get started.".into();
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
