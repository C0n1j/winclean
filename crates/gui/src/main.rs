#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleanup;
mod icon;
mod locale;
mod state;

use cleanup::Review;
use eframe::egui;
use locale::Locale;
use state::{AppSortOrder, GuiState, Msg, Status, Tab};
use std::{sync::mpsc, thread};
use winclean_core::{Category, CleanMode, Confidence, InstalledApp, LeftoverItem};
use winclean_platform_win::apps::{
    launch_official_uninstaller, list_installed_apps, scan_app_leftovers,
};
use winclean_platform_win::quarantine::{
    default_quarantine_root, list_quarantines, purge_quarantine, quarantine_leftovers,
    restore_quarantine,
};
use winclean_platform_win::{list_fixed_drives, query_drive_space, WindowsSystemProbe};

#[derive(Default)]
struct App {
    state: GuiState,
    review: Option<Review>,
    pending_uninstall: Option<InstalledApp>,
    pending_quarantine: Option<(String, Vec<LeftoverItem>)>,
    pending_purge: Option<String>,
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

    fn uninstall_confirmation(&mut self, ctx: &egui::Context) {
        let Some(app) = self.pending_uninstall.as_ref() else {
            return;
        };
        let l = self.locale;
        let response = egui::Modal::new(egui::Id::unique("confirm-uninstall")).show(ctx, |ui| {
            ui.set_max_width(540.0);
            ui.heading(l.text("Launch official uninstaller", "Ejecutar desinstalador oficial"));
            ui.strong(&app.display_name);
            if let Some(cmd) = app
                .quiet_uninstall_string
                .as_deref()
                .or(app.uninstall_string.as_deref())
            {
                ui.monospace(cmd);
            }
            ui.label(l.text(
                "After the official uninstaller finishes, winclean will scan for leftover files and registry keys.",
                "Al terminar el desinstalador oficial, winclean buscará archivos y claves del Registro residuales.",
            ));
            ui.horizontal(|ui| {
                if ui.button(l.text("Cancel", "Cancelar")).clicked() {
                    Some(false)
                } else if ui
                    .button(l.text("Launch uninstaller", "Iniciar desinstalador"))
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
        if let Some(confirmed) = decision {
            let chosen = self.pending_uninstall.take();
            if confirmed {
                if let Some(target_app) = chosen {
                    self.state.cleaning = true;
                    self.state.status = Status::Uninstalling(target_app.display_name.clone());
                    self.start_worker(ctx, move |emit| {
                        let code = launch_official_uninstaller(&target_app);
                        let leftovers = scan_app_leftovers(&target_app, &WindowsSystemProbe::new());
                        emit(Msg::UninstallDone {
                            app_id: target_app.id.clone(),
                            app_name: target_app.display_name,
                            exit_code: code,
                            leftovers,
                        });
                    });
                }
            }
        }
    }

    fn quarantine_confirmation(&mut self, ctx: &egui::Context) {
        let Some((app_name, items)) = self.pending_quarantine.as_ref() else {
            return;
        };
        let l = self.locale;
        let total: u64 = items.iter().fold(0, |s, i| s.saturating_add(i.size_bytes));
        let response = egui::Modal::new(egui::Id::unique("confirm-quarantine")).show(ctx, |ui| {
            ui.set_max_width(560.0);
            ui.heading(l.text("Move leftovers to quarantine", "Enviar restos a cuarentena"));
            ui.label(format!(
                "{app_name} · {} {} ({})",
                items.len(),
                l.text("items", "elementos"),
                l.bytes(total)
            ));
            ui.weak(format!(
                "{} {}",
                l.text("Destination:", "Destino:"),
                default_quarantine_root().display()
            ));
            egui::ScrollArea::vertical()
                .max_height(220.0)
                .show(ui, |ui| {
                    for it in items {
                        ui.monospace(&it.path_or_key);
                    }
                });
            ui.horizontal(|ui| {
                if ui.button(l.text("Cancel", "Cancelar")).clicked() {
                    Some(false)
                } else if ui
                    .button(l.text("Move to quarantine", "Enviar a cuarentena"))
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
        if let Some(confirmed) = decision {
            let pending = self.pending_quarantine.take();
            if confirmed {
                if let Some((name, list)) = pending {
                    self.state.cleaning = true;
                    self.state.status = Status::Cleaning;
                    self.start_worker(ctx, move |emit| {
                        let q_root = default_quarantine_root();
                        match quarantine_leftovers(
                            &name,
                            &list,
                            &q_root,
                            &WindowsSystemProbe::new(),
                        ) {
                            Ok(out) => emit(Msg::QuarantineSaved {
                                app_name: name,
                                bytes_moved: out.bytes_moved,
                                count: out.manifest.items.len(),
                                warnings: out.warnings,
                            }),
                            Err(err) => emit(Msg::ScanDone(Err(err))),
                        }
                    });
                }
            }
        }
    }

    fn purge_confirmation(&mut self, ctx: &egui::Context) {
        let Some(id) = self.pending_purge.as_ref() else {
            return;
        };
        let l = self.locale;
        let response = egui::Modal::new(egui::Id::unique("confirm-purge")).show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.heading(l.text("Purge quarantine bundle", "Vaciar paquete de cuarentena"));
            ui.strong(id);
            ui.label(l.text(
                "This permanently deletes the quarantined files and .reg backups.",
                "Esto eliminará permanentemente los archivos en cuarentena y sus copias .reg.",
            ));
            ui.horizontal(|ui| {
                if ui.button(l.text("Cancel", "Cancelar")).clicked() {
                    Some(false)
                } else if ui
                    .button(l.text("Delete permanently", "Eliminar permanentemente"))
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
        if let Some(confirmed) = decision {
            let target_id = self.pending_purge.take();
            if confirmed {
                if let Some(bundle_id) = target_id {
                    self.state.cleaning = true;
                    self.start_worker(ctx, move |emit| {
                        match purge_quarantine(&bundle_id, &default_quarantine_root()) {
                            Ok(bytes) => emit(Msg::QuarantinePurged {
                                id: bundle_id,
                                bytes,
                            }),
                            Err(err) => emit(Msg::ScanDone(Err(err))),
                        }
                    });
                }
            }
        }
    }

    fn quarantine_tab(&mut self, ui: &mut egui::Ui) {
        let l = self.locale;
        let busy = self.worker.is_some()
            || self.review.is_some()
            || self.pending_uninstall.is_some()
            || self.pending_quarantine.is_some()
            || self.pending_purge.is_some();

        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(l.text("Refresh quarantine", "Actualizar cuarentena"))
                    .clicked()
                {
                    self.state.scanning = true;
                    self.start_worker(ui.ctx(), |emit| {
                        let list = list_quarantines(&default_quarantine_root());
                        emit(Msg::QuarantinesLoaded(list));
                    });
                }
                ui.weak(default_quarantine_root().display().to_string());
            });
        });

        ui.horizontal_wrapped(|ui| {
            if self.worker.is_some() {
                ui.spinner();
            }
            ui.label(self.state.status.label(l));
        });
        for w in &self.state.quarantine_warnings {
            ui.weak(format!("⚠ {w}"));
        }
        ui.separator();

        let bundles = self.state.quarantines.clone();
        egui::ScrollArea::vertical()
            .id_salt("quarantine-scroll")
            .show(ui, |ui| {
                if bundles.is_empty() {
                    ui.weak(l.text("Quarantine is empty.", "La cuarentena está vacía."));
                }
                for b in bundles {
                    card(ui).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&b.app_name);
                            ui.label(format!(
                                "{} {} · {}",
                                b.active_count(),
                                l.text("active items", "elementos activos"),
                                l.bytes(b.total_bytes())
                            ));
                        });
                        ui.monospace(&b.id);
                        ui.add_enabled_ui(!busy, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if b.active_count() > 0
                                    && ui.button(l.text("Restore", "Restaurar")).clicked()
                                {
                                    let id = b.id.clone();
                                    self.state.cleaning = true;
                                    self.start_worker(
                                        ui.ctx(),
                                        move |emit| match restore_quarantine(
                                            &id,
                                            &default_quarantine_root(),
                                        ) {
                                            Ok(out) => emit(Msg::QuarantineRestored {
                                                id: out.id,
                                                count: out.restored_items,
                                                warnings: out.warnings,
                                            }),
                                            Err(err) => emit(Msg::ScanDone(Err(err))),
                                        },
                                    );
                                }
                                if ui.button(l.text("Purge", "Vaciar")).clicked() {
                                    self.pending_purge = Some(b.id.clone());
                                }
                            });
                        });
                    });
                }
            });
    }

    fn apps_tab(&mut self, ui: &mut egui::Ui) {
        let l = self.locale;
        let busy =
            self.worker.is_some() || self.review.is_some() || self.pending_uninstall.is_some();

        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                let scan_btn = egui::Button::new(
                    egui::RichText::new(l.text("Scan installed apps", "Analizar aplicaciones"))
                        .strong()
                        .color(ui.visuals().selection.stroke.color),
                )
                .fill(ui.visuals().selection.bg_fill);
                if ui.add(scan_btn).clicked() {
                    self.state.scanning = true;
                    self.state.status = Status::ScanningApps;
                    self.start_worker(ui.ctx(), |emit| {
                        let apps = list_installed_apps(&WindowsSystemProbe::new());
                        emit(Msg::AppsLoaded(Ok(apps)));
                    });
                }

                ui.label(l.text("Filter:", "Buscar:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.state.app_search)
                        .desired_width(180.0)
                        .hint_text(l.text("App or publisher…", "App o fabricante…")),
                );

                let available_drives = self.state.available_app_drives();
                let drive_filter = &mut self.state.app_drive_filter;
                egui::ComboBox::from_id_salt("app-drive")
                    .selected_text(
                        drive_filter
                            .as_deref()
                            .unwrap_or_else(|| l.text("Drive: All", "Disco: Todos")),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            drive_filter,
                            None,
                            l.text("All drives", "Todos los discos"),
                        );
                        for d in available_drives {
                            ui.selectable_value(drive_filter, Some(d.clone()), d);
                        }
                    });

                egui::ComboBox::from_id_salt("app-sort")
                    .selected_text(match self.state.app_sort {
                        AppSortOrder::SizeDesc => l.text("Sort: Size", "Orden: Tamaño"),
                        AppSortOrder::NameAsc => l.text("Sort: Name", "Orden: Nombre"),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.state.app_sort,
                            AppSortOrder::SizeDesc,
                            l.text("By size", "Por tamaño"),
                        );
                        ui.selectable_value(
                            &mut self.state.app_sort,
                            AppSortOrder::NameAsc,
                            l.text("By name", "Por nombre"),
                        );
                    });
            });
        });

        ui.horizontal_wrapped(|ui| {
            if self.worker.is_some() {
                ui.spinner();
            }
            ui.label(self.state.status.label(l));
        });
        ui.separator();

        let visible: Vec<InstalledApp> = self.state.visible_apps().into_iter().cloned().collect();
        let selected_app = self.state.selected_app().cloned();

        ui.columns(2, |cols| {
            cols[0].heading(format!(
                "{} ({})",
                l.text("Applications", "Aplicaciones"),
                visible.len()
            ));
            egui::ScrollArea::vertical()
                .id_salt("apps-list-scroll")
                .show(&mut cols[0], |ui| {
                    for app in &visible {
                        let is_sel = self.state.selected_app_id.as_deref() == Some(&app.id);
                        card(ui).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                if ui.selectable_label(is_sel, &app.display_name).clicked() {
                                    self.state.selected_app_id = Some(app.id.clone());
                                }
                                ui.strong(l.bytes(app.effective_size_bytes()));
                            });
                            let mut meta = Vec::new();
                            if let Some(v) = &app.display_version {
                                meta.push(v.clone());
                            }
                            if let Some(p) = &app.publisher {
                                meta.push(p.clone());
                            }
                            if app.is_junction_relocated() {
                                meta.push("NTFS Junction".into());
                            }
                            if !meta.is_empty() {
                                ui.weak(meta.join(" · "));
                            }
                        });
                    }
                });

            cols[1].heading(l.text("Details & Leftovers", "Detalles y restos"));
            if let Some(app) = selected_app {
                cols[1].strong(&app.display_name);
                if let Some(loc) = &app.install_location {
                    cols[1].monospace(loc.display().to_string());
                }
                if let Some(target) = &app.resolved_install_target {
                    cols[1].weak(format!("-> {}", target.display()));
                }
                cols[1].add_enabled_ui(!busy, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .button(l.text("Scan leftovers", "Buscar restos"))
                            .clicked()
                        {
                            let app_clone = app.clone();
                            self.state.scanning = true;
                            self.state.status = Status::ScanningLeftovers;
                            self.start_worker(ui.ctx(), move |emit| {
                                let items =
                                    scan_app_leftovers(&app_clone, &WindowsSystemProbe::new());
                                emit(Msg::LeftoversLoaded {
                                    app_id: app_clone.id,
                                    items: Ok(items),
                                });
                            });
                        }
                        let has_uninst =
                            app.quiet_uninstall_string.is_some() || app.uninstall_string.is_some();
                        if ui
                            .add_enabled(
                                has_uninst,
                                egui::Button::new(
                                    l.text("Uninstall (official)", "Desinstalar (oficial)"),
                                ),
                            )
                            .clicked()
                        {
                            self.pending_uninstall = Some(app.clone());
                        }
                    });
                });

                cols[1].separator();
                if self.state.leftovers_for_app_id.as_deref() == Some(&app.id) {
                    let chosen_leftovers = self.state.selected_leftovers_list();
                    cols[1].add_enabled_ui(!busy && !chosen_leftovers.is_empty(), |ui| {
                        if ui
                            .button(format!(
                                "{} ({})",
                                l.text(
                                    "Move selected to quarantine…",
                                    "Enviar selección a cuarentena…"
                                ),
                                chosen_leftovers.len()
                            ))
                            .clicked()
                        {
                            self.pending_quarantine =
                                Some((app.display_name.clone(), chosen_leftovers));
                        }
                    });
                    egui::ScrollArea::vertical()
                        .id_salt("leftovers-scroll")
                        .max_height(250.0)
                        .show(&mut cols[1], |ui| {
                            if self.state.leftovers.is_empty() {
                                ui.weak(l.text("No leftovers found.", "No se encontraron restos."));
                            }
                            for item in &self.state.leftovers {
                                let conf = match item.confidence {
                                    Confidence::High => l.text("[HIGH]", "[ALTO]"),
                                    Confidence::Medium => l.text("[MEDIUM]", "[MEDIO]"),
                                };
                                let mut checked =
                                    self.state.selected_leftovers.contains(&item.path_or_key);
                                card(ui).show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                egui::Checkbox::new(&mut checked, conf),
                                            )
                                            .changed()
                                        {
                                            if checked {
                                                self.state
                                                    .selected_leftovers
                                                    .insert(item.path_or_key.clone());
                                            } else {
                                                self.state
                                                    .selected_leftovers
                                                    .remove(&item.path_or_key);
                                            }
                                        }
                                        ui.label(format!(
                                            "{} · {}",
                                            item.kind,
                                            l.bytes(item.size_bytes)
                                        ));
                                    });
                                    ui.monospace(&item.path_or_key);
                                    ui.weak(&item.reason);
                                });
                            }
                        });
                } else {
                    cols[1].weak(l.text(
                        "Click 'Scan leftovers' to inspect residual paths and registry keys.",
                        "Pulsa 'Buscar restos' para inspeccionar carpetas y claves del Registro.",
                    ));
                }
            } else {
                cols[1].weak(l.text(
                    "Select an application from the list.",
                    "Selecciona una aplicación de la lista.",
                ));
            }
        });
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
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.state.active_tab,
                        Tab::Caches,
                        l.text("Caches", "Cachés"),
                    );
                    ui.selectable_value(
                        &mut self.state.active_tab,
                        Tab::Apps,
                        l.text("Apps", "Aplicaciones"),
                    );
                    if ui
                        .selectable_value(
                            &mut self.state.active_tab,
                            Tab::Quarantine,
                            l.text("Quarantine", "Cuarentena"),
                        )
                        .clicked()
                        && self.worker.is_none()
                    {
                        self.state.scanning = true;
                        self.start_worker(ui.ctx(), |emit| {
                            emit(Msg::QuarantinesLoaded(list_quarantines(
                                &default_quarantine_root(),
                            )));
                        });
                    }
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
                if self.state.active_tab == Tab::Apps {
                    self.apps_tab(ui);
                    return;
                }
                if self.state.active_tab == Tab::Quarantine {
                    self.quarantine_tab(ui);
                    return;
                }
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
                ui.add_enabled_ui(
                    self.worker.is_none()
                        && self.review.is_none()
                        && self.pending_uninstall.is_none(),
                    |ui| self.controls(ui),
                );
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
        self.uninstall_confirmation(ui.ctx());
        self.quarantine_confirmation(ui.ctx());
        self.purge_confirmation(ui.ctx());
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
            .with_min_inner_size([580.0, 480.0])
            .with_icon(icon::app_icon()),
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
fn apps_list_fills_the_available_height_when_resized() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.state.apps = (0..30)
        .map(|i| InstalledApp {
            id: i.to_string(),
            display_name: format!("App {i}"),
            display_version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            resolved_install_target: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            estimated_size_bytes: 0,
            real_size_bytes: 0,
            hive: winclean_core::RegistryHive::Hklm,
            registry_key_path: String::new(),
        })
        .collect();

    for height in [600.0, 1000.0, 600.0] {
        let mut bottom = 0.0;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000.0, height),
                )),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    bottom = ui.available_rect_before_wrap().bottom();
                    app.apps_tab(ui);
                });
            },
        );
        output.textures_delta.clear();
        // Check the list's clip, not the height of the central panel itself.
        let clip = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "App 0" => Some(shape.clip_rect),
                _ => None,
            })
            .expect("the first app should be visible");
        let gap = bottom - clip.bottom();
        assert!(gap.abs() <= 6.0, "at window height {height}, gap: {gap}");
    }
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
