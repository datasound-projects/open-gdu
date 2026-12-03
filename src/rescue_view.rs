use crate::{
    app::{Action, App, Job, label},
    charts::{AMBER, GREEN, RED, SILVER, WHITE},
    visual,
};
use eframe::egui::{self, Context, Ui};
use open_gdu::{
    duplicates::Report,
    gdu::Scan,
    model::{DAY, Id, Settings, date, now, size},
    operations::FINDER_BATCH_LIMIT,
    rescue::{self, Kind, Mode, Plan, Preferences, Snoozed, Strategy},
};
use std::{collections::HashSet, path::PathBuf, sync::Arc};

const PAGE: usize = 24;

struct Source {
    scan: Arc<Scan>,
    duplicates: Option<Arc<Report>>,
    settings: Settings,
    root: Id,
    preferences: Preferences,
}

impl Source {
    fn current(&self, app: &App) -> bool {
        app.results_current()
            && app.settings_error.is_none()
            && app.dup_job.is_none()
            && app
                .scan
                .as_ref()
                .is_some_and(|scan| Arc::ptr_eq(scan, &self.scan))
            && match (&app.dup, &self.duplicates) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
            && self.settings.protected == app.settings.protected
            && self.settings.exclusions == app.settings.exclusions
            && self.settings.workspace_rules == app.settings.workspace_rules
    }
}

#[derive(Default)]
pub struct State {
    draft: Option<Preferences>,
    folder: String,
    root: Option<Id>,
    source: Option<Source>,
    worker: Option<Job<Plan>>,
    plan: Option<Plan>,
    completed: i64,
    selected: HashSet<Id>,
    category: Option<Kind>,
    page: usize,
    expanded: Option<Id>,
    error: Option<String>,
}

impl State {
    pub(crate) fn clear(&mut self) {
        self.source = None;
        self.worker = None;
        self.plan = None;
        self.selected.clear();
        self.category = None;
        self.page = 0;
        self.expanded = None;
        self.error = None;
    }

    pub fn approves(&self, app: &App, ids: &[Id]) -> bool {
        ids.iter().all(|id| self.selected.contains(id)) && self.eligible(app, ids)
    }

    pub fn reviewable_ids(&self, app: &App) -> HashSet<Id> {
        self.plan
            .as_ref()
            .filter(|_| {
                self.source
                    .as_ref()
                    .is_some_and(|source| source.current(app))
            })
            .into_iter()
            .flat_map(|plan| plan.items.iter())
            .filter(|item| item.upper > 0)
            .map(|item| item.id)
            .collect()
    }

    pub fn eligible(&self, app: &App, ids: &[Id]) -> bool {
        !ids.is_empty()
            && self
                .source
                .as_ref()
                .is_some_and(|source| source.current(app))
            && self.plan.as_ref().is_some_and(|plan| {
                ids.iter().all(|id| {
                    plan.items
                        .iter()
                        .any(|item| item.id == *id && item.upper > 0)
                })
            })
    }

    #[cfg(all(test, target_os = "macos"))]
    pub fn select_suggested_for_test(&mut self) {
        self.selected = self
            .plan
            .as_ref()
            .unwrap()
            .suggested
            .iter()
            .copied()
            .collect();
    }

    #[cfg(target_os = "macos")]
    pub fn summary(&self) -> Option<(u64, i64)> {
        let plan = self.plan.as_ref()?;
        (plan.credited != 0).then_some((plan.credited, self.completed))
    }
}

pub fn poll(app: &mut App) {
    if app
        .rescue
        .source
        .as_ref()
        .is_some_and(|source| !source.current(app))
    {
        app.rescue.clear();
        app.rescue.root = None;
        if app.finder_rescue {
            app.close_finder_review();
        }
    }
    if let Some(result) = app.rescue.worker.as_mut().and_then(Job::poll) {
        app.rescue.worker = None;
        match result {
            Ok(plan) => {
                app.rescue.plan = Some(plan);
                app.rescue.completed = now();
            }
            Err(error) => app.rescue.error = Some(error),
        }
    }
}

pub fn empty(app: &mut App, ui: &mut Ui) {
    ui.heading(label("Available-space target", WHITE, 27.0).strong());
    ui.label("Scan a folder or drive to see recovery opportunities.");
    ui.horizontal_wrapped(|ui| {
        if ui.button("Choose scan scope").clicked() {
            app.open_scope(ui.ctx());
        }
        #[cfg(target_os = "macos")]
        if ui.button("Scan Entire System").clicked() {
            app.start_system_scan(ui.ctx());
        }
    });
}

pub fn show(app: &mut App, ui: &mut Ui, scan: &Arc<Scan>) {
    ui.heading(label("Available-space target", WHITE, 27.0).strong());
    if app.settings_error.is_some() {
        ui.label("Storage Rescue is unavailable until protection settings can be loaded.");
        return;
    }
    let Some(&first_root) = scan.index.roots.first() else {
        ui.label("The scan contains no usable roots.");
        return;
    };
    let state = &mut app.rescue;
    if state.draft.is_none() {
        let saved = app.settings.rescue.clone();
        state.folder = saved
            .folder
            .as_ref()
            .map_or(String::new(), |p| p.to_string_lossy().into_owned());
        state.draft = Some(saved);
    }
    let mut root = state
        .root
        .filter(|id| scan.index.roots.contains(id))
        .unwrap_or(first_root);
    let old_root = root;
    let config = state.draft.as_mut().unwrap();
    let old_mode = config.mode;
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        if scan.index.roots.len() > 1 {
            egui::ComboBox::from_id_salt("rescue-root")
                .width(160.0)
                .selected_text(scan.index.path(root).display().to_string())
                .show_ui(ui, |ui| {
                    for &id in &scan.index.roots {
                        ui.selectable_value(
                            &mut root,
                            id,
                            scan.index.path(id).display().to_string(),
                        );
                    }
                });
        }
        ui.label("Desired available space");
        changed |= ui
            .add(
                egui::DragValue::new(&mut config.target_gb)
                    .range(1..=1_000_000)
                    .suffix(" GB"),
            )
            .changed();
    });
    let mut preset = false;
    ui.collapsing("Plan options", |ui| {
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("rescue-mode")
                .selected_text(config.mode.name())
                .show_ui(ui, |ui| {
                    for mode in Mode::ALL {
                        changed |= ui.selectable_value(&mut config.mode, mode, mode.name()).changed();
                    }
                });
            egui::ComboBox::from_id_salt("rescue-strategy")
                .selected_text(config.strategy.name())
                .show_ui(ui, |ui| {
                    for strategy in Strategy::ALL {
                        changed |= ui.selectable_value(&mut config.strategy, strategy, strategy.name()).changed();
                    }
                })
                .response
                .on_hover_text("Conservative shows fewer review categories. Balanced adds managed resources. Comprehensive adds personal archival advice.");
            egui::ComboBox::from_id_salt("rescue-presets")
                .selected_text("Presets")
                .show_ui(ui, |ui| {
                    for (name, mode, strategy, gb) in [
                        (
                            "macOS update · 35 GB",
                            Mode::Target,
                            Strategy::Conservative,
                            35,
                        ),
                        ("Games · 100 GB", Mode::Deep, Strategy::Balanced, 100),
                        ("AI models · 50 GB", Mode::Ai, Strategy::Balanced, 50),
                        (
                            "Datasets · 100 GB",
                            Mode::Archive,
                            Strategy::Comprehensive,
                            100,
                        ),
                        (
                            "Development · 30 GB",
                            Mode::Developer,
                            Strategy::Balanced,
                            30,
                        ),
                    ] {
                        if ui.button(name).clicked() {
                            (config.mode, config.strategy, config.target_gb) = (mode, strategy, gb);
                            changed = true;
                            preset = true;
                            ui.close();
                        }
                    }
                });
        });
    });
    if config.mode == Mode::Custom {
        ui.horizontal_wrapped(|ui| {
            let response = ui.add(
                egui::TextEdit::singleline(&mut state.folder)
                    .hint_text("Absolute folder path within scan")
                    .desired_width(250.0),
            );
            if response.changed() || old_mode != Mode::Custom {
                config.folder = (!state.folder.is_empty()).then(|| PathBuf::from(&state.folder));
                changed = true;
            }
            egui::ComboBox::from_id_salt("rescue-category")
                .selected_text(config.category.map_or("All categories", Kind::name))
                .show_ui(ui, |ui| {
                    changed |= ui
                        .selectable_value(&mut config.category, None, "All categories")
                        .changed();
                    for kind in Kind::ALL {
                        changed |= ui
                            .selectable_value(&mut config.category, Some(kind), kind.name())
                            .changed();
                    }
                });
        });
    }
    let valid = config.valid();
    if changed || root != old_root {
        state.clear();
    }
    state.root = Some(root);
    let position = scan.index.roots.iter().position(|&id| id == root);
    #[cfg(target_os = "macos")]
    let live = app
        .capacity
        .as_ref()
        .and_then(|monitor| monitor.scan_volume(scan, position?));
    #[cfg(target_os = "macos")]
    let capacity = live.as_deref();
    #[cfg(not(target_os = "macos"))]
    let capacity = position.and_then(|i| scan.capacity.get(i)?.as_ref());
    use open_gdu::model::disk_gb;
    if let Some(volume) = capacity {
        let low = app.settings.menu_bar.low_space(volume.available);
        ui.horizontal_wrapped(|ui| {
            ui.label(label(
                format!(
                    "{} available{}",
                    disk_gb(volume.available),
                    if low { " · Low space" } else { "" }
                ),
                if low { AMBER } else { GREEN },
                16.0,
            ));
            ui.label(format!(
                "of {}{}",
                disk_gb(volume.total),
                if cfg!(target_os = "macos") {
                    " · Live"
                } else {
                    " · At scan"
                }
            ));
        })
        .response
        .on_hover_text("Volume capacity can be shared by multiple APFS volumes.");
    } else {
        ui.label("Volume capacity unavailable for this scan scope.");
    }
    if app
        .rescue
        .draft
        .as_ref()
        .is_some_and(|p| p.mode == Mode::Archive)
    {
        ui.collapsing("Archive destinations", |ui| {
            let mut count = 0;
            for drive in scan
                .drives
                .iter()
                .filter(|drive| drive.mount.parent() == Some(std::path::Path::new("/Volumes")))
            {
                count += 1;
                ui.label(format!(
                    "{} · {} available when scanned",
                    drive.mount.display(),
                    size(drive.free)
                ));
            }
            if count == 0 {
                ui.label("No separate mounted destination is listed in this scan.");
            }
            ui.label("Choose storage you control and verify a copy before removing the original.");
        });
    }
    let ctx = ui.ctx().clone();
    let mut generate = preset;
    let mut verify = false;
    let mut save = false;
    let mut cancel = false;
    let ready = app.dup_job.is_none() && app.results_current();
    ui.horizontal_wrapped(|ui| {
        generate |= ui
            .add_enabled(
                ready && valid && app.rescue.worker.is_none(),
                visual::command(true, "Generate plan"),
            )
            .clicked();
        if app.rescue.worker.is_some() {
            ui.spinner();
            cancel = ui.button("Cancel").clicked();
        }
        if app.dup.is_none() || app.dup_job.is_some() {
            verify = ui
                .add_enabled(
                    app.duplicates_ready() && app.rescue.worker.is_none(),
                    egui::Button::new("Verify duplicates"),
                )
                .clicked();
        }
    });
    ui.collapsing("Rescue preferences", |ui| {
        ui.horizontal_wrapped(|ui| {
            save = ui
                .add_enabled(valid, egui::Button::new("Remember settings"))
                .clicked();
            if ui.button("Clear ignored recommendations").clicked() {
                app.rescue.draft.as_mut().unwrap().snoozed.clear();
                app.rescue.clear();
                save = valid;
            }
        });
    });
    if save {
        app.settings.rescue = app.rescue.draft.as_ref().unwrap().clone();
        app.save_settings();
    }
    if verify {
        app.start_duplicates(&ctx);
    }
    if cancel {
        app.rescue.clear();
    } else if generate && ready && valid && app.rescue.worker.is_none() {
        generate_plan(app, &ctx, scan, root);
    }
    if !valid {
        ui.label("Use an absolute indexed folder path without parent traversal.");
    }
    if let Some(error) = &app.rescue.error {
        ui.label(label(error, RED, 12.0));
    }
    if app.dup_job.is_some() {
        ui.label("Duplicate verification is running. See Duplicates for progress.");
    }
    if let Some(impact) = &app.impact
        && impact.roots.as_slice() == [scan.index.path(root)]
        && let Some(change) = impact.available_change
    {
        ui.label(format!("Last reconciliation · {} paths removed from their original locations · {}{} net available",
            impact.verified_paths, if change < 0 { "−" } else { "+" }, size(change.unsigned_abs())))
            .on_hover_text("Net capacity change can include unrelated system activity. Items in Trash can still occupy storage.");
    }
    if app.rescue.plan.is_some() {
        render_plan(app, ui, scan, capacity.map(|v| (v.available, v.total)));
    }
}

pub(crate) fn generate_plan(app: &mut App, ctx: &Context, scan: &Arc<Scan>, root: Id) {
    let state = &mut app.rescue;
    state.clear();
    let config = state
        .draft
        .clone()
        .unwrap_or_else(|| app.settings.rescue.clone());
    let source = Source {
        scan: scan.clone(),
        duplicates: app.dup.clone(),
        settings: app.settings.clone(),
        root,
        preferences: config,
    };
    let (scan, duplicates, settings, config) = (
        source.scan.clone(),
        source.duplicates.clone(),
        source.settings.clone(),
        source.preferences.clone(),
    );
    state.worker = Some(Job::spawn(
        ctx,
        "Building recovery plan",
        move |cancel, _| {
            open_gdu::history::read_settings().map_err(|error| error.to_string())?;
            rescue::build(
                &scan,
                &settings,
                duplicates.as_deref(),
                root,
                &config,
                now(),
                cancel,
            )
            .map_err(|error| error.to_string())
        },
    ));
    state.source = Some(source);
}

enum Command {
    Item(Action),
    Ignore(Id),
    Protect(Id),
    Review(Vec<Id>),
    Stage(Vec<Id>),
}

fn render_plan(app: &mut App, ui: &mut Ui, scan: &Scan, capacity: Option<(u64, u64)>) {
    let current = app
        .rescue
        .source
        .as_ref()
        .is_some_and(|source| source.current(app));
    let can_review = current && app.finder_review_ready();
    let state = &mut app.rescue;
    let desired = state
        .source
        .as_ref()
        .expect("plan has a source")
        .preferences
        .target();
    let plan = state.plan.as_mut().unwrap();
    if let Some((available, _)) = capacity {
        plan.target_available(desired, available);
    }

    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.heading("Recovery plan");
        if let Some((available, _)) = capacity {
            let progress = (available as f64 / desired.max(1) as f64).min(1.0) as f32;
            ui.add(
                egui::ProgressBar::new(progress)
                    .desired_width(180.0)
                    .text(format!(
                        "{} of {} available",
                        open_gdu::model::disk_gb(available),
                        open_gdu::model::disk_gb(desired)
                    )),
            );
        }
        if ui
            .add_enabled(
                capacity.is_some() && !plan.suggested.is_empty(),
                egui::Button::new("Select suggested"),
            )
            .clicked()
        {
            state.selected = plan.suggested.iter().copied().collect();
        }
        if ui
            .add_enabled(
                !state.selected.is_empty(),
                egui::Button::new("Clear selection"),
            )
            .clicked()
        {
            state.selected.clear();
        }
    });
    if capacity.is_none() {
        ui.weak("Available capacity is unknown for this volume. The shortfall cannot be measured.");
    } else if plan.target == 0 {
        ui.label(label("This volume already meets your target.", GREEN, 13.0));
    } else if plan.credited < plan.target {
        ui.label(label(
            format!(
                "Short by at least {} with the available evidence",
                size(plan.target - plan.credited)
            ),
            SILVER,
            12.0,
        ));
    }
    if !plan.actions_allowed {
        ui.label(if state.draft.as_ref().is_some_and(|config| config.mode == Mode::Archive) {
            "Archive recommendations are for manual review."
        } else {
            "Advisory plan. A complete local scan with volume and policy evidence is required for Trash review."
        });
    } else if plan.target > 0 && plan.credited == 0 {
        ui.label(
            "No separately allocated, byte-verified installer copies qualify for Trash review.",
        );
    }
    if plan.truncated {
        ui.label("Showing a bounded shortlist of the largest opportunities per category.");
    }

    let mut command = None;
    let selected: Vec<_> = plan
        .items
        .iter()
        .filter(|item| item.upper != 0 && state.selected.contains(&item.id))
        .collect();
    let totals = selected
        .iter()
        .fold((0u64, 0u64, 0u64), |(allocated, logical, upper), item| {
            (
                allocated.saturating_add(item.allocated),
                logical.saturating_add(item.logical),
                upper.saturating_add(item.upper),
            )
        });
    ui.separator();
    if let Some((available, _)) = capacity {
        let needed = desired.saturating_sub(available);
        if needed > 0 {
            ui.label(format!(
                "{} needed · Up to {} selected · At least {} still to find",
                open_gdu::model::disk_gb(needed),
                open_gdu::model::disk_gb(totals.2),
                open_gdu::model::disk_gb(needed.saturating_sub(totals.2))
            ));
        }
    }
    if !selected.is_empty() {
        ui.collapsing("Estimated impact of this selection", |ui| {
            ui.label(format!(
                "{} selected · {} allocated · {} logical",
                selected.len(),
                size(totals.0),
                size(totals.1)
            ));
            if let Some((available, total)) = capacity {
                let best = total.saturating_sub(available).min(totals.2);
                ui.label(format!(
                    "Available {} · After reclamation {} to {}",
                    open_gdu::model::disk_gb(available),
                    open_gdu::model::disk_gb(available),
                    open_gdu::model::disk_gb(available.saturating_add(best))
                ));
            }
            ui.label(
        "Trash can retain the allocation. Snapshots and shared blocks can reduce actual recovery.",
    );
        });
        let parent = scan.index.get(selected[0].id).parent;
        let batch: Vec<_> = selected
            .into_iter()
            .filter(|item| scan.index.get(item.id).parent == parent)
            .take(FINDER_BATCH_LIMIT)
            .map(|item| item.id)
            .collect();
        if ui
            .add_enabled(
                can_review,
                egui::Button::new(format!("Review {} in next folder for Trash", batch.len())),
            )
            .on_disabled_hover_text("Finish the active scan or removal review first.")
            .clicked()
        {
            command = Some(Command::Review(batch.clone()));
        }
        if ui
            .add_enabled(
                can_review,
                egui::Button::new("Add eligible selection to basket"),
            )
            .clicked()
        {
            command = Some(Command::Stage(state.selected.iter().copied().collect()));
        }
    }
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        if ui
            .selectable_label(state.category.is_none(), "All")
            .clicked()
        {
            state.category = None;
            state.page = 0;
        }
        for kind in Kind::ALL {
            let bytes = plan.shortlisted[kind as usize];
            if bytes > 0
                && ui
                    .selectable_label(
                        state.category == Some(kind),
                        format!("{} · {}", kind.name(), size(bytes)),
                    )
                    .clicked()
            {
                state.category = Some(kind);
                state.page = 0;
            }
        }
    });
    let visible = plan
        .items
        .iter()
        .filter(|item| state.category.is_none_or(|kind| item.kind == kind));
    let count = visible.clone().count();
    let pages = count.div_ceil(PAGE).max(1);
    state.page = state.page.min(pages - 1);
    if count == 0 {
        ui.label("No matching opportunities in this scope.");
    }
    for item in visible.skip(state.page * PAGE).take(PAGE) {
        let id = item.id;
        let mut selected = state.selected.contains(&id);
        ui.horizontal(|ui| {
            if item.upper > 0 {
                if ui
                    .checkbox(&mut selected, "")
                    .on_hover_text("Include in Trash review")
                    .changed()
                {
                    if selected {
                        state.selected.insert(id);
                    } else {
                        state.selected.remove(&id);
                    }
                }
            } else {
                ui.label("Review")
                    .on_hover_text("Advice only. This item is excluded from the recovery target.");
            }
            ui.label(size(item.allocated));
            if ui
                .add(
                    egui::Button::new(scan.index.label(id))
                        .selected(state.expanded == Some(id))
                        .truncate(),
                )
                .on_hover_text(scan.index.path(id).display().to_string())
                .clicked()
            {
                state.expanded = (state.expanded != Some(id)).then_some(id);
            }
        });
        if state.expanded == Some(id) {
            ui.indent(("rescue-detail", id), |ui| {
                ui.label(scan.index.path(id).display().to_string());
                ui.label(format!("{} · {} logical", item.kind.name(), size(item.logical)));
                if item.kind == Kind::Duplicate {
                    ui.label("Evidence: byte-for-byte duplicate verification");
                }
                if let Some(matched) = item.cleanup.and_then(|i| scan.index.matches.get(i as usize)) {
                    ui.label(format!("GDU rule: {} · {} confidence", matched.category, matched.confidence));
                } else if item.kind != Kind::Duplicate {
                    ui.label("Evidence: GDU index category and location");
                }
                ui.label(format!("Last modified {}", date(scan.index.get(id).a.mtime)))
                    .on_hover_text("Modification time does not establish recent use.");
                ui.label(item.kind.advice());
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Explore").clicked() {
                        command = Some(Command::Item(Action::Explore(id)));
                    }
                    if ui.button("Reveal").clicked() {
                        command = Some(Command::Item(Action::Reveal(id)));
                    }
                    if ui.button("Inspect").clicked() {
                        command = Some(Command::Item(Action::Preview(id)));
                    }
                    #[cfg(target_os = "macos")]
                    if ui.button("Ask AI").clicked() {
                        command = Some(Command::Item(Action::AskAi(id, "Explain the evidence and possible recovery consequences for this item.")));
                    }
                    if ui.button("Protect").clicked() {
                        command = Some(Command::Protect(id));
                    }
                    if ui.button("Ignore for 7 days").clicked() {
                        command = Some(Command::Ignore(id));
                    }
                });
            });
        }
    }
    if pages > 1 {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(state.page > 0, egui::Button::new("Previous"))
                .clicked()
            {
                state.page -= 1;
            }
            ui.label(format!("{} / {pages}", state.page + 1));
            if ui
                .add_enabled(state.page + 1 < pages, egui::Button::new("Next"))
                .clicked()
            {
                state.page += 1;
            }
        });
    }
    let ctx = ui.ctx().clone();
    match command {
        Some(Command::Item(action)) if current => app.action(&ctx, action),
        Some(Command::Stage(ids)) if can_review => app.stage_ids(&ctx, ids, "Free-space target"),
        Some(Command::Review(ids)) if can_review => app.review_rescue_selection(&ctx, ids),
        Some(Command::Protect(id)) if current => {
            let path = scan.index.path(id);
            if !app.settings.protected.contains(&path) {
                app.settings.protected.push(path);
                app.save_settings();
                app.rescue.clear();
            }
        }
        Some(Command::Ignore(id)) if current => {
            let path = scan.index.path(id);
            let time = now();
            let draft = app.rescue.draft.as_mut().unwrap();
            draft
                .snoozed
                .retain(|item| item.until > time && item.path != path);
            if draft.snoozed.len() >= Preferences::MAX_SNOOZED {
                draft.snoozed.remove(0);
            }
            draft.snoozed.push(Snoozed {
                path,
                until: time.saturating_add(7 * DAY),
            });
            app.settings.rescue.snoozed.clone_from(&draft.snoozed);
            app.save_settings();
            let root = app.rescue.source.as_ref().unwrap().root;
            if let Some(scan) = app.scan.clone() {
                generate_plan(app, &ctx, &scan, root);
            }
        }
        _ => (),
    }
}
