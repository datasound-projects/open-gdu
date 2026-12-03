use crate::{
    app::{Action, App, Job, label},
    charts::{BASE, GREEN, MUTED, SILVER, WHITE, mono},
    visual::{self, full_card, line, paint_line, progress},
};
use eframe::egui::{self, Align2, Context, ScrollArea, Sense, Ui, vec2};
use open_gdu::{
    duplicates::{Copy, Group, Report, Update},
    gdu::Scan,
    model::{Id, Index, date, size},
};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering, mpsc::Receiver},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sort {
    #[default]
    Recovery,
    Size,
    Copies,
    Date,
}

impl Sort {
    fn label(self) -> &'static str {
        match self {
            Self::Recovery => "Potential recovery",
            Self::Size => "File size",
            Self::Copies => "Copy count",
            Self::Date => "Modification date",
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Filter {
    query: String,
    extension: String,
    minimum_kib: u64,
    sort: Sort,
}

#[derive(Default)]
pub struct State {
    pub update_stream: Option<Receiver<Update>>,
    preview: Vec<Arc<Group>>,
    expanded: Option<usize>,
    filter: Filter,
    applied: Option<Filter>,
    filter_job: Option<Job<Vec<usize>>>,
    rows: Vec<usize>,
    selected: HashSet<Id>,
    group_counts: HashMap<usize, usize>,
    report_ceiling: u64,
    logical: u64,
    potential: u64,
}

impl State {
    pub fn reset(&mut self) {
        self.update_stream = None;
        self.preview.clear();
        self.expanded = None;
        self.applied = None;
        self.filter_job = None;
        self.rows.clear();
        self.clear_selection();
    }

    pub fn poll(&mut self, status: &mut String) {
        let Some(stream) = &self.update_stream else {
            return;
        };
        for event in stream.try_iter().take(64) {
            match event {
                Update::Progress(message) => *status = message,
                Update::Verified(group) if self.preview.len() < 128 => self.preview.push(group),
                Update::Verified(_) => (),
            }
        }
    }

    pub(crate) fn clear_selection(&mut self) {
        self.selected.clear();
        self.group_counts.clear();
        self.logical = 0;
        self.potential = 0;
    }

    pub fn finish_verification(&mut self, report: &Report) {
        let picked = std::mem::take(&mut self.selected);
        self.reset();
        self.update_estimate(report);
        for id in picked {
            if let Some((group, copy)) = report.non_keeper(id)
                && !copy.protected
            {
                self.select(group, copy, true);
            }
        }
    }

    pub fn update_estimate(&mut self, report: &Report) {
        self.report_ceiling = report.groups.iter().fold(0u64, |sum, group| {
            sum.saturating_add(group.allocated_upper_bound)
        });
    }

    pub fn preview_groups(&self) -> &[Arc<Group>] {
        &self.preview
    }

    pub(crate) fn retain(&mut self, group: usize, file: &Copy) {
        self.select(group, file, false);
    }

    fn select(&mut self, group: usize, file: &Copy, on: bool) {
        let count = self.group_counts.entry(group).or_default();
        if on && self.selected.insert(file.id) {
            *count += 1;
            self.logical = self.logical.saturating_add(file.fingerprint.len);
            self.potential = self
                .potential
                .saturating_add(file.reclaimable_upper_bound());
        } else if !on && self.selected.remove(&file.id) {
            *count = count.saturating_sub(1);
            self.logical = self.logical.saturating_sub(file.fingerprint.len);
            self.potential = self
                .potential
                .saturating_sub(file.reclaimable_upper_bound());
        }
    }

    fn filter_rows(&mut self, ctx: &Context, report: Arc<Report>) {
        if self.applied.as_ref() != Some(&self.filter) {
            self.filter_job = None;
            self.applied = Some(self.filter.clone());
            let filter = self.filter.clone();
            self.filter_job = Some(Job::spawn(
                ctx,
                "Filtering duplicate groups",
                move |cancel, _| {
                    let query = filter.query.trim().to_lowercase();
                    let extension = filter.extension.trim().trim_start_matches('.');
                    let mut rows = Vec::new();
                    for (i, group) in report.groups.iter().enumerate() {
                        if cancel.load(Ordering::Relaxed) {
                            return Err("Cancelled".into());
                        }
                        if group.apparent < filter.minimum_kib.saturating_mul(1024) {
                            continue;
                        }
                        let matches = (query.is_empty() && extension.is_empty())
                            || group.files.iter().any(|copy| {
                                !cancel.load(Ordering::Relaxed)
                                    && (query.is_empty()
                                        || copy
                                            .path
                                            .to_string_lossy()
                                            .to_lowercase()
                                            .contains(&query))
                                    && (extension.is_empty()
                                        || copy.path.extension().is_some_and(|value| {
                                            value.to_string_lossy().eq_ignore_ascii_case(extension)
                                        }))
                            });
                        if matches {
                            rows.push(i);
                        }
                    }
                    rows.sort_unstable_by_key(|&i| {
                        let group = &report.groups[i];
                        let value = match filter.sort {
                            Sort::Recovery => u128::from(group.allocated_upper_bound),
                            Sort::Size => u128::from(group.apparent),
                            Sort::Copies => group.files.len() as u128,
                            Sort::Date => group.latest_modified.map_or(0, |time| {
                                (i128::from(time) - i128::from(i64::MIN) + 1) as u128
                            }),
                        };
                        (Reverse(value), i)
                    });
                    Ok(rows)
                },
            ));
        }
        if let Some(result) = self.filter_job.as_mut().and_then(Job::poll) {
            self.filter_job = None;
            self.rows = result.unwrap_or_default();
            if self
                .expanded
                .is_some_and(|active| !self.rows.contains(&active))
            {
                self.expanded = None;
            }
        }
    }
}

enum Command {
    Keep(usize, Id),
    File(Action),
    Review(Vec<Id>),
    Stage(Vec<Id>),
    #[cfg(target_os = "macos")]
    Ask(Vec<Id>),
}

impl State {
    pub fn selected_count(&self) -> usize {
        self.selected.len()
    }

    pub fn selected_ids(&self) -> Vec<Id> {
        self.selected.iter().copied().collect()
    }
}

pub fn show(app: &mut App, ui: &mut Ui, scan: &Scan) {
    ui.label(label("Duplicates", WHITE, 27.0).strong());
    ui.add_space(5.0);
    let running = app.dup_job.is_some();
    let completed = app.dup.clone();
    full_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if let Some(job) = &app.dup_job {
                if ui.button("Cancel verification").clicked() {
                    job.cancel();
                }
                ui.label(label(
                    format!("{:.1}s elapsed", job.started.elapsed().as_secs_f64()),
                    MUTED,
                    11.0,
                ));
            } else if ui
                .add_enabled(
                    app.duplicates_ready(),
                    visual::command(
                        true,
                        if completed.is_some() {
                            "Verify again"
                        } else {
                            "Verify duplicates"
                        },
                    ),
                )
                .clicked()
            {
                app.start_duplicates(ui.ctx());
            }
            ui.menu_button("How verified", |ui| {
                ui.label("Files of equal length are fingerprinted with BLAKE3 and compared byte for byte.");
                let limit = app.settings.duplicate_mib_per_second;
                if limit > 0 {
                    ui.label(format!("{limit} MiB/s read limit"));
                }
                ui.label("Protected locations, hard links and cloud placeholders are excluded.");
                ui.label("The default keeper favors copies outside Downloads, then the newest modification date. You can choose another keeper.");
                ui.label("Shared extents and snapshots can reduce actual recovery.");
                if ui.button("Read limits…").clicked() {
                    app.preferences_category = 3;
                    app.show_preferences = true;
                    ui.close();
                }
                if ui.button("Scan coverage…").clicked() {
                    app.show_coverage = true;
                    ui.close();
                }
                if let Some(report) = completed.as_deref() {
            ui.label(label(format!(
                "{} hard-link or repeated entries · {} nonregular or ambiguous · {} protected or unavailable · Cache {}/{} · {} read",
                report.hard_links, report.nonregular, report.skipped, report.cache_hits, report.cache_queries, size(report.bytes_read),
            ), MUTED, 11.0));
                    if let Some(error) = &report.cache_warning {
                        ui.label(format!("Fingerprint cache could not be saved. {error}"));
                    }
                    for example in &report.examples {
                        ui.label(example);
                    }
                }
            });
            let read_errors = scan.index.summary.errors.len();
            if read_errors != 0 {
                ui.label(label(
                    format!("{read_errors} GDU read errors"),
                    SILVER,
                    11.0,
                ));
            }
        });
        if let Some(job) = &app.dup_job {
            ui.horizontal_wrapped(|ui| progress(ui, &job.label));
        }
        if !running && let Some(report) = completed.as_deref() {
            ui.label(label(
                format!(
                    "{} verified groups · {} copies · Up to {} allocated",
                    report.groups.len(),
                    report.membership.len(),
                    size(app.duplicates_view.report_ceiling)
                ),
                WHITE,
                12.0,
            ));
        }
    });

    if running {
        let mut stage = false;
        let can_stage = app.cleanup_job_label().is_none();
        let state = &mut app.duplicates_view;
        if !state.preview.is_empty() {
            full_card(ui, |ui| {
                ui.label(label("Verified so far", WHITE, 14.0).strong());
                ui.label(label(
                    "Compare copies and add them to cleanup. Removal unlocks after verification.",
                    MUTED,
                    11.5,
                ));
                if !state.selected.is_empty()
                    && ui
                        .add_enabled(
                            can_stage,
                            visual::command(
                                true,
                                &format!("Add to cleanup ({})", state.selected.len()),
                            ),
                        )
                        .clicked()
                {
                    stage = true;
                }
                ScrollArea::vertical()
                    .id_salt("verified-preview")
                    .max_height(190.0)
                    .show_rows(ui, 27.0, state.preview.len(), |ui, rows| {
                        for i in rows {
                            let group = &state.preview[i];
                            let name = scan.index.label(group.files[0].id);
                            if ui
                                .selectable_label(
                                    state.expanded == Some(i),
                                    format!(
                                        "{name}  ·  {} copies  ·  {} each",
                                        group.files.len(),
                                        size(group.apparent)
                                    ),
                                )
                                .clicked()
                            {
                                state.expanded = Some(i);
                            }
                        }
                    });
            });
            if let Some(i) = state.expanded
                && let Some(group) = state.preview.get(i).cloned()
            {
                let mut command = None;
                group_contents(ui, &scan.index, &group, i, state, true, &mut command);
                match command {
                    Some(Command::File(action)) => app.action(ui.ctx(), action),
                    #[cfg(target_os = "macos")]
                    Some(Command::Ask(ids)) => app.ask_ai(
                        ui.ctx(),
                        ids,
                        "Explain these byte-verified copies and their measured sizes.",
                    ),
                    _ => {}
                }
            }
        }
        if stage {
            app.stage_preview_copies(ui.ctx());
        }
        return;
    }

    let Some(report) = completed else {
        return;
    };
    if report.groups.is_empty() {
        visual::state(
            ui,
            "No verified duplicates",
            "See How verified for exclusions and unavailable files.",
        );
        return;
    }
    let can_review = app.finder_review_ready() && !scan.no_delete;
    let can_stage = app.results_current() && app.cleanup_job_label().is_none() && !scan.no_delete;
    if app.stale {
        ui.label(label(
            "Scan changed. Rescan before reviewing copies.",
            SILVER,
            11.0,
        ));
    }
    let mut command = None;
    let state = &mut app.duplicates_view;
    full_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.filter.query)
                    .desired_width(180.0)
                    .hint_text("Name or directory…"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.filter.extension)
                    .desired_width(76.0)
                    .hint_text(".ext"),
            );
            ui.add(
                egui::DragValue::new(&mut state.filter.minimum_kib)
                    .prefix("Min ")
                    .suffix(" KiB")
                    .range(0..=u64::MAX / 1024),
            )
            .on_hover_text("Minimum logical file size");
            egui::ComboBox::from_id_salt("duplicate-sort")
                .selected_text(state.filter.sort.label())
                .show_ui(ui, |ui| {
                    for sort in [Sort::Recovery, Sort::Size, Sort::Copies, Sort::Date] {
                        ui.selectable_value(&mut state.filter.sort, sort, sort.label());
                    }
                });
        });
        state.filter_rows(ui.ctx(), report.clone());
        if !state.selected.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(label(
                    format!("{} selected · {} logical · Up to {} to review", state.selected.len(), size(state.logical), size(state.potential)),
                    SILVER, 11.0,
                ));
                if ui.add_enabled(can_review, visual::command(false, "Move to Trash…"))
                    .on_disabled_hover_text("Select eligible copies from a current scan. The retained copy is protected.")
                    .clicked()
                {
                    command = Some(Command::Review(state.selected_ids()));
                }
                if ui.add_enabled(can_stage, visual::command(true, "Add to cleanup")).clicked() {
                    command = Some(Command::Stage(state.selected_ids()));
                }
                if ui.button("Clear selection").clicked() {
                    state.clear_selection();
                }
            });
        }
        if state.filter_job.is_some() {
            progress(ui, "Filtering groups");
            return;
        }
        if state.rows.is_empty() {
            ui.label(label("No groups match these filters.", MUTED, 11.0));
            return;
        }
        let height = (ui.ctx().content_rect().height() * 0.30).clamp(112.0, 270.0);
        group_list(ui, &scan.index, &report, state, can_stage, height);
    });

    if let Some(i) = state.expanded {
        let group = &report.groups[i];
        group_contents(ui, &scan.index, group, i, state, can_stage, &mut command);
    }
    match command {
        Some(Command::File(action)) => app.action(ui.ctx(), action),
        #[cfg(target_os = "macos")]
        Some(Command::Ask(ids)) => app.ask_ai(ui.ctx(), ids, "Compare these byte-verified copies and explain what I should consider when choosing a keeper."),
        Some(Command::Stage(ids)) => app.stage_ids(ui.ctx(), ids, "Verified duplicate"),
        Some(Command::Review(ids)) => {
            app.review_duplicate_items(ui.ctx(), ids, open_gdu::operations::Method::Trash)
        }
        Some(Command::Keep(group, id)) => {
            app.set_duplicate_keeper(group, id);
            app.duplicates_view.applied = None;
        }
        None => (),
    }
}

fn group_selection(ui: &mut Ui, state: &mut State, group: &Group, i: usize, enabled: bool) {
    let eligible =
        group.files.len() - group.protected_copies - usize::from(!group.files[0].protected);
    let count = state.group_counts.get(&i).copied().unwrap_or(0);
    let mut checked = eligible > 0 && count == eligible;
    if ui
        .add_enabled(
            enabled && eligible > 0,
            egui::Checkbox::without_text(&mut checked),
        )
        .on_hover_text(if checked {
            "Deselect group copies"
        } else {
            "Select all eligible copies in this group"
        })
        .changed()
    {
        for file in group.files.iter().skip(1).filter(|file| !file.protected) {
            state.select(i, file, checked);
        }
    }
}

fn group_list(
    ui: &mut Ui,
    index: &Index,
    report: &Report,
    state: &mut State,
    enabled: bool,
    height: f32,
) {
    ScrollArea::vertical()
        .id_salt("duplicate-groups")
        .max_height(height)
        .show_rows(ui, 30.0, state.rows.len(), |ui, visible| {
            for row in visible {
                let i = state.rows[row];
                let group = &report.groups[i];
                let active = state.expanded == Some(i);
                ui.horizontal(|ui| {
                    group_selection(ui, state, group, i, enabled);
                    let (rect, response) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
                    let name = index.label(group.files[0].id);
                    let metrics = format!(
                        "{} copies · {} each · Up to {}",
                        group.files.len(),
                        size(group.apparent),
                        size(group.allocated_upper_bound)
                    );
                    let caption = format!("{name} · {metrics}");
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(egui::Role::Button, true, active, &caption)
                    });
                    if active || response.hovered() || response.has_focus() {
                        ui.painter().rect_filled(rect, 3, BASE);
                    }
                    let narrow = rect.width() < 640.0;
                    let name_y = if narrow { -5.0 } else { 0.0 };
                    paint_line(
                        ui.painter(),
                        rect.left_center() + vec2(6.0, name_y),
                        Align2::LEFT_CENTER,
                        format!("{}  {name}", if active { "▾" } else { "▸" }),
                        mono(11.0),
                        WHITE,
                        (rect.width() - if narrow { 12.0 } else { 285.0 }).max(8.0),
                    );
                    paint_line(
                        ui.painter(),
                        if narrow {
                            rect.left_center() + vec2(20., 7.)
                        } else {
                            rect.right_center() - vec2(8., 0.)
                        },
                        if narrow {
                            Align2::LEFT_CENTER
                        } else {
                            Align2::RIGHT_CENTER
                        },
                        metrics,
                        mono(10.0),
                        SILVER,
                        rect.width() - 20.0,
                    );
                    if response.clicked() {
                        state.expanded = if active { None } else { Some(i) };
                    }
                    response.on_hover_text(caption);
                });
            }
        });
}

fn group_contents(
    ui: &mut Ui,
    index: &Index,
    group: &Group,
    number: usize,
    state: &mut State,
    can_review: bool,
    command: &mut Option<Command>,
) {
    full_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                label(
                    format!(
                        "Identical content · {} logical per copy",
                        size(group.apparent)
                    ),
                    WHITE,
                    13.0,
                )
                .strong(),
            );
            if ui
                .add_enabled(can_review, egui::Button::new("Select all eligible"))
                .clicked()
            {
                for copy in group.files.iter().skip(1).filter(|copy| !copy.protected) {
                    state.select(number, copy, true);
                }
            }
            if ui
                .add_enabled(
                    state
                        .group_counts
                        .get(&number)
                        .is_some_and(|count| *count > 0),
                    egui::Button::new("Deselect group"),
                )
                .clicked()
            {
                for copy in &group.files {
                    state.select(number, copy, false);
                }
            }
        });
        #[cfg(target_os = "macos")]
        if ui
            .small_button("Ask about these copies…")
            .on_hover_text("Review the selected file metadata before sharing")
            .clicked()
        {
            *command = Some(Command::Ask(
                group
                    .files
                    .iter()
                    .take(crate::assistant::MAX_ITEMS)
                    .map(|copy| copy.id)
                    .collect(),
            ));
        }
        let keeper = &group.files[0];
        let mut inspect = None;
        let mut keeper_panel = |ui: &mut Ui| {
            ui.label(label("Retained copy", GREEN, 12.0).strong());
            if ui
                .add(egui::Button::new(index.label(keeper.id)).truncate())
                .on_hover_text(keeper.path.display().to_string())
                .clicked()
            {
                inspect = Some(keeper.id);
            }
            ui.add(egui::Label::new(label(keeper.path.display().to_string(), SILVER, 11.0)).wrap());
            line(
                ui,
                format!(
                    "{} allocated · {} UTC",
                    size(keeper.allocated),
                    date(index.get(keeper.id).a.mtime)
                ),
                MUTED,
                11.0,
            );
        };
        let mut copies_panel = |ui: &mut Ui| {
            ui.label(
                label(
                    format!("Other copies ({})", group.files.len() - 1),
                    WHITE,
                    12.0,
                )
                .strong(),
            );
            ScrollArea::vertical()
                .id_salt(("duplicate-copies", number))
                .max_height((ui.ctx().content_rect().height() * 0.4).clamp(125., 365.))
                .show_rows(ui, 51.0, group.files.len() - 1, |ui, rows| {
                    for i in rows {
                        let copy = &group.files[i + 1];
                        ui.push_id(copy.id, |ui| {
                            ui.horizontal(|ui| {
                                let mut picked = state.selected.contains(&copy.id);
                                if ui
                                    .add_enabled(
                                        can_review && !copy.protected,
                                        egui::Checkbox::without_text(&mut picked),
                                    )
                                    .on_hover_text("Select this copy for cleanup review")
                                    .changed()
                                {
                                    state.select(number, copy, picked);
                                }
                                let width = (ui.available_width() - 46.0).max(40.0);
                                visual::pane(ui, width, |ui| {
                                    let path = copy.path.display().to_string();
                                    if ui
                                        .add(
                                            egui::Button::new(index.label(copy.id))
                                                .frame(false)
                                                .truncate(),
                                        )
                                        .on_hover_text(&path)
                                        .clicked()
                                    {
                                        *command = Some(Command::File(Action::Preview(copy.id)));
                                    }
                                    line(ui, &path, SILVER, 11.0).on_hover_text(&path);
                                });
                                ui.menu_button("…", |ui| {
                                    ui.label(format!(
                                        "{} allocated · {} UTC",
                                        size(copy.allocated),
                                        date(index.get(copy.id).a.mtime)
                                    ));
                                    if copy.protected {
                                        ui.label("Protected");
                                    } else if copy.shared {
                                        ui.label("Shares storage");
                                    }
                                    for (caption, action) in [
                                        ("Open file", Action::Open(copy.id)),
                                        ("Reveal in file manager", Action::Reveal(copy.id)),
                                        ("Explore", Action::Explore(copy.id)),
                                    ] {
                                        if ui.button(caption).clicked() {
                                            *command = Some(Command::File(action));
                                            ui.close();
                                        }
                                    }
                                    if ui
                                        .add_enabled(
                                            can_review && state.update_stream.is_none(),
                                            egui::Button::new("Retain this copy"),
                                        )
                                        .clicked()
                                    {
                                        state.select(number, copy, false);
                                        *command = Some(Command::Keep(number, copy.id));
                                        ui.close();
                                    }
                                });
                            });
                        });
                    }
                });
        };
        if ui.available_width() >= 525.0 {
            let width = ui.available_width();
            ui.horizontal_top(|ui| {
                visual::pane(ui, width * 0.36, &mut keeper_panel);
                ui.separator();
                visual::pane(ui, ui.available_width(), &mut copies_panel);
            });
        } else {
            keeper_panel(ui);
            ui.separator();
            copies_panel(ui);
        }
        if let Some(id) = inspect {
            *command = Some(Command::File(Action::Preview(id)));
        }
    });
}
