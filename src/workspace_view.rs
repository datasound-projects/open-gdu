use crate::{
    app::{Action, App, Job, label, message},
    charts::{GREEN, MUTED, SILVER, trim},
    visual::{line, notice, pane},
};
use eframe::egui::{self, Context, Ui};
use open_gdu::{
    gdu::Scan,
    history::Snapshot,
    model::{Id, date, signed_size, size},
    workspace::catalog::{self, Catalog, Kind, Module, Rule},
};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};

const PAGE: usize = 40;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Sort {
    #[default]
    Size,
    Recent,
    Name,
}

#[derive(Clone, PartialEq, Eq)]
struct Filter {
    module: Module,
    provider: Option<u16>,
    project: Option<Id>,
    sort: Sort,
    query: String,
}

#[derive(Default)]
struct Trend {
    from: i64,
    paths: std::collections::BTreeMap<PathBuf, i128>,
    providers: std::collections::BTreeMap<String, i128>,
    #[cfg(target_os = "macos")]
    growing: Vec<(String, u64)>,
}

pub struct State {
    data: Option<Arc<Catalog>>,
    pending: Option<Job<Catalog>>,
    error: Option<String>,
    rules: Vec<Rule>,
    page: usize,
    query: String,
    module: Module,
    module_chosen: bool,
    provider: Option<u16>,
    project: Option<Id>,
    sort: Sort,
    filter: Option<Filter>,
    filter_job: Option<Job<Vec<usize>>>,
    rows: Vec<usize>,
    checked: std::collections::BTreeSet<Id>,
    expanded: Option<Id>,
    rule_name: String,
    rule_path: String,
    rule_module: Module,
    #[cfg(target_os = "macos")]
    ollama_job: Option<Job<open_gdu::workspace::ollama::Usage>>,
    #[cfg(target_os = "macos")]
    ollama: Option<Result<open_gdu::workspace::ollama::Usage, String>>,
    growth_stamp: Option<i64>,
    growth: Option<Job<Option<Trend>>>,
    trend: Option<Trend>,
    compare: bool,
    #[cfg(target_os = "macos")]
    summary: Option<crate::menu_bar::ScanSummary>,
    #[cfg(target_os = "macos")]
    changed: bool,
    #[cfg(target_os = "macos")]
    measured: (i64, bool),
}

impl Default for State {
    fn default() -> Self {
        Self {
            data: None,
            pending: None,
            error: None,
            rules: Vec::new(),
            page: 0,
            query: String::new(),
            module: Module::Coding,
            module_chosen: false,
            provider: None,
            project: None,
            sort: Sort::Size,
            filter: None,
            filter_job: None,
            rows: Vec::new(),
            checked: Default::default(),
            expanded: None,
            rule_name: String::new(),
            rule_path: String::new(),
            rule_module: Module::Coding,
            #[cfg(target_os = "macos")]
            ollama_job: None,
            #[cfg(target_os = "macos")]
            ollama: None,
            growth_stamp: None,
            growth: None,
            trend: None,
            compare: false,
            #[cfg(target_os = "macos")]
            summary: None,
            #[cfg(target_os = "macos")]
            changed: false,
            #[cfg(target_os = "macos")]
            measured: (0, false),
        }
    }
}

impl State {
    pub fn reset(&mut self) {
        self.pending = None;
        self.error = None;
        self.data = None;
        self.filter = None;
        self.filter_job = None;
        self.rows.clear();
        self.checked.clear();
        self.expanded = None;
        self.provider = None;
        self.project = None;
        self.invalidate_history();
        #[cfg(target_os = "macos")]
        {
            self.summary = None;
            self.changed = true;
        }
    }

    pub fn invalidate_history(&mut self) {
        self.growth_stamp = None;
        self.growth = None;
        self.trend = None;
        #[cfg(target_os = "macos")]
        if let Some(summary) = &mut self.summary {
            summary.growth_from = None;
            summary.growing.clear();
            self.changed = true;
        }
    }

    pub(crate) fn footprint(&self, module: Module) -> Option<catalog::Footprint> {
        self.data.as_ref().map(|data| data.modules[module as usize])
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn catalog(&self, rules: &[Rule]) -> Option<Arc<Catalog>> {
        self.data.clone().filter(|_| self.rules == rules)
    }

    pub(crate) fn module(&self) -> Module {
        self.module
    }

    pub(crate) fn open_module(&mut self, module: Module) {
        self.module_chosen = true;
        self.module = module;
        self.provider = None;
        self.project = None;
        self.query.clear();
    }

    pub fn loading(&self) -> bool {
        self.pending.is_some()
    }

    pub fn poll(&mut self) {
        if let Some(result) = self.pending.as_mut().and_then(Job::poll) {
            self.pending = None;
            match result {
                Ok(data) => {
                    #[cfg(target_os = "macos")]
                    {
                        self.summary = Some(crate::menu_bar::ScanSummary {
                            measured_at: self.measured.0,
                            complete: self.measured.1,
                            allocated: data.modules.map(|m| m.allocated),
                            ..Default::default()
                        });
                        self.changed = true;
                    }
                    if !self.module_chosen
                        && data.modules[self.module as usize].files == 0
                        && let Some(largest) = Module::ALL
                            .into_iter()
                            .filter(|&module| data.modules[module as usize].files > 0)
                            .max_by_key(|&module| data.modules[module as usize].allocated)
                    {
                        self.module = largest;
                    }
                    self.data = Some(Arc::new(data));
                }
                Err(error) => self.error = Some(error),
            }
        }
        if let Some(result) = self.filter_job.as_mut().and_then(Job::poll) {
            self.filter_job = None;
            self.rows = result.unwrap_or_default();
        }
        #[cfg(target_os = "macos")]
        if let Some(result) = self.ollama_job.as_mut().and_then(Job::poll) {
            self.ollama_job = None;
            self.ollama = Some(result);
        }
        if let Some(result) = self.growth.as_mut().and_then(Job::poll) {
            self.growth = None;
            self.trend = result.ok().flatten();
            #[cfg(target_os = "macos")]
            if let Some(summary) = &mut self.summary {
                summary.growth_from = self.trend.as_ref().map(|trend| trend.from);
                summary.growing = self
                    .trend
                    .as_ref()
                    .map(|trend| trend.growing.clone())
                    .unwrap_or_default();
                self.changed = true;
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub fn menu_update(&mut self) -> Option<Option<crate::menu_bar::ScanSummary>> {
        std::mem::take(&mut self.changed).then(|| self.summary.clone())
    }

    pub fn ensure(
        &mut self,
        ctx: &Context,
        scan: &Arc<Scan>,
        rules: &[Rule],
        _growth: bool,
        _saved: &[Snapshot],
    ) {
        if self.rules != rules {
            self.reset();
            self.rules = rules.to_vec();
        }
        if self.data.is_none() && self.pending.is_none() && self.error.is_none() {
            let index = scan.index.clone();
            let rules = self.rules.clone();
            #[cfg(target_os = "macos")]
            {
                self.measured = (
                    open_gdu::platform::unix_seconds(scan.started_at.checked_add(scan.duration))
                        .unwrap_or_default(),
                    scan.index.summary.uncertain_entries == 0 && scan.skipped_mounts.is_empty(),
                );
            }
            self.pending = Some(Job::spawn(
                ctx,
                "Indexing developer and AI resources",
                move |cancel, _| catalog::build(&index, &rules, cancel).map_err(message),
            ));
        }
        if (_growth || self.compare)
            && let Some(data) = self.data.as_ref()
            && self.growth.is_none()
            && let Some(recent) = _saved.first()
            && self.growth_stamp != Some(recent.time)
        {
            self.growth_stamp = Some(recent.time);
            let measurement = Snapshot::measurement(scan, &[]);
            if let Some(baseline) = open_gdu::growth::series(&measurement, _saved)
                .into_iter()
                .rev()
                .find(|(_, sample)| sample.time < measurement.time)
                .map(|(_, s)| s.clone())
            {
                let scan = scan.clone();
                let rules = self.rules.clone();
                let data = data.clone();
                self.growth = Some(Job::spawn(
                    ctx,
                    "Comparing saved GDU measurements",
                    move |cancel, _| {
                        let changes = open_gdu::history::compare_checked(&scan, &baseline, cancel)
                            .map_err(message)?;
                        if !changes.verified_scope {
                            return Ok(None);
                        }
                        let mut trend = Trend {
                            from: changes.before,
                            ..Trend::default()
                        };
                        #[cfg(target_os = "macos")]
                        {
                            trend.growing = changes
                                .dirs
                                .iter()
                                .filter(|(_, delta)| *delta > 0)
                                .take(4)
                                .filter_map(|(path, delta)| {
                                    Some((
                                        path.file_name()?.to_str()?.chars().take(48).collect(),
                                        u64::try_from(*delta).ok()?,
                                    ))
                                })
                                .collect();
                        }
                        trend.paths = changes.dirs.into_iter().chain(changes.files).collect();
                        if baseline.settings.workspace_rules == rules
                            && let Some(previous) = baseline.workspace_providers
                        {
                            trend.providers = previous
                                .into_iter()
                                .map(|(name, bytes)| (name, -i128::from(bytes)))
                                .collect();
                            for (name, bytes) in data.provider_totals() {
                                *trend.providers.entry(name).or_default() += i128::from(bytes);
                            }
                        }
                        Ok(Some(trend))
                    },
                ));
            }
        }
    }

    fn update_filter(&mut self, ctx: &Context, scan: &Scan, source: &Arc<Catalog>) {
        let filter = Filter {
            module: self.module,
            provider: self.provider,
            project: self.project,
            sort: self.sort,
            query: self.query.trim().to_lowercase(),
        };
        if self.filter.as_ref() == Some(&filter) {
            return;
        }
        self.page = 0;
        self.rows.clear();
        if self.filter.as_ref().is_none_or(|old| {
            old.module != filter.module
                || old.provider != filter.provider
                || old.project != filter.project
                || old.query != filter.query
        }) {
            self.checked.clear();
            self.expanded = None;
        }
        self.filter = Some(filter.clone());
        let index = scan.index.clone();
        let data = source.clone();
        self.filter_job = Some(Job::spawn(
            ctx,
            "Filtering workspace inventory",
            move |cancel, _| {
                let mut rows = Vec::new();
                for (i, entry) in data.entries.iter().enumerate() {
                    if i.is_multiple_of(4096) && cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let (provider, module) = data.provider(entry.provider);
                    if filter.module != module
                        || filter.provider.is_some_and(|p| p != entry.provider)
                        || filter.project.is_some_and(|p| entry.project != Some(p))
                    {
                        continue;
                    }
                    if filter.query.is_empty()
                        || index.label(entry.id).to_lowercase().contains(&filter.query)
                        || provider.to_lowercase().contains(&filter.query)
                        || entry.kind.label().to_lowercase().contains(&filter.query)
                        || entry
                            .project
                            .is_some_and(|p| index.label(p).to_lowercase().contains(&filter.query))
                    {
                        rows.push(i);
                    }
                }
                match filter.sort {
                    Sort::Size => (),
                    Sort::Recent => rows.sort_unstable_by_key(|&i| {
                        let id = data.entries[i].id;
                        (std::cmp::Reverse(index.get(id).a.mtime), id)
                    }),
                    Sort::Name => rows.sort_unstable_by(|&a, &b| {
                        index
                            .label(data.entries[a].id)
                            .cmp(index.label(data.entries[b].id))
                            .then_with(|| a.cmp(&b))
                    }),
                }
                Ok(rows)
            },
        ));
    }
}

pub fn show(app: &mut App, ui: &mut Ui, scan: &Arc<Scan>) {
    if app.results_current() {
        app.intelligence
            .catalog
            .ensure(ui.ctx(), scan, &app.settings.workspace_rules, false, &[]);
    } else {
        notice(
            ui,
            "Workspace scan is out of date",
            "Complete a new GDU scan to browse its workspace inventory.",
        );
        return;
    }
    let can_stage = app.cleanup_job_label().is_none();
    let mut stage = None;
    let state = &mut app.intelligence.catalog;
    if let Some(error) = &state.error {
        notice(ui, "Workspace analysis unavailable", error);
        if ui.button("Retry").clicked() {
            state.error = None;
        }
    }
    let Some(data) = state.data.clone() else {
        if state.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Organizing GDU resources…");
            });
        }
        rules(app, ui);
        return;
    };
    let mut action = None;
    let index = &scan.index;
    ui.horizontal_wrapped(|ui| {
        for module in Module::ALL {
            let footprint = data.modules[module as usize];
            if ui
                .selectable_label(
                    state.module == module,
                    if footprint.files == 0 {
                        module.label().to_owned()
                    } else {
                        format!("{} · {}", module.label(), size(footprint.allocated))
                    },
                )
                .clicked()
                && state.module != module
            {
                state.module_chosen = true;
                state.module = module;
                state.provider = None;
                state.project = None;
            }
        }
    });
    #[cfg(target_os = "macos")]
    if state.module == Module::Infrastructure {
        crate::intelligence_view::docker(&mut app.intelligence, ui);
    }
    let state = &mut app.intelligence.catalog;
    ui.horizontal_wrapped(|ui| {
        let provider = state
            .provider
            .map_or("All providers", |id| data.provider(id).0);
        egui::ComboBox::from_id_salt("workspace-provider")
            .selected_text(provider)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut state.provider, None, "All providers");
                let mut providers: Vec<_> = data.providers.iter().collect();
                providers.sort_unstable_by_key(|&(&id, footprint)| {
                    (std::cmp::Reverse(footprint.allocated), id)
                });
                for (&id, footprint) in providers {
                    let (provider, module) = data.provider(id);
                    if module == state.module {
                        ui.selectable_value(
                            &mut state.provider,
                            Some(id),
                            format!("{provider} · {}", size(footprint.allocated)),
                        );
                    }
                }
            });
        ui.add(
            egui::TextEdit::singleline(&mut state.query)
                .hint_text("Search workspace resources…")
                .char_limit(160)
                .desired_width(205.0),
        );
        egui::ComboBox::from_id_salt("workspace-order")
            .selected_text(match state.sort {
                Sort::Size => "Largest",
                Sort::Recent => "Recently modified",
                Sort::Name => "Name",
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut state.sort, Sort::Size, "Largest");
                ui.selectable_value(&mut state.sort, Sort::Recent, "Recently modified");
                ui.selectable_value(&mut state.sort, Sort::Name, "Name");
            });
        if state.project.is_some() && ui.button("Clear project filter").clicked() {
            state.project = None;
        }
        if !state.compare && !app.snapshots.is_empty() && ui.button("Compare saved scan").clicked()
        {
            state.compare = true;
        }
    });
    if state.growth.is_some() {
        ui.label(label("Comparing saved measurements…", MUTED, 11.0));
    } else if let Some(trend) = &state.trend {
        ui.label(label(
            format!("Compared with {}", date(Some(trend.from))),
            SILVER,
            11.0,
        ));
        if let Some(id) = state.provider {
            let (name, module) = data.provider(id);
            let key = format!("{} · {name}", module.label());
            if let Some(delta) = trend.providers.get(&key) {
                ui.label(label(
                    format!("Provider allocation change · {}", signed_size(*delta)),
                    SILVER,
                    11.0,
                ));
            }
        }
    } else if state.compare {
        ui.label(label(
            "Save a complete scan of the same scope and scan again to compare.",
            MUTED,
            11.0,
        ));
    }
    let module = state.module;
    let (scope, footprint) = state
        .provider
        .and_then(|id| Some((data.provider(id).0, *data.providers.get(&id)?)))
        .unwrap_or((module.label(), data.modules[module as usize]));
    ui.label(label(
        format!(
            "{scope} · {} allocated · {} logical · {} indexed files",
            size(footprint.allocated),
            size(footprint.apparent),
            crate::views::commas(footprint.files as usize)
        ),
        SILVER,
        11.0,
    ))
    .on_hover_text("Scope totals count each classified allocation once. Search and project filters narrow the rows below. Shared blocks may remain in use after removal.");
    if matches!(module, Module::Projects | Module::Data) && !data.projects.is_empty() {
        ui.collapsing("Projects and worktrees", |ui| {
            let query = state.query.trim().to_lowercase();
            let mut shown = 0;
            for (&project, measured) in &data.projects {
                if shown == PAGE {
                    break;
                }
                if !query.is_empty() && !index.label(project).to_lowercase().contains(&query) {
                    continue;
                }
                shown += 1;
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(trim(index.label(project), 45))
                        .on_hover_text(index.path(project).display().to_string())
                        .clicked()
                    {
                        action = Some(Action::Explore(project));
                    }
                    ui.label(label(size(measured.allocated), SILVER, 11.0));
                    if ui.small_button("Filter").clicked() {
                        state.project = Some(project);
                    }
                });
            }
            if data.projects.len() > PAGE {
                ui.label(label(
                    "Search by project name to narrow this list.",
                    MUTED,
                    11.0,
                ));
            }
        });
    }
    state.update_filter(ui.ctx(), scan, &data);
    if state.filter_job.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label("Updating results…");
        });
    } else if state.rows.is_empty() {
        notice(
            ui,
            "No matching workspace resources",
            "Try a different provider or scan a folder containing the tools you use.",
        );
    } else {
        let total = state.rows.len();
        let from = state.page * PAGE;
        let end = (from + PAGE).min(total);
        if total > PAGE {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(state.page > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    state.page -= 1;
                }
                ui.label(format!("{}–{} of {}", from + 1, end, total));
                if ui
                    .add_enabled(end < total, egui::Button::new("Next"))
                    .clicked()
                {
                    state.page += 1;
                }
            });
        }
        let page = &state.rows[from..end];
        ui.horizontal_wrapped(|ui| {
            let count = page
                .iter()
                .filter(|&&i| state.checked.contains(&data.entries[i].id))
                .count();
            let mut all = count == page.len();
            let partial = count > 0 && !all;
            if ui
                .add(egui::Checkbox::new(&mut all, "Select page").indeterminate(partial))
                .changed()
            {
                for &i in page {
                    let id = data.entries[i].id;
                    if all {
                        state.checked.insert(id);
                    } else {
                        state.checked.remove(&id);
                    }
                }
            }
            if !state.checked.is_empty() {
                if ui
                    .add_enabled(
                        can_stage,
                        egui::Button::new(format!("Add to cleanup ({})", state.checked.len())),
                    )
                    .clicked()
                {
                    stage = Some(state.checked.iter().copied().collect::<Vec<_>>());
                }
                if count < state.checked.len() {
                    ui.weak(format!("{} on other pages", state.checked.len() - count));
                }
                if ui.button("Clear selection").clicked() {
                    state.checked.clear();
                }
            }
        });
        let wide = ui.available_width() >= 570.0;
        let width = ui.available_width();
        let name_w = if wide {
            width * 0.34
        } else {
            (width - 145.0).max(64.0)
        };
        let provider_w = width * 0.16;
        let kind_w = width * 0.20;
        ui.horizontal(|ui| {
            ui.add_space(24.0);
            pane(ui, name_w, |ui| line(ui, "Resource", MUTED, 11.0));
            if wide {
                pane(ui, provider_w, |ui| line(ui, "Provider", MUTED, 11.0));
                pane(ui, kind_w, |ui| line(ui, "Type", MUTED, 11.0));
            }
            line(ui, "Allocated", MUTED, 11.0);
        });
        for &position in &state.rows[from..end] {
            let row = data.entries[position];
            let node = index.get(row.id);
            let (provider, _) = data.provider(row.provider);
            let name = index.label(row.id);
            ui.push_id(row.id, |ui| {
                ui.horizontal(|ui| {
                    let mut picked = state.checked.contains(&row.id);
                    if ui.checkbox(&mut picked, "").on_hover_text(format!("Select {name}")).changed() {
                        if picked { state.checked.insert(row.id); } else { state.checked.remove(&row.id); }
                    }
                    pane(ui, name_w, |ui| {
                        if ui.add(egui::Button::selectable(state.expanded == Some(row.id), name).truncate())
                            .on_hover_text(index.path(row.id).display().to_string()).clicked() {
                            state.expanded = (state.expanded != Some(row.id)).then_some(row.id);
                        }
                        if !wide { line(ui, format!("{provider} · {}", row.kind.label()), MUTED, 10.5); }
                    });
                    if wide {
                        pane(ui, provider_w, |ui| line(ui, provider, SILVER, 12.0));
                        pane(ui, kind_w, |ui| line(ui, row.kind.label(), MUTED, 11.5));
                    }
                    ui.vertical(|ui| {
                        line(ui, size(row.measured.allocated), SILVER, 12.0);
                        let fraction = row.measured.allocated as f32 / footprint.allocated.max(1) as f32;
                        ui.add(egui::ProgressBar::new(fraction).desired_height(2.0).desired_width(ui.available_width().min(110.0)).fill(GREEN));
                    });
                });
                if state.expanded != Some(row.id) { return; }
                ui.label(label(index.path(row.id).display().to_string(), SILVER, 12.0));
                let mut facts = format!("{provider} · {} · Modified {}", row.kind.label(), date(node.a.mtime));
                if !node.folder && let Some(format) = catalog::model_format(name) { facts.push_str(&format!(" · {format}")); }
                ui.label(label(facts, SILVER, 11.0));
                if let Some(project) = row.project {
                    ui.label(label(format!("Project · {}", index.label(project)), MUTED, 11.0));
                }
                if module == Module::Models {
                    if let Some(repo) = index.ancestors(row.id).find_map(|id| index.label(id).strip_prefix("models--")) {
                        ui.label(label(format!("Repository · {}", repo.replace("--", "/")), MUTED, 11.0));
                    }
                    if row.kind == Kind::Revision && row.measured.files == 0 {
                        ui.label(label("Revision reference. Linked data is measured separately in its store.", MUTED, 11.0));
                    }
                }
                if node.folder {
                    ui.label(label(format!("{} files in this category", row.measured.files), MUTED, 11.0));
                }
                if let Some(trend) = &state.trend
                    && let Some(delta) = trend.paths.get(&index.path(row.id)) {
                    ui.label(label(format!("Path allocation change · {}", signed_size(*delta)), SILVER, 11.0));
                }
                let standalone_model = row.kind == Kind::Weight && Catalog::standalone_model(row.provider)
                    && !node.folder && !node.a.hlnkc && node.a.shared == 0
                    && !open_gdu::platform::protected(&index.path(row.id));
                if matches!(row.kind, Kind::Build | Kind::Cache) {
                    ui.weak("The owning tool may rebuild or download this data on its next run.");
                } else if matches!(row.kind, Kind::Git | Kind::Source | Kind::Dataset | Kind::Experiment) {
                    ui.weak("May include original work. Inspect the contents and your backups before removal.");
                } else if row.kind.private() {
                    ui.label(label("May contain history, configuration or credentials. Contents stay unread in this view.", MUTED, 11.0));
                } else if open_gdu::platform::selected_data_kind(&index.path(row.id)) == Some("Model data") {
                    ui.label(label("Select model data and add it to Cleanup to review it for removal. Other models may share these files.", MUTED, 11.0));
                } else if matches!(module, Module::Models | Module::Infrastructure) {
                    ui.label(label("Usage and reclaimable space are unknown. Preserve shared files and use the owning tool for cleanup.", MUTED, 11.0));
                }
                if app.dup.as_ref().is_some_and(|report| report.membership.contains_key(&row.id)) {
                    ui.label(label("Content-verified duplicate", GREEN, 11.0));
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Explore").clicked() { action = Some(Action::Explore(row.id)); }
                    #[cfg(target_os = "macos")]
                    if !row.kind.private() && ui.small_button("Ask AI…").clicked() {
                        action = Some(Action::AskAi(row.id, "Explain this resource’s measured footprint, dependencies and what to inspect before removing it."));
                    }
                    if !node.folder && !row.kind.private() && ui.small_button("Inspect").clicked() {
                        action = Some(Action::Preview(row.id));
                    }
                    if matches!(row.kind, Kind::Build | Kind::Cache) && module == Module::Projects
                        && node.cleanup.is_some_and(|m| matches!(index.matches[m as usize].category.as_str(),
                            "build-artifact" | "app-cache" | "package-cache"))
                        && row.measured.allocated == node.a.allocated
                        && ui.small_button("Move to Trash…").clicked()
                    {
                        action = Some(Action::ReviewRemoval(row.id, open_gdu::operations::Method::Trash));
                    }
                    if standalone_model && ui.small_button("Move model to Trash…").clicked() {
                        action = Some(Action::ReviewRemoval(row.id, open_gdu::operations::Method::Trash));
                    }

                });
            });
        }
    }
    if let Some(ids) = stage {
        app.bookmark_ids(ui.ctx(), ids, "Selected in Developer & AI");
    }
    if let Some(action) = action {
        app.action(ui.ctx(), action);
    }
    #[cfg(target_os = "macos")]
    if module == Module::Models {
        ollama_panel(&mut app.intelligence.catalog, ui);
    }
    rules(app, ui);
}

#[cfg(target_os = "macos")]
fn ollama_panel(state: &mut State, ui: &mut Ui) {
    ui.collapsing("Ollama runtime", |ui| {
        if ui
            .add_enabled(
                state.ollama_job.is_none(),
                egui::Button::new("Read local Ollama status"),
            )
            .clicked()
        {
            state.ollama_job = Some(Job::spawn(
                ui.ctx(),
                "Reading local Ollama metadata",
                |_, _| open_gdu::workspace::ollama::inspect().map_err(message),
            ));
        }
        if state.ollama_job.is_some() {
            ui.spinner();
        }
        match &state.ollama {
            Some(Ok(usage)) => {
                ui.label(label(
                    format!(
                        "{} reported models · Observed {} UTC",
                        usage.models.len(),
                        date(Some(usage.sampled_at))
                    ),
                    MUTED,
                    11.0,
                ));
                let query = state.query.trim().to_lowercase();
                let matching: Vec<_> = usage
                    .models
                    .iter()
                    .filter(|model| query.is_empty() || model.name.to_lowercase().contains(&query))
                    .collect();
                egui::ScrollArea::vertical().max_height(180.0).show_rows(
                    ui,
                    22.0,
                    matching.len(),
                    |ui, range| {
                        for model in &matching[range] {
                            let status = match usage.loaded(model) {
                                Some(true) => "Loaded",
                                Some(false) => "Outside loaded list",
                                None => "Load status unknown",
                            };
                            let facts = format!(
                                "{} · {} · {} · {} · {} · {} advertised · {status}",
                                model.name,
                                model.details.family,
                                model.details.format,
                                model.details.parameter_size,
                                model.details.quantization_level,
                                size(model.size)
                            );
                            ui.add_sized(
                                [ui.available_width(), 22.0],
                                egui::Label::new(label(&facts, SILVER, 11.0)).truncate(),
                            )
                            .on_hover_text(&facts);
                        }
                    },
                );
            }
            Some(Err(error)) => {
                ui.label(label(error, SILVER, 11.0));
            }
            None => {
                ui.label(label(
                    "Use a running local Ollama server to see model tags and loaded models.",
                    MUTED,
                    11.0,
                ));
            }
        };
    });
}

pub(crate) fn rules(app: &mut App, ui: &mut Ui) {
    egui::CollapsingHeader::new("Custom provider folders")
        .default_open(app.show_preferences)
        .show(ui, |ui| {
            let state = &mut app.intelligence.catalog;
            if app.settings_error.is_some() {
                return;
            }
            let mut remove = None;
            for (i, rule) in app.settings.workspace_rules.iter().enumerate() {
                ui.push_id(i, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Remove").clicked() {
                            remove = Some(i);
                        }
                        ui.label(format!(
                            "{} · {} · {}",
                            rule.provider,
                            rule.module.label(),
                            rule.root.display()
                        ));
                    })
                });
            }
            let mut changed = false;
            if let Some(i) = remove {
                app.settings.workspace_rules.remove(i);
                changed = true;
            }
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.rule_name)
                        .hint_text("Provider name")
                        .char_limit(96)
                        .desired_width(150.0),
                );
                egui::ComboBox::from_id_salt("custom-workspace-module")
                    .selected_text(state.rule_module.label())
                    .show_ui(ui, |ui| {
                        for module in Module::ALL {
                            ui.selectable_value(&mut state.rule_module, module, module.label());
                        }
                    });
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.rule_path)
                        .hint_text("Absolute folder path")
                        .char_limit(4096)
                        .desired_width(252.0),
                );
                let rule = Rule {
                    root: PathBuf::from(state.rule_path.trim()),
                    provider: state.rule_name.trim().to_owned(),
                    module: state.rule_module,
                };
                if ui
                    .add_enabled(
                        rule.valid() && app.settings.workspace_rules.len() < Rule::LIMIT,
                        egui::Button::new("Add folder"),
                    )
                    .clicked()
                {
                    app.settings.workspace_rules.retain(|r| r.root != rule.root);
                    app.settings.workspace_rules.push(rule);
                    state.rule_name.clear();
                    state.rule_path.clear();
                    changed = true;
                }
            });
            if changed {
                app.save_settings();
            }
        });
}
