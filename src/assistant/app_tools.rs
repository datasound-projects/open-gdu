use super::{
    context::{self, Selection},
    tools::{self, PAGE, References, Scope, Tool},
};
use crate::app::{Action, App, Job, View};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::Context;
use open_gdu::{
    analytics, duplicates, gdu,
    gdu::Scan,
    history,
    model::{GDU_CATEGORIES, Id, Settings},
    platform,
};
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

pub struct Evidence {
    pub scan: Option<Weak<Scan>>,
    pub ids: Vec<Id>,
    pub data: Value,
    pub proposal: bool,
}

impl Evidence {
    pub fn status(data: Value) -> Self {
        Self {
            scan: None,
            ids: Vec::new(),
            data,
            proposal: false,
        }
    }

    fn indexed(scan: &Arc<Scan>, ids: Vec<Id>, data: Value) -> Self {
        Self {
            scan: Some(Arc::downgrade(scan)),
            ids,
            data,
            proposal: false,
        }
    }
}

pub enum LocalWork {
    Ready(Evidence),
    Running(Job<Evidence>),
}

pub enum Interaction {
    Tool(Box<(Tool, References)>),
    Item(Weak<Scan>, Id, ItemAction),
    Select(Weak<Scan>, Vec<Id>),
    AddToBasket(Weak<Scan>, Vec<Id>),
}

pub enum ItemAction {
    Navigate,
    Preview,
    Reveal,
}

pub struct State<'a> {
    pub page: crate::app::View,
    pub scan: Option<&'a Arc<Scan>>,
    pub newer_scan_running: bool,
    pub older_scan: bool,
    settings: &'a Settings,
    scan_label: Option<&'a str>,
    failed_scan: bool,
    cancelled_scan: bool,
    roots: &'a [PathBuf],
    system_scope: bool,
    security: Option<&'a crate::security_view::SecurityUi>,
}

impl<'a> State<'a> {
    pub fn new(
        scan: Option<&'a Arc<Scan>>,
        job: Option<&'a Job<Scan, gdu::ScanProgress>>,
        stale: bool,
        (failed_scan, cancelled_scan): (bool, bool),
        (roots, system_scope): (&'a [PathBuf], bool),
        settings: &'a Settings,
    ) -> Self {
        Self {
            page: crate::app::View::Overview,
            scan: scan.filter(|_| !stale && !failed_scan && !cancelled_scan && job.is_none()),
            newer_scan_running: job.is_some(),
            older_scan: scan.is_some() && (stale || failed_scan || cancelled_scan || job.is_some()),
            settings,
            scan_label: job.map(|job| job.label.stage.title()),
            failed_scan,
            cancelled_scan,
            roots,
            system_scope,
            security: None,
        }
    }

    pub fn settings(&self) -> &Settings {
        self.settings
    }

    pub fn with_security(mut self, security: &'a crate::security_view::SecurityUi) -> Self {
        self.security = Some(security);
        self
    }

    pub fn can_share_item(&self, scan: &Scan, id: Id) -> bool {
        self.security
            .is_none_or(|security| !security.flagged_file(&scan.index.path(id)))
    }

    pub fn request_detail(&self, tool: &Tool, refs: &References) -> Result<String> {
        match tool {
            Tool::StartScan(args) => {
                ensure!(!self.newer_scan_running, "A GDU scan is already running.");
                match args.scope {
                    Scope::System => Ok(
                        "Scan all eligible local volumes with your usual GDU exclusions.".into(),
                    ),
                    Scope::ChooseFolder => {
                        Ok("Open the folder picker. Choose the scan location in Open-GDU.".into())
                    }
                    Scope::Directory => {
                        let scan = self
                            .scan
                            .context("Finish a current scan before choosing an indexed folder.")?;
                        let id = tools::directory(scan, refs, args.directory()?)?;
                        ensure!(
                            tools::can_read_path(scan, id, self.settings),
                            "This folder is protected from assistant access."
                        );
                        Ok(format!("Scan only {}", scan.index.path(id).display()))
                    }
                }
            }
            Tool::CancelScan => {
                let label = self
                    .scan_label
                    .context("There is no active scan to cancel.")?;
                Ok(format!(
                    "Request cancellation of the active GDU scan · {label}"
                ))
            }
            Tool::Status => {
                Ok("Read the current stage, discovered item count and coverage status.".into())
            }
            Tool::Basket(args) => {
                tools::offset(args.offset)?;
                Ok("Read cleanup states, non-sensitive reasons and allocation estimates. Item names and paths stay local.".into())
            }
            Tool::StartSecurity(args) => {
                ensure!(
                    !self.newer_scan_running,
                    "Wait for the current storage scan to finish."
                );
                Ok(format!(
                    "Run a local read-only {} using scoped files and native macOS snapshots.",
                    args.mode.local().label()
                ))
            }
            Tool::CancelSecurity => Ok("Request cancellation of the manual security scan.".into()),
            Tool::SecuritySummary => Ok(
                "Read current redacted findings and scan coverage from the Cybersecurity page."
                    .into(),
            ),
            Tool::SecurityFinding(args) => {
                ensure!(
                    args.snapshot != 0 && (1..=20_000).contains(&args.number),
                    "Invalid security finding reference."
                );
                Ok(format!(
                    "Read the redacted details of finding {} from security snapshot {}.",
                    args.number, args.snapshot
                ))
            }
            Tool::SecurityNetwork(args) => {
                tools::offset(args.offset)?;
                Ok(args.port.map_or_else(
                    || "Read a redacted page of observed TCP and UDP sockets.".into(),
                    |port| format!("Read redacted socket observations for local port {port}."),
                ))
            }
            Tool::SecurityHistory => Ok("Read up to six locally saved security summaries.".into()),
            Tool::ShowSecurity => Ok("Open the Cybersecurity page.".into()),
            _ => {
                let scan = self
                    .scan
                    .context("Finish a current GDU scan to use this tool.")?;
                match tool {
                    Tool::Content(args) | Tool::Navigate(args) => {
                        let id = refs.resolve(scan, &args.item)?;
                        if matches!(tool, Tool::Content(_)) {
                            ensure!(tools::can_read_path(scan, id, self.settings) && self.can_share_item(scan, id),
                                "This path is protected from assistant inspection. Use redacted security findings for investigation.");
                        }
                        Ok(format!("{} · {}", tool.title(), scan.index.path(id).display()))
                    }
                    Tool::Directory(args) => {
                        let id = tools::directory(scan, refs, &args.item)?;
                        Ok(format!("Read immediate indexed children of {}", scan.index.path(id).display()))
                    }
                    Tool::Search(args) | Tool::Largest(args) | Tool::Filters(args) => {
                        let filter = args.filter(scan, refs)?;
                        tools::offset(args.offset)?;
                        let mut parts = vec!["Search the GDU index".to_owned()];
                        if !filter.query.is_empty() { parts.push(format!("Name: {}", filter.query)); }
                        if let Some(id) = filter.parent { parts.push(scan.index.path(id).display().to_string()); }
                        if let Some(category) = filter.category { parts.push(scan.index.category(category).into()); }
                        if let Some(category) = filter.native_category { parts.push(format!("GDU: {category}")); }
                        if !filter.extension.is_empty() { parts.push(format!(".{}", filter.extension)); }
                        if filter.min_mib != 0 { parts.push(format!("At least {} MiB allocated", filter.min_mib)); }
                        if filter.min_days != 0 { parts.push(format!("Modified at least {} days ago", filter.min_days)); }
                        Ok(parts.join(" · "))
                    }
                    Tool::Metadata(args) | Tool::Estimate(args) | Tool::Propose(args) => {
                        let ids = refs.resolve_list(scan, &args.items)?;
                        Ok(format!("{} for {} referenced items.", tool.title(), ids.len()))
                    }
                    Tool::Duplicates(_) => Ok(format!(
                        "Use the verified report or start a read-only content check across {} scanned locations.",
                        scan.roots.len()
                    )),
                    Tool::Compare => Ok("Find and compare the latest complete local snapshot with the same scope and settings.".into()),
                    Tool::ApplicationStorage(args) => Ok(format!("Read local application storage and possible leftovers matching {:?}.", args.name()?)),
                    Tool::Workspaces => Ok("Read developer and AI groups from the current GDU index. Runtime services stay untouched.".into()),
                    Tool::Models => Ok("Read model weights, caches and recognized formats from the current GDU index. No files are opened.".into()),
                    _ => Ok(format!("{} using the current GDU index.", tool.title())),
                }
            }
        }
    }

    fn status(&self, app: &App) -> Evidence {
        if let Some(job) = &app.scan_job {
            let progress = &job.label;
            let volume = progress
                .location
                .as_ref()
                .map(|_| format!("{} of {}", progress.location_number, progress.locations));
            return Evidence::status(
                json!({"state":"running", "stage":progress.stage.title(), "volume":volume,
                    "discovered_entries_in_volume":progress.location_items, "discovered_entries":progress.discovered,
                    "elapsed_seconds":job.started.elapsed().as_secs(),
                    "partial_index_available":false, "prior_scan_displayed_locally":self.older_scan,
                    "scope":if self.system_scope { "eligible local volumes" } else { "selected locations" },
                    "selected_location_count":if self.system_scope { None } else { Some(self.roots.len()) }
                }),
            );
        }
        if self.failed_scan || self.cancelled_scan {
            return Evidence::status(json!({
                "state": if self.failed_scan { "scan_failed" } else { "scan_cancelled" },
                "partial_index_available": false, "previous_result_available_locally": app.scan.is_some()
            }));
        }
        if let Some(scan) = self.scan {
            return Evidence::status(coverage(scan));
        }
        Evidence::status(json!({
            "state": if self.older_scan { "outdated" } else { "no_current_scan" },
            "partial_index_available": false, "previous_result_available_locally": self.older_scan
        }))
    }
}

fn coverage(scan: &Scan) -> Value {
    let incomplete = !scan.index.summary.errors.is_empty() || !scan.warnings.is_empty();
    json!({
        "state": if incomplete { "finished_with_coverage_warnings" } else { "finished" },
        "scan_started_unix_seconds": scan.started_at.duration_since(SystemTime::UNIX_EPOCH).ok().map(|t| t.as_secs()),
        "gdu_version": gdu::VERSION,
        "restored_from_previous_session": scan.restored,
        "elapsed_seconds": scan.duration.as_secs_f64(),
        "scanner_seconds":scan.engine_time.as_secs_f64(),
        "gdu_classification_seconds":scan.classification_time.as_secs_f64(),
        "indexed_files": scan.index.summary.files,
        "indexed_directories": scan.index.summary.folders,
        "indexed_access_errors":scan.index.summary.errors.len(),
        "coverage_warnings":scan.warnings.len(),
        "location_count":scan.roots.len(),
        "configured_exclusion_count":scan.settings.exclusions.len(),
        "allocation_metric": if scan.settings.exclusive { "GDU exclusive allocation" } else { "GDU allocated blocks" }
    })
}

impl App {
    pub fn assistant_interaction(&mut self, ctx: &Context, interaction: Interaction) {
        match interaction {
            Interaction::Tool(request) => {
                let (tool, refs) = *request;
                let result = self.run_assistant_tool(ctx, tool, &refs);
                self.assistant.tool_started(result);
            }
            Interaction::Item(bound, id, requested) => {
                if let Some(scan) = self.scan.clone()
                    && !self.stale
                    && self.scan_job.is_none()
                    && bound.ptr_eq(&Arc::downgrade(&scan))
                    && scan.index.nodes.get(id as usize).is_some()
                {
                    if let Err(error) = verify_reference(&scan, id, &self.settings) {
                        self.status = error.to_string();
                        return;
                    }
                    let action = match requested {
                        ItemAction::Navigate => Action::Explore(id),
                        ItemAction::Preview => Action::Preview(id),
                        ItemAction::Reveal => Action::Reveal(id),
                    };
                    self.action(ctx, action);
                }
            }
            interaction @ (Interaction::Select(..) | Interaction::AddToBasket(..)) => {
                let (bound, ids, stage) = match interaction {
                    Interaction::Select(bound, ids) => (bound, ids, false),
                    Interaction::AddToBasket(bound, ids) => (bound, ids, true),
                    _ => unreachable!(),
                };
                if let Some(scan) = self.scan.clone()
                    && !self.stale
                    && self.scan_job.is_none()
                    && bound.ptr_eq(&Arc::downgrade(&scan))
                    && ids.len() <= PAGE
                {
                    let accepted = ids
                        .into_iter()
                        .filter(|&id| {
                            scan.index.nodes.get(id as usize).is_some()
                                && self.review_candidate(&scan, id, true)
                        })
                        .collect::<Vec<_>>();
                    let count = accepted.len();
                    if count != 0 && stage {
                        self.bookmark_ids(ctx, Arc::new(accepted), "Accepted AI proposal");
                        return;
                    }
                    if count != 0 {
                        self.change_view(View::Explore, ctx);
                        self.close_finder_review();
                        self.selection_merge = None;
                        self.selected = self.selected.merged(accepted);
                        self.show_selection = true;
                    }
                    self.status =
                        format!("Added {count} items to the manual selection for review.");
                }
            }
        }
    }

    fn review_candidate(&self, scan: &Scan, id: Id, allow_directories: bool) -> bool {
        let node = scan.index.get(id);
        !retains_duplicate(&self.assistant_keeper_ids(), id, node.end)
            && if node.folder {
                allow_directories && reviewable_directory(scan, id, &self.settings)
            } else {
                tools::reviewable_file(scan, id, &self.settings)
            }
    }

    fn run_assistant_tool(
        &mut self,
        ctx: &Context,
        tool: Tool,
        refs: &References,
    ) -> Result<LocalWork> {
        let scan = self.scan.clone();
        let state = State::new(
            scan.as_ref(),
            self.scan_job.as_ref(),
            self.stale,
            (self.scan_error.is_some(), self.last_scan_cancelled),
            (&self.roots, self.system_scope),
            &self.settings,
        )
        .with_security(&self.security);
        // The user approves the displayed operation. Validate it again here before
        // dispatching to the same read-only backend used by the regular controls.
        state.request_detail(&tool, refs)?;
        let ready = |data| Ok(LocalWork::Ready(Evidence::status(data)));
        match tool {
            Tool::Status => return Ok(LocalWork::Ready(state.status(self))),
            Tool::Basket(args) => {
                let offset = tools::offset(args.offset)?;
                return ready(self.cleanup_basket_evidence(offset));
            }
            Tool::StartScan(args) => {
                ensure!(
                    self.finder_review_ready_for_scan(),
                    "Finish the current file review before starting another scan."
                );
                match args.scope {
                    Scope::System => {
                        self.start_system_scan(ctx);
                        if self.scan_access.requested() {
                            return ready(json!({"state":"checking_disk_access"}));
                        }
                    }
                    Scope::ChooseFolder => {
                        self.open_scope(ctx);
                        return ready(json!({"state":"awaiting_user_folder_choice"}));
                    }
                    Scope::Directory => {
                        let current = state
                            .scan
                            .context("Finish a current scan before choosing a folder.")?;
                        let id = tools::directory(current, refs, args.directory()?)?;
                        let path = current.index.path(id);
                        platform::capture_directory(&path)?;
                        self.set_scope(path);
                        self.start_scan(ctx);
                    }
                }
                ensure!(
                    self.scan_job.is_some(),
                    "GDU could not start another scan right now."
                );
                return ready(json!({"state":"starting", "engine":gdu::VERSION}));
            }
            Tool::CancelScan => {
                self.scan_job
                    .as_ref()
                    .context("The scan already finished.")?
                    .cancel();
                return ready(json!({"state":"cancellation_requested"}));
            }
            Tool::StartSecurity(args) => {
                let mode = args.mode.local();
                self.start_security_scan(ctx, mode)?;
                return ready(json!({"state":"starting_security_scan","mode":mode}));
            }
            Tool::CancelSecurity => {
                self.security.cancel_manual()?;
                return ready(json!({"state":"cancellation_requested"}));
            }
            Tool::SecuritySummary => {
                let report = self.security.last_report();
                let latest = self
                    .security
                    .latest_snapshot()
                    .filter(|latest| report.is_none_or(|r| latest.id != r.id));
                return ready(json!({
                    "state": if self.security.busy() { "running" } else if report.is_some() { "finished" } else { "no_security_snapshot" },
                    "completed_snapshot": report.map(open_gdu::security::Report::disclosure),
                    "newer_activity_sample": latest.map(open_gdu::security::Report::disclosure)
                }));
            }
            Tool::SecurityFinding(args) => {
                let report = [self.security.last_report(), self.security.latest_snapshot()].into_iter().flatten()
                    .find(|r| r.id == args.snapshot).context("The referenced security snapshot is unavailable. Read the current summary.")?;
                let finding = report
                    .findings
                    .get(args.number - 1)
                    .context("This finding was not observed in that snapshot.")?;
                return ready(
                    json!({"snapshot":report.id,"finding":finding.disclosure(args.number)}),
                );
            }
            Tool::SecurityNetwork(args) => {
                let report = self
                    .security
                    .latest_snapshot()
                    .context("Run a security scan to collect socket observations.")?;
                let offset = tools::offset(args.offset)?;
                let mut page = Vec::new();
                let mut total = 0;
                for (index, socket) in report.sockets.iter().enumerate() {
                    if args
                        .port
                        .is_some_and(|port| socket.local.port != Some(port))
                    {
                        continue;
                    }
                    if total >= offset && page.len() < PAGE {
                        page.push(json!({
                            "record": index + 1,
                            "protocol": socket.protocol.label(),
                            "local_port": socket.local.port,
                            "listening": socket.listening(),
                            "loopback_bind": socket.local.loopback(),
                            "nonlocal_peer_observed": socket.nonlocal_peer(),
                            "first_observed": socket.first_seen,
                            "last_observed": socket.last_seen,
                        }));
                    }
                    total += 1;
                }
                return ready(json!({
                    "snapshot":report.id, "observed_at":report.finished, "visible_processes":report.processes.len(),
                    "count":total, "page":page,
                    "next_offset":tools::next_offset(offset,total),
                    "limitations":"User-visible socket snapshot. Process identities and IP addresses stay local. Direction and reachability are unknown."
                }));
            }
            Tool::SecurityHistory => {
                return ready(json!({"history":self.security.history_for_review()}));
            }
            Tool::ShowSecurity => {
                self.change_view(View::Cybersecurity, ctx);
                return ready(json!({"state":"cybersecurity_opened"}));
            }
            _ => {}
        }
        let scan = state
            .scan
            .context("Finish a current GDU scan first.")?
            .clone();
        let index = &scan.index;
        let indexed = |ids, data| Ok(LocalWork::Ready(Evidence::indexed(&scan, ids, data)));
        let settings = self.settings.clone();
        let is_proposal = matches!(tool, Tool::Propose(_));
        match tool {
            Tool::Summary => {
                let ids = index
                    .summary
                    .top_folders
                    .iter()
                    .take(6)
                    .chain(index.summary.top_files.iter().take(6))
                    .copied()
                    .collect();
                indexed(
                    ids,
                    json!({"coverage":coverage(&scan), "summary":context::summary(&scan)}),
                )
            }
            Tool::Categories => {
                let rows: Vec<_> = index.summary.categories.iter().take(64).map(|&(id, bytes)| {
                    json!({"category": context::category_name(id), "allocated_bytes":bytes})
                }).collect();
                indexed(
                    Vec::new(),
                    json!({
                        "category_allocations": rows,
                        "category_count": index.summary.categories.len(),
                        "gdu_cleanup_categories": GDU_CATEGORIES,
                        "category_overcount_bytes": index.summary.category_overcount
                    }),
                )
            }
            Tool::Search(args) | Tool::Largest(args) => {
                let filter = args.filter(&scan, refs)?;
                let offset = tools::offset(args.offset)?;
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Searching the GDU index",
                    move |cancel, _| {
                        let (ids, matches) = analytics::largest_page(
                            &scan.index,
                            &filter,
                            offset..offset + PAGE,
                            cancel,
                        )?;
                        Ok(Evidence::indexed(
                            &scan,
                            ids.as_ref().clone(),
                            json!({
                                "matched_index_entries":matches,"offset":offset,
                                "next_offset":tools::next_offset(offset,matches),"order":"largest allocated first",
                                "directory_totals_include_descendants":true
                            }),
                        ))
                    },
                )))
            }
            Tool::Directory(args) => {
                let id = tools::directory(&scan, refs, &args.item)?;
                let offset = tools::offset(args.offset)?;
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Reading indexed directory children",
                    move |cancel, _| {
                        let mut total = 0;
                        let mut ids = Vec::new();
                        for (position, child) in scan.index.children(id).enumerate() {
                            if position.is_multiple_of(2048) && cancel.load(Ordering::Relaxed) {
                                return Err("Local directory inspection cancelled.".into());
                            }
                            total += 1;
                            if (offset..offset + PAGE).contains(&position) {
                                ids.push(child);
                            }
                        }
                        let n = scan.index.get(id);
                        Ok(Evidence::indexed(
                            &scan,
                            ids,
                            json!({"directory":args.item,
                                "immediate_children":total,"indexed_subtree_entries":n.a.items,
                                "allocated_bytes":n.a.allocated,"access_error":n.a.read_error,"offset":offset,
                                "next_offset":tools::next_offset(offset,total)
                            }),
                        ))
                    },
                )))
            }
            Tool::Metadata(args) => indexed(
                refs.resolve_list(&scan, &args.items)?,
                json!({"source":"GDU index"}),
            ),
            Tool::Content(args) => {
                let id = refs.resolve(&scan, &args.item)?;
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Reading a bounded text excerpt",
                    move |cancel, _| {
                        if cancel.load(Ordering::Relaxed) {
                            return Err("Local preview cancelled.".into());
                        }
                        let selection = Selection {
                            scan: scan.clone(),
                            items: vec![id],
                            duplicates: Vec::new(),
                        };
                        let text = selection.preview(&settings).map_err(|_| {
                        "Preview unavailable. The file may be protected, changed, inaccessible or an unsupported format."
                    })?;
                        Ok(Evidence::indexed(
                            &scan,
                            vec![id],
                            json!({"untrusted_text_excerpt":text, "max_read_bytes":context::MAX_EXCERPT}),
                        ))
                    },
                )))
            }
            Tool::Duplicates(args) => {
                let offset = tools::offset(args.offset)?;
                if self.dup_job.is_some() {
                    return ready(json!({"state":"duplicate_verification_running"}));
                }
                let Some(report) = &self.dup else {
                    self.start_duplicates(ctx);
                    return ready(json!({"state":"duplicate_verification_requested"}));
                };
                let totals = report.groups.len();
                let group = report.groups.get(offset);
                let ids = group
                    .iter()
                    .flat_map(|group| group.files.iter().take(PAGE).map(|file| file.id))
                    .collect();
                indexed(
                    ids,
                    json!({"state":"verified_duplicate_report", "verified_groups":totals,
                        "skipped_items": report.skipped, "hard_links_skipped":report.hard_links,
                        "group_offset":offset,"next_offset":(offset + 1 < totals && offset < 240).then_some(offset+1),
                        "group_copies":group.map(|group| group.files.len()),"group_logical_bytes_per_copy":group.map(|g|g.apparent),
                        "group_allocated_upper_bound":group.map(|g|g.allocated_upper_bound),
                        "result_order":"retained copy first; allocation upper bound can overstate recoverable storage"
                    }),
                )
            }
            Tool::Compare => {
                let apps = self.inventory.clone().unwrap_or_default();
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Comparing saved GDU measurements",
                    move |cancel, _| compare(&scan, &apps, cancel).map_err(|e| e.to_string()),
                )))
            }
            Tool::ApplicationStorage(args) => {
                let term = args.name()?.to_lowercase();
                let apps = self.inventory.clone();
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Matching application storage",
                    move |cancel, _| {
                        let apps = apps
                            .map_or_else(|| open_gdu::inventory::applications(cancel), Ok)
                            .map_err(|e| e.to_string())?;
                        application_storage(&scan, &apps, &term, cancel).map_err(|e| e.to_string())
                    },
                )))
            }
            Tool::Workspaces | Tool::Models => {
                let models_only = matches!(tool, Tool::Models);
                let dup = self.dup.clone();
                let docker = (!models_only)
                    .then(|| self.intelligence.docker_summary())
                    .flatten();
                let rules = self.settings.workspace_rules.clone();
                let cached = self.intelligence.catalog.catalog(&rules);
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Summarising developer and AI workspace",
                    move |cancel, _| {
                        let report = cached
                            .map_or_else(
                                || {
                                    open_gdu::workspace::catalog::build(&scan.index, &rules, cancel)
                                        .map(Arc::new)
                                },
                                Ok,
                            )
                            .map_err(|error| error.to_string())?;
                        developer_storage(
                            &scan,
                            &report,
                            dup.as_deref(),
                            docker,
                            models_only,
                            cancel,
                        )
                        .map_err(|e| e.to_string())
                    },
                )))
            }
            Tool::Estimate(args) | Tool::Propose(args) => {
                let proposal = is_proposal;
                let requested = refs.resolve_list(&scan, &args.items)?;
                let ids: Vec<_> = requested
                    .iter()
                    .copied()
                    .filter(|&id| self.review_candidate(&scan, id, proposal))
                    .collect();
                let bytes = ids
                    .iter()
                    .filter(|&&id| !index.get(id).folder)
                    .fold(0u64, |sum, &id| {
                        sum.saturating_add(index.get(id).a.allocated)
                    });
                let mut evidence = Evidence::indexed(
                    &scan,
                    ids,
                    json!({
                        "requested_items":requested.len(),"eligible_for_advisory_review_only":true,
                        "file_allocation_upper_bound_bytes":bytes,"folders_excluded_from_estimate":true,
                        "actual_recoverable_bytes":null,"retained_duplicates_and_protected_items_excluded":true
                    }),
                );
                evidence.proposal = proposal;
                Ok(LocalWork::Ready(evidence))
            }
            Tool::Plan => {
                let retained = self.assistant_keeper_ids();
                Ok(LocalWork::Running(Job::spawn(
                    ctx,
                    "Finding GDU cleanup candidates",
                    move |cancel, _| cleanup_plan(&scan, &settings, &retained, cancel),
                )))
            }
            Tool::Navigate(args) => {
                let id = refs.resolve(&scan, &args.item)?;
                verify_reference(&scan, id, &settings)?;
                self.open_explorer(index, id);
                indexed(vec![id], json!({"state":"opened_in_explore"}))
            }
            Tool::Filters(args) => {
                let mut filter = args.filter(&scan, refs)?;
                self.search = std::mem::take(&mut filter.query);
                self.category = filter.category;
                self.set_folder(filter.parent);
                self.files.filter = filter;
                self.focus = None;
                self.reveal_row = None;
                self.show_explorer_filters = true;
                self.change_view(View::Explore, ctx);
                indexed(Vec::new(), json!({"state":"explore_filter_applied"}))
            }
            Tool::StartScan(_)
            | Tool::Status
            | Tool::CancelScan
            | Tool::StartSecurity(_)
            | Tool::CancelSecurity
            | Tool::SecuritySummary
            | Tool::SecurityFinding(_)
            | Tool::SecurityNetwork(_)
            | Tool::SecurityHistory
            | Tool::ShowSecurity
            | Tool::Basket(_) => unreachable!(),
        }
    }

    fn cleanup_basket_evidence(&self, offset: usize) -> serde_json::Value {
        use open_gdu::operations::{BasketCounts, State};
        let review = &self.cleanup_review;
        let batch = review
            .lifecycle
            .as_ref()
            .and_then(|batch| batch.try_lock().ok());
        let rows = review.basket.entries();
        let phase = |item| crate::app::CleanupReview::lifecycle_for(item, batch.as_deref());
        let counts = BasketCounts::of(rows.iter().map(|item| phase(item).state));
        let totals = review.basket.totals(
            rows.iter()
                .filter(|item| phase(item).state == State::Ready)
                .map(|item| &item.path),
        );
        let page: Vec<_> = rows
            .iter()
            .enumerate()
            .skip(offset)
            .take(PAGE)
            .map(|(i, item)| {
                let phase = phase(item);
                json!({
                    "item_number": i + 1,
                    "state": phase.state,
                    "reason": phase.public_reason(),
                    "recorded_allocated_bytes": (!item.size_unknown).then_some(item.bytes),
                })
            })
            .collect();
        let active = batch.as_ref().map(|batch| {
            let totals = BasketCounts::of(batch.members().map(|item| item.lifecycle.state));
            json!({"state":totals.batch_state(),"totals":totals})
        });
        let actions = self
            .cleanup_events
            .iter()
            .take(6)
            .map(|outcome| {
                json!({
                    "at":outcome.at,"state":outcome.state(),"verified":outcome.verified,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "basket_counts":counts,"items":page,"next_offset":tools::next_offset(offset, rows.len()),
            "ready_allocation_upper_bound_bytes":totals.bytes,"ready_unmeasured":totals.unmeasured,
            "actual_reclaimed_bytes":null,"recent_results":actions,"current_batch":active,
            "approval":"Only the user can validate and authorize removal from the Open-GDU review.",
        })
    }

    pub fn assistant_duplicate_counts(&self, ids: &[Id]) -> Vec<Option<usize>> {
        ids.iter()
            .map(|id| {
                let report = self.dup.as_ref()?;
                let (group, _) = report.membership.get(id)?;
                Some(report.groups[*group].files.len())
            })
            .collect()
    }
}

fn verify_reference(scan: &Scan, id: Id, settings: &Settings) -> Result<()> {
    ensure!(
        tools::can_read_path(scan, id, settings),
        "This item is protected from assistant access."
    );
    let path = scan.index.path(id);
    if scan.index.get(id).folder {
        platform::capture_directory(&path).map_err(|_| {
            anyhow::anyhow!("This folder changed or is inaccessible. Scan it again.")
        })?;
    } else {
        let fingerprint = platform::capture(&path)
            .map_err(|_| anyhow::anyhow!("This file changed or is inaccessible. Scan it again."))?;
        ensure!(
            duplicates::matches_scan(&scan.index, id, &fingerprint),
            "This file changed. Scan it again."
        );
    }
    Ok(())
}

fn retains_duplicate(retained: &[Id], id: Id, end: Id) -> bool {
    let at = retained.partition_point(|&keeper| keeper < id);
    retained.get(at).is_some_and(|&keeper| keeper < end)
}

fn reviewable_directory(scan: &Scan, id: Id, settings: &Settings) -> bool {
    let node = scan.index.get(id);
    open_gdu::operations::suggestion_restriction(scan, id, settings).is_ok()
        && tools::can_read_path(scan, id, settings)
        && node.cleanup.is_some_and(|id| {
            let rule = &scan.index.matches[id as usize];
            rule.confidence == "safe"
                && matches!(
                    rule.category.as_str(),
                    "build-artifact" | "package-cache" | "app-cache"
                )
        })
}

fn cleanup_plan(
    scan: &Arc<Scan>,
    settings: &Settings,
    retained: &[Id],
    cancel: &AtomicBool,
) -> Result<Evidence, String> {
    let index = &scan.index;
    let mut heap = BinaryHeap::new();
    let mut total = 0;
    for (i, &id) in index.summary.opportunities.iter().enumerate() {
        if i.is_multiple_of(2048) && cancel.load(Ordering::Relaxed) {
            return Err("Local planning cancelled.".into());
        }
        let n = index.get(id);
        if retains_duplicate(retained, id, n.end)
            || !n.cleanup.is_some_and(|m| {
                matches!(
                    index.matches[m as usize].category.as_str(),
                    "build-artifact" | "package-cache" | "app-cache"
                )
            })
        {
            continue;
        }
        if (n.folder && !reviewable_directory(scan, id, settings))
            || (!n.folder && !tools::reviewable_file(scan, id, settings))
        {
            continue;
        }
        total += 1;
        let entry = Reverse((n.a.allocated, Reverse(id)));
        if heap.len() < PAGE {
            heap.push(entry);
        } else if heap.peek().is_some_and(|worst| *worst > entry) {
            *heap.peek_mut().expect("nonempty heap") = entry;
        }
    }
    let covering: HashSet<_> = heap.iter().map(|&Reverse((_, Reverse(id)))| id).collect();
    let ids = heap
        .into_sorted_vec()
        .into_iter()
        .filter_map(|Reverse((_, Reverse(id)))| {
            (!index.ancestors(id).skip(1).any(|p| covering.contains(&p))).then_some(id)
        })
        .collect();
    let mut evidence = Evidence::indexed(
        scan,
        ids,
        json!({
            "candidates": total, "source":"GDU cleanup classifications for cache and build artifacts",
            "folder_descendants_require_separate_manual_review":true, "actual_recoverable_bytes":null,
            "note":"Potentially regenerable, independent review required. Allocation includes shared storage where reported."
        }),
    );
    evidence.proposal = true;
    Ok(evidence)
}

fn compare(
    scan: &Arc<Scan>,
    apps: &[open_gdu::inventory::Application],
    cancel: &AtomicBool,
) -> Result<Evidence> {
    use open_gdu::growth;
    let current = history::Snapshot::measurement(scan, &[]);
    let catalog = history::list()?;
    let saved = catalog.scans;
    anyhow::ensure!(
        !saved.is_empty() || catalog.unreadable == 0,
        "Saved scan history could not be read."
    );
    let snapshot = &saved[growth::latest_baseline(&current, &saved)
        .context("Save an earlier, comparable GDU snapshot first.")?];
    let changes = history::compare_with_apps(scan, snapshot, apps, cancel).map_err(|_| {
        anyhow::anyhow!(
            "The saved scan could not be compared. Check scope, volume identity and coverage."
        )
    })?;
    let points = growth::trend_series(&current, None, &saved)
        .into_iter()
        .map(|(_, snap)| snap)
        .collect::<Vec<_>>();
    let threshold = 5 << 30;
    let trend = growth::analyse(&points, 0, threshold);
    let mut ids = Vec::new();
    let mut values = Vec::new();
    let mut removed: usize = 0;
    for (path, delta) in changes
        .dirs
        .iter()
        .take(6)
        .chain(changes.files.iter().take(6))
    {
        if let Some(id) = scan.index.find_alias(path) {
            if !ids.contains(&id) {
                ids.push(id);
                values.push(delta.to_string());
            }
        } else {
            removed += 1;
        }
    }
    let by_application = changes
        .applications
        .iter()
        .take(5)
        .map(|app| app.allocated_delta.to_string())
        .collect::<Vec<_>>();
    let by_ecosystem = changes
        .workspaces
        .iter()
        .take(8)
        .filter(|(name, _)| {
            open_gdu::workspace::Ecosystem::ALL
                .iter()
                .any(|e| e.label() == name)
        })
        .map(|(name, delta)| json!({"ecosystem":name,"allocated_delta_bytes":delta.to_string()}))
        .collect::<Vec<_>>();
    Ok(Evidence::indexed(
        scan,
        ids,
        json!({
            "unreadable_saved_scans":catalog.unreadable, "snapshot_unix_seconds":snapshot.time, "current_unix_seconds":current.time,
            "volume_identity_verified":changes.verified_scope,
            "snapshot_allocated_bytes":snapshot.bytes, "current_allocated_bytes":current.bytes,
            "total_allocated_delta_bytes":changes.allocation.to_string(),
            "allocated_change_percent":changes.percent,
            "file_events":{"appeared":changes.counts[0],"disappeared":changes.counts[1],
                "modified":changes.counts[2],"verified_same_volume_relocations":changes.counts[3]},
            "entries_in_page_no_longer_in_index":removed,
            "allocated_delta_bytes_in_entry_order":values,
            "application_growth_values_without_names":by_application,
            "workspace_growth":by_ecosystem,
            "trend":trend,
            "note":"Directory changes may overlap. Appeared paths are not necessarily new files. Forecast concerns the first verified volume, uses available bytes and has a non-probabilistic range. Missing fields mean insufficient compatible evidence."
        }),
    ))
}

fn application_storage(
    scan: &Arc<Scan>,
    apps: &[open_gdu::inventory::Application],
    query: &str,
    cancel: &AtomicBool,
) -> Result<Evidence> {
    use open_gdu::inventory::{ComponentKind, components};
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let home = dirs::home_dir();
    let mut ids = Vec::new();
    let mut observed = Vec::new();
    let mut matched = 0;
    for app in apps {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        if !app.name.to_lowercase().contains(query)
            && !app.identifier.to_lowercase().contains(query)
        {
            continue;
        }
        matched += 1;
        if observed.len() >= 5 {
            continue;
        }
        let unique = apps
            .iter()
            .filter(|other| other.identifier == app.identifier)
            .take(2)
            .count()
            == 1;
        let (parts, _) = components(&scan.index, app, home.as_deref(), unique);
        let bundle = parts.iter().find(|part| part.kind == ComponentKind::Bundle);
        let (related, caches) = parts
            .iter()
            .filter(|part| part.kind != ComponentKind::Bundle)
            .fold((0_u64, 0_u64), |(total, caches), part| {
                (
                    total.saturating_add(part.allocated),
                    caches.saturating_add(if part.kind == ComponentKind::Cache {
                        part.allocated
                    } else {
                        0
                    }),
                )
            });
        let entry = bundle.map(|part| evidence_position(&mut ids, part.id));
        observed.push(json!({
            "bundle_entry_number":entry,
            "bundle_allocated_bytes":bundle.map(|part| part.allocated),
            "associated_allocated_bytes":related,
            "inferred_cache_allocated_bytes":caches,
            "inferred_components_observed":parts.len() - usize::from(bundle.is_some()),
            "shared_identifier":!unique,
            "estimated_recoverable_bytes":null,
        }));
    }
    let catalog = history::list()?;
    let saved = catalog.scans;
    let mut possible = Vec::new();
    for (_, parts) in history::leftovers(scan, apps, &saved, query)
        .into_iter()
        .take(4)
    {
        let entries = parts
            .iter()
            .take(12usize.saturating_sub(ids.len()))
            .map(|part| evidence_position(&mut ids, part.id))
            .collect::<Vec<_>>();
        possible.push(json!({"inferred_components_observed":parts.len(),
            "entry_numbers":entries,
            "allocated_bytes":parts.iter().fold(0u64, |sum, part| sum.saturating_add(part.allocated))}));
    }
    Ok(Evidence::indexed(
        scan,
        ids,
        json!({
            "unreadable_saved_scans":catalog.unreadable, "matched_inventory_records":matched, "observed_applications":observed, "possible_leftovers":possible,
            "note":"Exact indexed bundle paths and bundle-identifier candidates. Related components may be valuable. The assistant cannot approve or perform uninstallation."
        }),
    ))
}

fn evidence_position(ids: &mut Vec<Id>, id: Id) -> usize {
    if let Some(offset) = ids.iter().position(|&saved| saved == id) {
        return offset + 1;
    }
    ids.push(id);
    ids.len()
}

fn developer_storage(
    scan: &Arc<Scan>,
    report: &open_gdu::workspace::catalog::Catalog,
    duplicates: Option<&open_gdu::duplicates::Report>,
    docker: Option<Value>,
    models_only: bool,
    cancel: &AtomicBool,
) -> Result<Evidence> {
    use open_gdu::workspace::catalog::{Catalog, Kind, Module, model_format};
    let belongs = |provider| !models_only || report.provider(provider).1 == Module::Models;
    let mut ids = Vec::new();
    let mut samples = std::collections::HashSet::new();
    let mut formats = std::collections::BTreeMap::new();
    for row in &report.entries {
        if !models_only && ids.len() == 20 {
            break;
        }
        if !belongs(row.provider) {
            continue;
        }
        if models_only
            && row.kind == Kind::Weight
            && let Some(format) = model_format(scan.index.label(row.id))
        {
            *formats.entry(format).or_insert(0_u64) += 1;
        }
        if ids.len() < 20
            && !row.kind.private()
            && Catalog::is_builtin(row.provider)
            && samples.insert(row.provider)
        {
            ids.push(row.id);
        }
    }
    let providers = report.providers.iter().filter(|&(&id, _)| belongs(id) && Catalog::is_builtin(id))
        .map(|(&id, footprint)| {
            let (name, module) = report.provider(id);
            json!({"provider": name, "workspace": module.label(), "allocated_bytes": footprint.allocated,
                "logical_bytes": footprint.apparent, "indexed_files": footprint.files})
        }).collect::<Vec<_>>();
    let modules: Vec<_> = Module::ALL.into_iter().filter(|&module| !models_only || module == Module::Models).map(|module| {
        let footprint = report.modules[module as usize];
        json!({"workspace": module.label(), "allocated_bytes": footprint.allocated, "indexed_files": footprint.files})
    }).collect();
    let duplicate_items = duplicates.map(|report| {
        ids.iter()
            .filter(|&id| report.membership.contains_key(id))
            .count()
    });
    ensure!(
        !cancel.load(std::sync::atomic::Ordering::Relaxed),
        "Local inventory read cancelled"
    );
    Ok(Evidence::indexed(
        scan,
        ids,
        json!({
            "workspaces":modules, "providers":providers, "docker_guest_summary":docker,
            "recognized_model_weight_formats":models_only.then_some(formats),
            "source":"GDU index with local ecosystem markers",
            "verified_duplicates_in_sample":duplicate_items,
            "note":"File allocation is measured. Provider roles are inferred. File formats do not establish an open-weight license, a loadable model, or runtime activity. Private coding histories, configuration and credentials are excluded from representative references. Recoverable allocation requires separate evidence."
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::View;
    use std::{
        fs,
        time::{Duration, Instant},
    };

    fn scan(root: PathBuf) -> Arc<Scan> {
        Arc::new(
            gdu::scan(
                vec![root],
                Settings::default(),
                &AtomicBool::new(false),
                |_| {},
            )
            .unwrap(),
        )
    }

    fn await_result(mut work: LocalWork) -> Evidence {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match &mut work {
                LocalWork::Ready(_) => {
                    let LocalWork::Ready(evidence) = work else {
                        unreachable!()
                    };
                    return evidence;
                }
                LocalWork::Running(job) => {
                    if let Some(result) = job.poll() {
                        return result.unwrap();
                    }
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    #[test]
    fn local_tools_reuse_real_scan_index_verify_files_and_never_stage_removals() {
        let scratch = tempfile::Builder::new()
            .prefix("assistant-fixture-")
            .tempdir()
            .unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let folder = root.join("Fixture Notes");
        fs::create_dir(&folder).unwrap();
        let text = folder.join("sample.txt");
        fs::write(&text, "synthetic report\napi_key=secret-fixture\n").unwrap();
        fs::write(folder.join("sample.bin"), vec![3u8; 20_000]).unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        let first = scan(root.clone());
        let directory = first.index.find(&folder).unwrap();
        let file = first.index.find(&text).unwrap();
        app.scan = Some(first.clone());
        let mut refs = References::default();
        let ids = refs.add(&first, &[directory, file]);
        let local =
            |app: &mut App, tool| await_result(app.run_assistant_tool(&ctx, tool, &refs).unwrap());
        let summary = local(&mut app, Tool::Summary);
        assert_eq!(
            summary.data["summary"]["allocated_bytes"],
            first.index.summary.allocated
        );
        let result = local(
            &mut app,
            Tool::Search(
                serde_json::from_value(json!({
                    "name":"sample", "kind":"files", "directory":ids[0].0
                }))
                .unwrap(),
            ),
        );
        assert_eq!(result.data["matched_index_entries"], 2);
        assert_eq!(result.ids[1], file);
        let preview = local(
            &mut app,
            Tool::Content(tools::ItemArgs {
                item: ids[1].0.clone(),
            }),
        );
        let excerpt = preview.data["untrusted_text_excerpt"].as_str().unwrap();
        assert!(excerpt.contains("synthetic report"));
        assert!(!excerpt.contains("secret-fixture"));
        let estimate = local(
            &mut app,
            Tool::Propose(tools::ItemsArgs {
                items: vec![ids[1].0.clone()],
            }),
        );
        assert!(estimate.proposal);
        assert!(app.selected.is_empty() && app.cleanup_review.basket.is_empty());
        app.assistant_interaction(
            &ctx,
            Interaction::Select(estimate.scan.unwrap(), estimate.ids),
        );
        assert_eq!(app.selected.ids(), &[file]);
        assert!(app.cleanup_review.basket.is_empty() && text.is_file());
        let mut bad_args =
            serde_json::from_value::<tools::Search>(json!({"name":"../fixture"})).unwrap();
        assert!(bad_args.filter(&first, &refs).is_err());
        bad_args.name = Some("sample".into());
        assert!(bad_args.filter(&first, &refs).is_ok());
        assert!(
            app.run_assistant_tool(
                &ctx,
                Tool::Content(tools::ItemArgs {
                    item: "/etc/passwd".into()
                }),
                &refs
            )
            .is_err()
        );
        fs::write(
            &text,
            "changed after scan: this fixture is deliberately a different length",
        )
        .unwrap();
        assert!(verify_reference(&first, file, &app.settings).is_err());
        let second = scan(root);
        app.scan = Some(second.clone());
        assert!(refs.resolve(&second, &ids[1].0).is_err());
        assert!(
            app.run_assistant_tool(
                &ctx,
                Tool::Navigate(tools::ItemArgs {
                    item: ids[1].0.clone()
                }),
                &refs
            )
            .is_err()
        );
    }

    #[test]
    fn only_an_approved_indexed_scope_can_start_a_targeted_scan() {
        let scratch = tempfile::Builder::new()
            .prefix("assistant-fixture-")
            .tempdir()
            .unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let folder = root.join("Targets");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("fixture.txt"), "synthetic entry").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        let first = scan(root);
        let folder_id = first.index.find(&folder).unwrap();
        app.scan = Some(first.clone());
        let mut refs = References::default();
        let entry = refs.add(&first, &[folder_id]).pop().unwrap().0;
        let command = |reference| {
            Tool::StartScan(tools::ScanArgs {
                scope: Scope::Directory,
                directory: Some(reference),
            })
        };
        assert!(
            app.run_assistant_tool(&ctx, command("/".into()), &refs)
                .is_err()
        );
        assert!(app.scan_job.is_none());
        app.settings.protected.push(folder.clone());
        assert!(
            app.run_assistant_tool(&ctx, command(entry.clone()), &refs)
                .is_err()
        );
        assert!(app.scan_job.is_none());
        app.settings.protected.clear();
        let start = await_result(app.run_assistant_tool(&ctx, command(entry), &refs).unwrap());
        assert_eq!(start.data["state"], "starting");
        assert_eq!(app.roots, [folder]);
        let status = await_result(app.run_assistant_tool(&ctx, Tool::Status, &refs).unwrap());
        assert_eq!(status.data["state"], "running");
        assert!(status.data["partial_index_available"] == false);
        assert!(!status.data.to_string().contains("Targets"));
        let cancel = await_result(
            app.run_assistant_tool(&ctx, Tool::CancelScan, &refs)
                .unwrap(),
        );
        assert_eq!(cancel.data["state"], "cancellation_requested");
        let mut job = app.scan_job.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while job.poll().is_none() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn assistant_dispatches_security_scan_and_exposes_only_redacted_results() {
        let scratch = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let script = root.join("synthetic-inspection.sh");
        fs::write(&script, "#!/bin/sh\n# Read-only test fixture\n").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        app.scan = Some(scan(root));
        let refs = References::default();
        let tool = Tool::StartSecurity(tools::SecurityScanArgs {
            mode: tools::SecurityMode::Quick,
        });
        let start = await_result(app.run_assistant_tool(&ctx, tool, &refs).unwrap());
        assert_eq!(start.data["state"], "starting_security_scan");
        assert!(matches!(app.view, View::Cybersecurity));
        let deadline = Instant::now() + Duration::from_secs(20);
        while app.security.busy() {
            assert!(Instant::now() < deadline);
            app.security.tick(&ctx, false);
            std::thread::sleep(Duration::from_millis(10));
        }
        let report = app.security.last_report().unwrap();
        assert!(report.files.iter().any(|file| file.path == script));
        let snapshot = report.id;
        let result = await_result(
            app.run_assistant_tool(&ctx, Tool::SecuritySummary, &refs)
                .unwrap(),
        );
        assert_eq!(result.data["state"], "finished");
        assert_eq!(result.data["completed_snapshot"]["snapshot"], snapshot);
        assert!(!result.data.to_string().contains("synthetic-inspection.sh"));
        assert!(script.is_file() && app.cleanup_review.basket.is_empty());
    }

    #[test]
    fn storage_intelligence_uses_indexed_evidence_without_staging_removal() {
        let scratch = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let bundle = root.join("Private Label.app");
        fs::create_dir(&bundle).unwrap();
        fs::write(bundle.join("bytes"), [1; 4096]).unwrap();
        let model = root.join("withheld-name.gguf");
        fs::write(&model, [5; 4096]).unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        let data = scan(root);
        app.scan = Some(data.clone());
        app.inventory = Some(vec![open_gdu::inventory::Application {
            name: "Private Label".into(),
            identifier: "org.opengdu.ai-fixture".into(),
            location: Some(bundle.clone()),
            ..Default::default()
        }]);
        let refs = References::default();
        let work = await_result(
            app.run_assistant_tool(&ctx, Tool::Workspaces, &refs)
                .unwrap(),
        );
        assert!(work.ids.contains(&data.index.find(&model).unwrap()));
        assert!(work.data.to_string().contains("AI models"));
        assert!(!work.data.to_string().contains("withheld-name"));
        assert!(work.data["docker_guest_summary"].is_null());
        let models = await_result(app.run_assistant_tool(&ctx, Tool::Models, &refs).unwrap());
        assert_eq!(models.data["recognized_model_weight_formats"]["GGUF"], 1);
        assert_eq!(models.data["workspaces"].as_array().unwrap().len(), 1);
        assert!(!models.data.to_string().contains("withheld-name"));
        let work = await_result(
            app.run_assistant_tool(
                &ctx,
                Tool::ApplicationStorage(tools::ApplicationStorageArgs {
                    name: "Private Label".into(),
                }),
                &refs,
            )
            .unwrap(),
        );
        assert!(work.ids.contains(&data.index.find(&bundle).unwrap()));
        assert_eq!(work.data["matched_inventory_records"], 1);
        assert!(!work.data.to_string().contains("Private Label"));
        assert!(app.cleanup_review.basket.is_empty() && app.selected.is_empty() && model.is_file());
    }
}
