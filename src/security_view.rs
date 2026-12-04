use crate::{
    app::{App, Job, View, label, message},
    charts::{AMBER, MUTED, RED, SILVER, WHITE},
    security_inbox_view::{Action as InboxAction, InboxUi},
    security_notifications::Notifications,
    visual::{self, full_card, line, notice},
};
use eframe::egui::{self, Button, Color32, Context, ScrollArea, Ui};
use open_gdu::{
    model::size,
    security::{
        self, Budget, CoverageState, FileObservation, FileWarnings, Indexed, Mode, PreferenceEdit,
        Preferences, Report, Severity,
    },
};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    Overview,
    Files,
    Network,
    Applications,
    System,
    #[default]
    Inbox,
    Investigations,
}

impl Tab {
    const ALL: [Self; 7] = [
        Self::Overview,
        Self::Inbox,
        Self::Files,
        Self::Network,
        Self::Applications,
        Self::System,
        Self::Investigations,
    ];
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Files => "Files & Malware",
            Self::Network => "Network",
            Self::Applications => "Applications & Privacy",
            Self::System => "System & Persistence",
            Self::Inbox => "Security Inbox",
            Self::Investigations => "Scan evidence",
        }
    }
}

#[derive(Default)]
pub struct SecurityUi {
    tab: Tab,
    preferences: Option<Preferences>,
    save: Option<(usize, Job<Preferences>)>,
    edits: Vec<PreferenceEdit>,
    preferences_changed: bool,
    preference_error: Option<String>,
    manual: Option<Arc<Report>>,
    live: Option<Arc<Report>>,
    file_warnings: FileWarnings,
    job: Option<(Mode, Job<(Report, security::inbox::Sample)>)>,
    export: Option<Job<()>>,
    notice: String,
    inbox: InboxUi,
    notifications: Option<Notifications>,
    notifications_checked: bool,
    notification_focused: bool,
    after_scan: Option<Option<u64>>,
    next_poll: Option<Instant>,
    waiting_for_settings: bool,
    settings_unfocused: bool,
    pub(crate) show_access: bool,
    show_coverage: bool,
    query: String,
    selected: Option<usize>,
    network_filter: usize,
    finding_filter: usize,
    changes: Option<security::SnapshotChanges>,
}

enum PageAction {
    Scan(Mode),
    Investigate,
    Ask(String),
    Inbox(InboxAction),
}

impl App {
    pub(crate) fn start_security_scan(&mut self, ctx: &Context, mode: Mode) -> anyhow::Result<()> {
        anyhow::ensure!(
            mode != Mode::Monitoring,
            "Use Intelligent Monitoring for periodic checks."
        );
        anyhow::ensure!(
            self.scan_job.is_none() && self.dup_job.is_none(),
            "Wait for the storage task to finish."
        );
        anyhow::ensure!(
            !self.security.busy(),
            "A security snapshot is already running."
        );
        let indexed = self
            .scan
            .as_ref()
            .filter(|_| !self.stale && self.scan_error.is_none() && !self.last_scan_cancelled)
            .map(|scan| Indexed {
                index: scan.index.clone(),
                scanned: open_gdu::platform::unix_seconds(Some(scan.started_at))
                    .unwrap_or_default(),
                partial: !scan.index.summary.errors.is_empty() || !scan.warnings.is_empty(),
                exclusions: self.settings.exclusions.clone(),
            });
        self.change_view(View::Cybersecurity, ctx);
        self.security.tab = Tab::Overview;
        self.security.start(ctx, mode, indexed);
        Ok(())
    }

    pub(crate) fn render_security(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let progress = self.assistant.security_progress();
        match self.security.render(
            ui,
            self.scan_job.is_some() || self.dup_job.is_some(),
            progress,
        ) {
            Some(PageAction::Scan(mode)) => {
                if let Err(error) = self.start_security_scan(&ctx, mode) {
                    self.security.notice = message(error);
                }
            }
            Some(PageAction::Investigate) => match self.start_security_scan(&ctx, Mode::Quick) {
                Ok(()) => self.security.after_scan = Some(None),
                Err(error) => self.security.notice = message(error),
            },
            Some(PageAction::Ask(prompt)) => self.assistant.prefill(&ctx, &prompt),
            Some(PageAction::Inbox(InboxAction::Ask(case))) => {
                self.assistant.investigate_security(&ctx, case)
            }
            Some(PageAction::Inbox(InboxAction::AuthorizeAlerts)) => {
                if let Some(notifications) = &self.security.notifications {
                    notifications.authorize();
                }
            }
            Some(PageAction::Inbox(InboxAction::Recheck(id))) => {
                match self.start_security_scan(&ctx, Mode::Quick) {
                    Ok(()) => self.security.after_scan = Some(Some(id)),
                    Err(error) => self.security.notice = message(error),
                }
            }
            Some(PageAction::Inbox(InboxAction::ReviewAccess)) => self.security.show_access = true,
            Some(PageAction::Inbox(InboxAction::Cleared)) => {
                self.assistant.cancel_security();
                if let Some(notifications) = &self.security.notifications {
                    notifications.clear();
                }
            }
            None => {}
        }
    }
}

impl SecurityUi {
    fn settings(&mut self) -> &mut Preferences {
        self.preferences.get_or_insert_with(|| {
            Preferences::load().unwrap_or_else(|error| {
                self.preference_error =
                    Some(format!("Could not read security preferences. {error}"));
                Preferences::default()
            })
        })
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn last_report(&self) -> Option<&Report> {
        self.manual.as_deref().or(self.live.as_deref())
    }

    pub fn latest_snapshot(&self) -> Option<&Report> {
        self.live.as_deref().or(self.manual.as_deref())
    }

    pub(crate) fn flagged_file(&self, path: &Path) -> bool {
        self.file_warnings.blocks(path)
    }

    pub(crate) fn history_for_review(&mut self) -> Vec<security::HistoryEntry> {
        self.settings().history.iter().take(6).cloned().collect()
    }

    pub(crate) fn cancel_manual(&self) -> anyhow::Result<()> {
        if let Some((mode, job)) = &self.job
            && *mode != Mode::Monitoring
        {
            job.cancel();
            Ok(())
        } else {
            anyhow::bail!("No manual security scan is running.")
        }
    }

    pub fn pause_for_storage(&mut self) {
        if let Some((_, job)) = &self.job {
            job.cancel();
        }
    }

    fn interval(&self) -> u64 {
        self.preferences
            .as_ref()
            .and_then(|p| p.interval_seconds)
            .filter(|seconds| matches!(seconds, 30 | 45 | 90))
            .unwrap_or(security::DEFAULT_POLL)
    }

    fn edit_preferences(&mut self, ctx: &Context, edit: PreferenceEdit) {
        self.settings().apply(&edit);
        self.edits.push(edit);
        self.start_preference_save(ctx);
    }

    fn start_preference_save(&mut self, ctx: &Context) {
        if self.save.is_some() || self.edits.is_empty() {
            return;
        }
        let edits = self.edits.clone();
        self.save = Some((
            edits.len(),
            Job::spawn(ctx, "Saving security preferences", move |_, _| {
                Preferences::save_edits(&edits).map_err(message)
            }),
        ));
    }

    fn poll_preferences(&mut self, ctx: &Context) {
        if let Some(result) = self.save.as_mut().and_then(|(_, job)| job.poll()) {
            let (count, _) = self.save.take().expect("finished security save");
            match result {
                Ok(mut saved) => {
                    self.preference_error = None;
                    self.edits.drain(..count);
                    for edit in &self.edits {
                        saved.apply(edit);
                    }
                    self.preferences = Some(saved);
                    self.start_preference_save(ctx);
                }
                Err(error) => {
                    self.preference_error = Some(format!(
                        "Could not save security preferences or history. {error}"
                    ))
                }
            }
        }
        if self.preferences_changed && self.save.is_none() {
            self.preferences_changed = false;
            if self.preferences.is_some() {
                match Preferences::load() {
                    Ok(mut saved) => {
                        if self.edits.is_empty() {
                            self.preference_error = None;
                        }
                        for edit in &self.edits {
                            saved.apply(edit);
                        }
                        if self.preferences.as_ref().and_then(|p| p.interval_seconds)
                            != saved.interval_seconds
                        {
                            self.next_poll = None;
                        }
                        self.preferences = Some(saved);
                        self.start_preference_save(ctx);
                    }
                    Err(error) => {
                        self.preference_error =
                            Some(format!("Could not read security preferences. {error}"))
                    }
                }
            }
        }
    }

    pub fn refresh_preferences(&mut self) {
        self.preferences_changed = true;
    }

    fn start(&mut self, ctx: &Context, mode: Mode, indexed: Option<Indexed>) {
        let lite = self.settings().smaller_scan_budget;
        let mut limits = Budget::for_mode(mode);
        if lite {
            limits.max_files /= 2;
            limits.max_bytes /= 2;
        }
        self.notice.clear();
        let home = dirs::home_dir();
        self.job = Some((
            mode,
            Job::spawn(ctx, "Starting security checks", move |cancel, progress| {
                let report = security::scan(mode, indexed, home, limits, cancel, |step| {
                    progress(step.into())
                })
                .map_err(message)?;
                progress("Correlating local evidence".into());
                let sample = security::inbox::Sample::collect(&report);
                Ok((report, sample))
            }),
        ));
    }

    pub fn refresh_shared_inbox(&mut self, ctx: &Context) {
        if !self.inbox.writable() {
            self.inbox.schedule_load(ctx);
        }
    }

    pub fn unread(&self) -> usize {
        self.inbox.model.unread()
    }

    pub fn open_inbox(&mut self, id: Option<u64>) {
        self.change_tab(Tab::Inbox);
        self.inbox.open(id);
    }

    pub(crate) fn attention_count(&self) -> Option<usize> {
        self.inbox.attention_count()
    }

    pub(crate) fn open_attention(&mut self) {
        self.change_tab(Tab::Inbox);
        self.inbox.open_attention();
    }

    pub fn notification_target(&self) -> Option<u64> {
        self.notifications
            .as_ref()
            .and_then(Notifications::activated)
    }

    pub(crate) fn notifications(&self) -> Option<&Notifications> {
        self.notifications.as_ref()
    }

    pub(crate) fn storage_alert_activated(&self) -> bool {
        self.notifications
            .as_ref()
            .is_some_and(Notifications::storage_activated)
    }

    pub fn finish_assessment(&mut self, result: crate::assistant::SecurityResult, ctx: &Context) {
        match result.outcome {
            Ok(text) => {
                if !self
                    .inbox
                    .save_assessment(result.id, result.revision, &text)
                {
                    self.notice = "The event changed while AI was reviewing it. Review the updated local evidence.".into();
                }
            }
            Err(error) => self.notice = error.into(),
        }
        ctx.request_repaint();
    }

    pub(crate) fn finish_saves(&mut self) -> Result<(), String> {
        let inbox_result = self.inbox.finish_saves();
        let deadline = Instant::now() + Duration::from_secs(3);
        if let Some((count, job)) = self.save.take() {
            let result = job
                .wait_until(deadline)
                .ok_or("Security preferences were still saving at exit.")?;
            if result.is_ok() {
                self.edits.drain(..count);
            }
        }
        if !self.edits.is_empty() {
            self.start_preference_save(&Context::default());
            let (_, job) = self.save.take().expect("pending security edits");
            job.wait_until(deadline)
                .ok_or("Security preferences were still saving at exit.")??;
            self.edits.clear();
        }
        inbox_result
    }

    pub fn tick(&mut self, ctx: &Context, storage_busy: bool) {
        if !self.notifications_checked {
            self.notifications_checked = true;
            self.notifications = Notifications::new(ctx);
        }
        self.inbox.tick(ctx);
        if let Some(id) = self.inbox.alert()
            && let Some(notifications) = &self.notifications
        {
            notifications.send(id);
        }
        self.poll_preferences(ctx);
        if let Some(result) = self.export.as_mut().and_then(Job::poll) {
            self.export = None;
            self.notice = result.map_or_else(
                |e| format!("Report could not be saved. {e}"),
                |()| "Security report saved locally.".into(),
            );
        }
        if let Some((mode, result)) = self
            .job
            .as_mut()
            .and_then(|(mode, job)| job.poll().map(|r| (*mode, r)))
        {
            self.job = None;
            match result {
                Ok((mut report, sample)) => {
                    if let Some(previous) = self.latest_snapshot() {
                        report.set_first_observations(previous);
                        self.changes = Some(report.changes_from(previous));
                    }
                    self.inbox.record(sample);
                    if mode != Mode::Monitoring
                        && let Some(target) = self.after_scan.take()
                    {
                        self.open_inbox(target);
                    }
                    if mode == Mode::Monitoring {
                        self.live = Some(Arc::new(report));
                        if matches!(self.tab, Tab::Network | Tab::Applications | Tab::System) {
                            self.selected = None;
                        }
                    } else {
                        self.file_warnings.observe(&report);
                        self.edit_preferences(ctx, PreferenceEdit::record(report.summary()));
                        self.manual = Some(Arc::new(report));
                        self.live = None;
                        self.selected = None;
                    }
                }
                Err(error) => {
                    self.after_scan = None;
                    self.notice = error;
                }
            }
            self.next_poll = Some(Instant::now() + Duration::from_secs(self.interval()));
        }
        let focused = ctx.input(|i| i.focused);
        if focused
            && !self.notification_focused
            && let Some(notifications) = &self.notifications
        {
            notifications.refresh();
        }
        self.notification_focused = focused;
        self.settings_unfocused |= self.waiting_for_settings && !focused;
        if self.waiting_for_settings
            && self.settings_unfocused
            && focused
            && !storage_busy
            && !self.busy()
        {
            self.waiting_for_settings = false;
            self.settings_unfocused = false;
            self.start(ctx, Mode::Monitoring, None);
        }
        if self.inbox.monitoring() && !self.busy() {
            let now = Instant::now();
            let next = self.next_poll.unwrap_or(now);
            if storage_busy {
                ctx.request_repaint_after(Duration::from_secs(2));
            } else if now >= next {
                self.start(ctx, Mode::Monitoring, None);
            } else {
                ctx.request_repaint_after(next - now);
            }
        }
        if self.busy() && !storage_busy {
            ctx.request_repaint_after(Duration::from_millis(180));
        }
    }

    fn access_status(&self) -> &'static str {
        if self.latest_snapshot().is_some_and(|report| {
            report.coverage.iter().any(|row| {
                row.state == CoverageState::Unavailable && row.sensor.ends_with("LaunchAgents")
            })
        }) {
            "Limited Access"
        } else {
            "Standard Access"
        }
    }

    fn change_tab(&mut self, tab: Tab) {
        if tab != self.tab {
            self.tab = tab;
            self.selected = None;
            self.query.clear();
        }
    }

    fn render(
        &mut self,
        ui: &mut Ui,
        storage_busy: bool,
        progress: Option<(u64, &'static str)>,
    ) -> Option<PageAction> {
        self.settings();
        let ctx = ui.ctx().clone();
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(label("Security Inbox", WHITE, 27.0).strong());
            let access = self.access_status();
            ui.label(label(
                access,
                if access == "Limited Access" {
                    AMBER
                } else {
                    SILVER
                },
                11.0,
            ));
            if matches!(self.tab, Tab::Overview | Tab::Inbox) {
                let reviewed = self.settings().access_reviewed;
                if ui
                    .add(visual::command(
                        !reviewed,
                        if reviewed {
                            "Review access"
                        } else {
                            "Enable Security Access"
                        },
                    ))
                    .on_hover_text("Review which macOS permissions affect security checks")
                    .clicked()
                {
                    self.show_access = true;
                }
            }
        });
        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            if self.tab == Tab::Inbox
                && ui
                    .add_enabled(
                        !self.busy() && !storage_busy,
                        visual::command(true, "Investigate Now"),
                    )
                    .clicked()
            {
                action = Some(PageAction::Investigate);
            }
            egui::ComboBox::from_id_salt("security-view")
                .height(320.0)
                .selected_text(if self.tab == Tab::Inbox {
                    "Findings"
                } else {
                    self.tab.title()
                })
                .show_ui(ui, |ui| {
                    for tab in Tab::ALL {
                        let caption = if tab == Tab::Inbox {
                            "Findings"
                        } else {
                            tab.title()
                        };
                        if ui.selectable_label(self.tab == tab, caption).clicked() {
                            self.change_tab(tab);
                        }
                    }
                });
        });
        ui.add_space(8.0);
        if let Some((mode, job)) = &self.job {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                line(
                    ui,
                    format!(
                        "{} · {} · {:.0}s",
                        mode.label(),
                        job.label,
                        job.started.elapsed().as_secs_f32()
                    ),
                    SILVER,
                    12.0,
                );
                if ui
                    .add_enabled(
                        !job.cancelling(),
                        Button::new(if job.cancelling() {
                            "Cancelling…"
                        } else {
                            "Cancel"
                        })
                        .small(),
                    )
                    .clicked()
                {
                    job.cancel();
                }
            });
            ui.add_space(5.0);
        }
        if let Some(error) = &self.preference_error {
            ui.label(label(error.as_str(), AMBER, 12.0));
        }
        if !self.notice.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(label(self.notice.clone(), SILVER, 12.0));
                if ui.small_button("Dismiss").clicked() {
                    self.notice.clear();
                }
            });
        }
        ScrollArea::vertical()
            .id_salt(("cybersecurity", self.tab.title()))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                match self.tab {
                    Tab::Overview => self.overview(ui, storage_busy, &mut action),
                    Tab::Files => self.files(ui),
                    Tab::Network => self.network(ui),
                    Tab::Applications => self.applications(ui),
                    Tab::System => self.system(ui),
                    Tab::Inbox => {
                        let latest = self.live.clone().or_else(|| self.manual.clone());
                        let caption = self.notifications.as_ref().map_or(
                            "Native alerts require a packaged macOS app.",
                            Notifications::caption,
                        );
                        let requestable = self
                            .notifications
                            .as_ref()
                            .is_some_and(Notifications::requestable);
                        action = self
                            .inbox
                            .render(ui, latest.as_deref(), progress, caption, requestable)
                            .map(PageAction::Inbox)
                            .or_else(|| action.take());
                    }
                    Tab::Investigations => self.investigations(ui, &mut action),
                }
            });
        self.access_dialog(&ctx, storage_busy);
        action
    }

    pub(crate) fn monitoring_preferences(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let mut monitor = self.inbox.monitoring();
        if ui
            .add_enabled(
                self.inbox.writable(),
                egui::Checkbox::new(&mut monitor, "Intelligent Monitoring"),
            )
            .on_hover_text("React to meaningful changes observed in periodic macOS samples")
            .changed()
        {
            self.inbox.set_monitoring(monitor);
            self.next_poll = None;
            if !monitor && let Some((Mode::Monitoring, job)) = &self.job {
                job.cancel();
            }
            ctx.request_repaint();
        }
        ui.collapsing("Resource limits", |ui| {
            let mut interval = self.interval();
            egui::ComboBox::from_id_salt("security-interval")
                .selected_text(format!("{interval} seconds"))
                .show_ui(ui, |ui| {
                    for value in [30, 45, 90] {
                        ui.selectable_value(&mut interval, value, format!("{value} seconds"));
                    }
                });
            if interval != self.interval() {
                self.edit_preferences(&ctx, PreferenceEdit::Interval(interval));
                self.next_poll = Some(Instant::now() + Duration::from_secs(interval));
            }
            let mut smaller_budget = self.settings().smaller_scan_budget;
            if ui
                .checkbox(&mut smaller_budget, "Use smaller file scan budgets")
                .changed()
            {
                self.edit_preferences(&ctx, PreferenceEdit::SmallerBudget(smaller_budget));
            }
        });
    }

    fn overview(&mut self, ui: &mut Ui, storage_busy: bool, action: &mut Option<PageAction>) {
        let blocked = self.busy() || storage_busy;
        full_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!blocked, visual::command(true, "Investigate Now"))
                    .on_hover_text("Run bounded local checks and open the Security Inbox")
                    .clicked()
                {
                    *action = Some(PageAction::Investigate);
                }
            });
            ui.collapsing("Scan options", |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (mode, description) in [
                        (
                            Mode::Quick,
                            "Processes, sockets, startup items and priority files",
                        ),
                        (
                            Mode::Deep,
                            "Quick checks plus more indexed files, signatures and ZIP members",
                        ),
                    ] {
                        if ui
                            .add_enabled(
                                !blocked,
                                visual::command(mode == Mode::Quick, mode.label()),
                            )
                            .on_hover_text(description)
                            .on_disabled_hover_text("Available when the current scan finishes")
                            .clicked()
                        {
                            *action = Some(PageAction::Scan(mode));
                        }
                    }
                })
            });
            if storage_busy {
                line(ui, "Security checks wait for the storage job", MUTED, 11.0);
            } else if self.inbox.monitoring() {
                let label = self.live.as_ref().map_or_else(
                    || format!("Sampling every {}s while open", self.interval()),
                    |report| {
                        format!(
                            "{}s cadence · Last sample {}",
                            self.interval(),
                            timestamp(report.finished)
                        )
                    },
                );
                line(ui, label, MUTED, 11.0);
            }
        });
        ui.horizontal_wrapped(|ui| {
            let (unread, attention, critical) = self.inbox.counts();
            if ui.button("Open Security Inbox").clicked() {
                self.open_inbox(None);
            }
            ui.label(label(
                format!("{unread} unread · {attention} need attention · {critical} critical"),
                if critical > 0 {
                    RED
                } else if attention > 0 {
                    AMBER
                } else {
                    SILVER
                },
                11.0,
            ));
        });
        ui.add_space(8.0);
        if let Some(report) = self.manual.clone().or_else(|| self.live.clone()) {
            let activity = self.live.clone().unwrap_or_else(|| report.clone());
            let summary = report.summary();
            let status = activity.summary();
            let attention = summary.attention;
            full_card(ui, |ui| {
                notice(
                    ui,
                    if attention == 0 {
                        "No findings require review in this snapshot"
                    } else {
                        "Findings require review"
                    },
                    &format!("{} · {}", report.mode.label(), timestamp(report.finished)),
                );
                ui.horizontal_wrapped(|ui| {
                    if ui.button(format!("{attention} to review")).clicked() {
                        self.change_tab(Tab::Investigations);
                    }
                    if ui
                        .button(format!("{} listeners", status.listeners))
                        .clicked()
                    {
                        self.change_tab(Tab::Network);
                        self.network_filter = 1;
                    }
                    if ui
                        .button(format!("{} nonlocal peers", status.nonlocal))
                        .clicked()
                    {
                        self.change_tab(Tab::Network);
                        self.network_filter = 2;
                    }
                    if ui
                        .button(format!("{} processes", status.processes))
                        .clicked()
                    {
                        self.change_tab(Tab::Applications);
                    }
                });
                ui.label(label(
                    format!("{} files hashed", summary.files),
                    MUTED,
                    11.0,
                ));
                if let Some(time) = report.index_time {
                    ui.label(label(
                        format!("Source index · {}", timestamp(time)),
                        MUTED,
                        11.0,
                    ));
                }
            });
            ui.add_space(8.0);
            if ui
                .selectable_label(self.show_coverage, "Scan coverage")
                .clicked()
            {
                self.show_coverage = !self.show_coverage;
            }
            if self.show_coverage {
                for sensor in &report.coverage {
                    let color = if sensor.state == CoverageState::Observed {
                        SILVER
                    } else {
                        AMBER
                    };
                    ui.label(label(sensor.sensor, color, 12.0).strong());
                    ui.label(label(sensor.detail.as_str(), MUTED, 11.0));
                }
                for check in report
                    .checks
                    .iter()
                    .filter(|c| c.state == security::CheckState::Unavailable)
                {
                    ui.label(label(format!("{} · unavailable", check.name), MUTED, 11.0));
                }
            }
            if let Some(changes) = &self.changes {
                ui.collapsing("Changes since the previous sample", |ui| {
                    for (name, counts) in [
                        ("Process records", changes.process_records),
                        ("Socket records", changes.socket_records),
                        ("Listeners", changes.listeners),
                    ] {
                        if let Some((added, missing)) = counts {
                            value(
                                ui,
                                name,
                                &format!(
                                    "{added} newly visible · {missing} absent in the latest sample"
                                ),
                            );
                        }
                    }
                    value(
                        ui,
                        "Startup and security settings",
                        &format!(
                            "{} observed entries changed · {} settings changed",
                            changes.changed_startup, changes.changed_settings
                        ),
                    );
                });
            }
        } else {
            visual::state(
                ui,
                "Ready for a security scan",
                "Run Quick Scan to inspect what is visible with your current access.",
            );
        }
        ui.add_space(5.0);
        ui.label(label(format!("Local detection rules {} · {} published SHA-256 indicators and the EICAR test file",
            security::RULE_VERSION, security::MALWARE_DIGESTS), MUTED, 11.0));
    }

    fn access_dialog(&mut self, ctx: &Context, storage_busy: bool) {
        if !self.show_access {
            return;
        }
        let mut shown = self.show_access;
        visual::dialog(ctx, "Security access", 520.0).open(&mut shown).show(ctx, |ui| {
            notice(ui, self.access_status(), "Open-GDU reads local evidence with the access macOS already allows.");
            ui.add_space(6.0);
            ui.label(label("In Privacy & Security, review Full Disk Access if protected folders were skipped. Keep it off if you only need the standard checks.", SILVER, 12.0));
            ui.label(label("Camera, microphone, screen recording and input activity from other apps remain unavailable to Open-GDU.", MUTED, 12.0));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(visual::command(true, "Open Privacy & Security")).clicked() {
                    match open_gdu::platform::open_full_disk_access() {
                        Ok(()) => {
                            self.edit_preferences(ctx, PreferenceEdit::AccessReviewed);
                            self.waiting_for_settings = true;
                            self.settings_unfocused = false;
                            self.show_access = false;
                        }
                        Err(_) => self.notice = "Open System Settings and choose Privacy & Security.".into(),
                    }
                }
                if ui.add_enabled(!storage_busy && !self.busy(), Button::new("Refresh visibility")).clicked() {
                    self.waiting_for_settings = false;
                    self.start(ctx, Mode::Monitoring, None);
                }
            });
            ui.label(label("macOS may require reopening Open-GDU after changing access.", MUTED, 11.0));
        });
        self.show_access &= shown;
    }

    fn files(&mut self, ui: &mut Ui) {
        let Some(report) = self.manual.clone() else {
            visual::state(
                ui,
                "File security has not been checked",
                "Run Quick Scan or Deep Scan to hash eligible files and review their evidence.",
            );
            return;
        };
        notice(
            ui,
            "Static file inspection",
            &format!(
                "{} hashed · {} skipped · {} read",
                report.files.len(),
                report.files_skipped,
                size(report.bytes_read)
            ),
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Filter file name or path")
                .desired_width(300.0),
        );
        let rows: Vec<_> = report
            .files
            .iter()
            .enumerate()
            .filter(|(_, file)| contains(&file.path.to_string_lossy(), self.query.trim()))
            .collect();
        rows_ui(ui, "security-files", rows.len(), |ui, row| {
            let (index, file) = rows[row];
            let name = file.path.file_name().unwrap_or_default().to_string_lossy();
            let text = format!("{name}    {} · {}", file.format, size(file.bytes));
            if row_button(ui, text, SILVER, self.selected == Some(index)) {
                self.selected = Some(index);
            }
        });
        if let Some(file) = self.selected.and_then(|index| report.files.get(index)) {
            full_card(ui, |ui| {
                file_details(ui, file);
                if ui.small_button("Reveal in Finder").clicked()
                    && let Err(error) = security::reveal_observation(file)
                {
                    self.notice = message(error);
                }
            });
        }
        if !report.file_issues.is_empty() {
            ui.collapsing("Skipped files", |ui| {
                for (path, reason) in &report.file_issues {
                    value(ui, &path.display().to_string(), reason);
                }
                if report.files_skipped > report.file_issues.len() {
                    line(
                        ui,
                        "More candidates were skipped or outside this scan’s limits.",
                        MUTED,
                        11.0,
                    );
                }
            });
        }
    }

    fn network(&mut self, ui: &mut Ui) {
        let Some(report) = self.live.clone().or_else(|| self.manual.clone()) else {
            visual::state(
                ui,
                "No socket snapshot yet",
                "Run Quick Scan to see user-visible TCP and UDP sockets.",
            );
            return;
        };
        notice(
            ui,
            "Observed TCP and UDP sockets",
            "Endpoints are numeric. Direction, traffic volume and reachability are unavailable. Blocking requires a signed macOS network filter.",
        );
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("socket-filter")
                .selected_text(
                    ["All sockets", "TCP listeners", "Nonlocal peers"][self.network_filter],
                )
                .show_ui(ui, |ui| {
                    for (index, title) in ["All sockets", "TCP listeners", "Nonlocal peers"]
                        .into_iter()
                        .enumerate()
                    {
                        ui.selectable_value(&mut self.network_filter, index, title);
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Filter process, address or port")
                    .desired_width(250.0),
            );
        });
        let term = self.query.trim();
        let rows: Vec<_> = report
            .sockets
            .iter()
            .enumerate()
            .filter(|(_, socket)| {
                (match self.network_filter {
                    1 => socket.listening(),
                    2 => socket.nonlocal_peer(),
                    _ => true,
                }) && (term.is_empty()
                    || contains(&socket.command, term)
                    || socket.local.display().contains(term)
                    || socket
                        .peer
                        .as_ref()
                        .is_some_and(|peer| peer.display().contains(term)))
            })
            .collect();
        rows_ui(ui, "security-sockets", rows.len(), |ui, row| {
            let (index, socket) = rows[row];
            let to = socket
                .peer
                .as_ref()
                .map_or_else(String::new, |peer| format!(" → {}", peer.display()));
            let state = socket.state.as_deref().unwrap_or("State unavailable");
            let text = format!(
                "{} · {} · {}{} · {}",
                socket.command,
                socket.protocol.label(),
                socket.local.display(),
                to,
                state
            );
            if row_button(ui, text, SILVER, self.selected == Some(index)) {
                self.selected = Some(index);
            }
        });
        if let Some(socket) = self.selected.and_then(|i| report.sockets.get(i)) {
            full_card(ui, |ui| {
                notice(
                    ui,
                    &format!("{} · PID {}", socket.command, socket.pid),
                    &format!(
                        "First seen {} · Last seen {}",
                        timestamp(socket.first_seen),
                        timestamp(socket.last_seen)
                    ),
                );
                if socket.owner_verified
                    && let Ok(index) = report
                        .processes
                        .binary_search_by_key(&socket.pid, |p| p.pid)
                {
                    let process = &report.processes[index];
                    if let Some(path) = &process.path {
                        value(ui, "Executable", &path.display().to_string());
                    }
                    if ui.small_button("Show process").clicked() {
                        self.change_tab(Tab::Applications);
                        self.selected = Some(index);
                    }
                }
                ui.label(label(
                    if socket.owner_verified {
                        "Process linked in this sample."
                    } else {
                        "The process could not be matched across collectors."
                    },
                    MUTED,
                    11.0,
                ));
            });
        }
        if let Some(source) = self.manual.as_ref() {
            ui.add_space(5.0);
            for check in source.checks.iter().filter(|c| is_network_check(c.name)) {
                value(ui, check.name, &check.detail);
            }
        }
    }

    fn applications(&mut self, ui: &mut Ui) {
        notice(
            ui,
            "Running processes",
            "macOS privacy grants and live camera, microphone and screen activity for other apps are unavailable here.",
        );
        let Some(report) = self.live.clone().or_else(|| self.manual.clone()) else {
            visual::state(
                ui,
                "No process snapshot yet",
                "Run Quick Scan to see process identity, resource use and associated sockets.",
            );
            return;
        };
        ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Filter process or PID")
                .desired_width(260.0),
        );
        let rows: Vec<_> = report
            .processes
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                contains(&p.name, self.query.trim())
                    || self.query.trim().parse::<u32>().ok() == Some(p.pid)
            })
            .collect();
        rows_ui(ui, "security-processes", rows.len(), |ui, row| {
            let (index, p) = rows[row];
            let cpu = p
                .cpu_percent
                .map_or_else(|| "—".into(), |percent| format!("{percent:.1}% CPU"));
            let text = format!(
                "{} · PID {} · {} · {} RAM",
                p.name,
                p.pid,
                cpu,
                p.resident_bytes.map_or_else(|| "—".into(), size)
            );
            if row_button(ui, text, SILVER, self.selected == Some(index)) {
                self.selected = Some(index);
            }
        });
        if let Some(process) = self.selected.and_then(|i| report.processes.get(i)) {
            full_card(ui, |ui| {
                notice(
                    ui,
                    &process.name,
                    &format!(
                        "PID {} · Parent {} · User ID {} · Started {}",
                        process.pid,
                        process.parent,
                        process.uid,
                        timestamp(process.started_unix)
                    ),
                );
                if let Some(path) = &process.path {
                    value(ui, "Executable", &path.display().to_string());
                    if let Some(observation) = self
                        .manual
                        .iter()
                        .flat_map(|r| &r.files)
                        .find(|f| &f.path == path)
                        && let Some(signature) = &observation.signature
                    {
                        value(ui, "Signature", signature.label());
                    }
                } else {
                    ui.label(label(
                        "Executable path unavailable for this process.",
                        MUTED,
                        12.0,
                    ));
                }
                let sockets = report
                    .sockets
                    .iter()
                    .filter(|s| s.owner_verified && s.pid == process.pid)
                    .count();
                ui.label(label(
                    format!("{sockets} socket records associated by PID"),
                    SILVER,
                    12.0,
                ));
            });
        }
    }

    fn system(&mut self, ui: &mut Ui) {
        let Some(report) = self.live.clone().or_else(|| self.manual.clone()) else {
            visual::state(
                ui,
                "No system snapshot yet",
                "Run Quick Scan to check startup files and supported macOS security settings.",
            );
            return;
        };
        full_card(ui, |ui| {
            notice(ui, "Security settings", &timestamp(report.finished));
            for check in report.checks.iter().filter(|c| !is_network_check(c.name)) {
                value(ui, check.name, &check.detail);
            }
        });
        ui.add_space(8.0);
        notice(
            ui,
            "Startup and persistence",
            "File presence is evidence of configuration. Activation and private system records are unavailable.",
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Filter startup item")
                .desired_width(260.0),
        );
        let rows: Vec<_> = report
            .startup
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                contains(&item.label, self.query.trim())
                    || contains(item.location, self.query.trim())
            })
            .collect();
        rows_ui(ui, "security-startup", rows.len(), |ui, row| {
            let (index, item) = rows[row];
            if row_button(
                ui,
                format!("{} · {}", item.label, item.location),
                SILVER,
                self.selected == Some(index),
            ) {
                self.selected = Some(index);
            }
        });
        if let Some(item) = self.selected.and_then(|i| report.startup.get(i)) {
            full_card(ui, |ui| {
                value(ui, "Configuration", &item.path.display().to_string());
                if let Some(program) = &item.program {
                    value(ui, "Configured executable", &program.display().to_string());
                }
                if let Some(time) = item.modified {
                    value(ui, "Modified", &timestamp(time));
                }
                if let Some(launch) = item.run_at_load {
                    value(ui, "Run at load", if launch { "Requested" } else { "Off" });
                }
            });
        }
    }

    fn investigations(&mut self, ui: &mut Ui, action: &mut Option<PageAction>) {
        let ctx = ui.ctx().clone();
        if let Some(report) = self.manual.clone().or_else(|| self.live.clone()) {
            ui.horizontal_wrapped(|ui| {
                let choices = [
                    "All severities",
                    "Requires Review or higher",
                    "Suspicious or higher",
                ];
                egui::ComboBox::from_id_salt("severity-filter")
                    .selected_text(choices[self.finding_filter])
                    .show_ui(ui, |ui| {
                        for (index, choice) in choices.into_iter().enumerate() {
                            ui.selectable_value(&mut self.finding_filter, index, choice);
                        }
                    });
                if ui
                    .add_enabled(self.export.is_none(), Button::new("Export Report"))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_file_name("open-gdu-security-report.json")
                        .save_file()
                {
                    let report = report.clone();
                    self.export = Some(Job::spawn(&ctx, "Saving local report", move |_, _| {
                        security::export(&report, &path).map_err(message)
                    }));
                }
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Filter finding title or evidence")
                    .desired_width(300.0),
            );
            let floor = [
                Severity::Informational,
                Severity::Review,
                Severity::Suspicious,
            ][self.finding_filter];
            let rows: Vec<_> = report
                .findings
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    f.severity >= floor
                        && (contains(f.title, self.query.trim())
                            || contains(&f.evidence, self.query.trim()))
                })
                .collect();
            rows_ui(ui, "security-findings", rows.len(), |ui, row| {
                let (index, finding) = rows[row];
                let target = finding
                    .path
                    .as_ref()
                    .and_then(|path| path.file_name())
                    .map_or_else(String::new, |name| format!(" · {}", name.to_string_lossy()));
                let text = format!("{} · {}{target}", finding.severity.label(), finding.title);
                if row_button(
                    ui,
                    text,
                    severity_color(finding.severity),
                    self.selected == Some(index),
                ) {
                    self.selected = Some(index);
                }
            });
            if let Some((index, finding)) = self
                .selected
                .and_then(|i| report.findings.get(i).map(|f| (i, f)))
            {
                full_card(ui, |ui| {
                    notice(
                        ui,
                        finding.title,
                        &format!(
                            "{} · {} confidence · {}",
                            finding.severity.label(),
                            finding.confidence.label(),
                            timestamp(finding.observed)
                        ),
                    );
                    value(ui, "Observed", &finding.evidence);
                    value(ui, "Detection method", finding.rule.method());
                    value(ui, "Possible explanation", finding.rule.alternative());
                    value(ui, "Next step", finding.rule.next_step());
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Investigate with AI").clicked() {
                            *action = Some(PageAction::Ask(format!(
                                "Use the local cybersecurity tools to explain finding {} from security snapshot {} and suggest safe next steps.", index + 1, report.id
                            )));
                        }
                        if let Some(source) = finding.source {
                            ui.hyperlink_to("Detection reference", source);
                        }
                    });
                });
            }
        }
        ui.add_space(8.0);
        full_card(ui, |ui| {
            notice(
                ui,
                "Previous security scans",
                "Local summaries are saved after manual scans.",
            );
            let history = &self.settings().history;
            if history.is_empty() {
                line(ui, "No saved scans.", MUTED, 12.0);
            }
            for entry in history.iter().take(8) {
                ui.label(label(
                    format!(
                        "{} · {} · {} files · {} findings · {} listeners",
                        timestamp(entry.finished),
                        entry.mode.label(),
                        entry.files,
                        entry.findings,
                        entry.listeners
                    ),
                    SILVER,
                    12.0,
                ));
            }
        });
    }
}

fn is_network_check(name: &str) -> bool {
    matches!(
        name,
        "Network interfaces"
            | "DNS resolver snapshot"
            | "Proxy configuration"
            | "Network connection services"
    )
}

fn contains(haystack: &str, needle: &str) -> bool {
    needle.is_empty()
        || haystack
            .as_bytes()
            .windows(needle.len())
            .any(|c| c.eq_ignore_ascii_case(needle.as_bytes()))
}

pub(crate) fn timestamp(seconds: i64) -> String {
    open_gdu::model::utc_second(seconds).unwrap_or_else(|| "Time unavailable".into())
}

fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Informational => SILVER,
        Severity::Review | Severity::Suspicious => AMBER,
        Severity::HighRisk | Severity::Confirmed => RED,
    }
}

fn rows_ui(ui: &mut Ui, id: &str, count: usize, mut draw: impl FnMut(&mut Ui, usize)) {
    if count == 0 {
        ui.label(label("No matching records in this snapshot.", MUTED, 12.0));
        return;
    }
    ui.label(label(format!("{count} records"), MUTED, 11.0));
    ScrollArea::vertical()
        .id_salt(id)
        .max_height(310.0)
        .auto_shrink([false, true])
        .show_rows(ui, 28.0, count, |ui, range| {
            for row in range {
                ui.push_id(row, |ui| draw(ui, row));
            }
        });
}

pub(crate) fn row_button(ui: &mut Ui, text: String, color: Color32, selected: bool) -> bool {
    let text = open_gdu::inspection::clean(&text, 520).replace(['\n', '\t'], " ");
    ui.add_sized(
        [ui.available_width(), 28.0],
        Button::selectable(
            selected,
            (label(text.clone(), color, 12.0), egui::Atom::grow()),
        )
        .truncate(),
    )
    .on_hover_text(text)
    .clicked()
}

fn value(ui: &mut Ui, label_text: &str, detail: &str) {
    let name = open_gdu::inspection::clean(label_text, 480);
    let detail = open_gdu::inspection::clean(detail, 4096);
    ui.label(label(name, WHITE, 12.0).strong());
    ui.add(egui::Label::new(label(detail, SILVER, 12.0)).wrap());
}

fn file_details(ui: &mut Ui, file: &FileObservation) {
    value(ui, "Path", &file.path.display().to_string());
    value(
        ui,
        "Metadata",
        &format!(
            "{} · {} · UID {} · Mode {:04o}",
            file.format,
            size(file.bytes),
            file.owner_uid,
            file.permissions
        ),
    );
    if let Some(hash) = &file.sha256 {
        value(ui, "SHA-256", hash);
    }
    if let Some(signature) = &file.signature {
        value(ui, "Signature", signature.label());
    }
    if let Some(provenance) = file.download_provenance {
        value(
            ui,
            "Download quarantine attribute",
            if provenance { "Present" } else { "Absent" },
        );
    }
    if let Some(archive) = &file.archive {
        value(ui, "Archive", archive);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repaired_security_preferences_retry_pending_edits_once() {
        const CHILD: &str = "OPEN_GDU_TEST_SECURITY_REPAIR";
        if std::env::var_os(CHILD).is_none() {
            let fixture = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "security_view::tests::repaired_security_preferences_retry_pending_edits_once",
                ])
                .env(CHILD, "1")
                .env("OPEN_GDU_DATA", fixture.path().canonicalize().unwrap())
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let dir = open_gdu::history::data_dir().unwrap();
        let file = dir.join("security.json");
        assert!(!file.exists());
        std::fs::write(&file, "broken fixture").unwrap();
        let ctx = Context::default();
        let mut ui = SecurityUi::default();
        let finish = |ui: &mut SecurityUi| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while ui.save.is_some() {
                ui.poll_preferences(&ctx);
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        ui.edit_preferences(&ctx, PreferenceEdit::SmallerBudget(true));
        finish(&mut ui);
        assert_eq!(ui.edits.len(), 1);
        assert!(ui.preference_error.is_some());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "broken fixture");
        ui.refresh_preferences();
        ui.poll_preferences(&ctx);
        assert!(ui.save.is_none());
        std::fs::write(&file, r#"{"interval_seconds":90}"#).unwrap();
        ui.refresh_preferences();
        ui.poll_preferences(&ctx);
        assert!(ui.save.is_some());
        finish(&mut ui);
        assert!(ui.edits.is_empty());
        assert!(ui.preference_error.is_none());
        let saved = Preferences::load().unwrap();
        assert_eq!(saved.interval_seconds, Some(90));
        assert!(saved.smaller_scan_budget);
        ui.refresh_preferences();
        ui.poll_preferences(&ctx);
        assert!(ui.save.is_none());
    }

    #[test]
    fn quitting_flushes_inflight_and_pending_security_preferences() {
        let _fixture = std::env::var_os("OPEN_GDU_DATA").expect("Use the disposable test profile");
        let ctx = Context::default();
        let original = Preferences::load().unwrap();
        let mut ui = SecurityUi::default();
        let interval = if original.interval_seconds == Some(90) {
            30
        } else {
            90
        };
        ui.edit_preferences(&ctx, PreferenceEdit::Interval(interval));
        ui.edit_preferences(
            &ctx,
            PreferenceEdit::SmallerBudget(!original.smaller_scan_budget),
        );
        assert_eq!(ui.save.as_ref().unwrap().0, 1);
        assert_eq!(ui.edits.len(), 2);
        ui.finish_saves().unwrap();
        let saved = Preferences::load().unwrap();
        assert_eq!(saved.interval_seconds, Some(interval));
        assert_eq!(saved.smaller_scan_budget, !original.smaller_scan_budget);
    }

    #[test]
    fn evidence_rows_begin_at_the_left_edge() {
        let ctx = Context::default();
        let mut frame = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(800.0, 620.0),
                )),
                ..Default::default()
            },
            |ui| {
                row_button(ui, "Fixture evidence".into(), SILVER, false);
            },
        );
        frame.textures_delta.clear();
        assert!(frame.shapes.iter().any(|clipped| matches!(&clipped.shape,
            egui::Shape::Text(text) if text.galley.job.text == "Fixture evidence"
                && text.visual_bounding_rect().left() < 60.0)));
    }

    #[test]
    fn opening_security_page_exposes_scan_and_single_access_entry_without_a_job() {
        let ctx = Context::default();
        for width in [430.0, 1_050.0] {
            let mut page = SecurityUi {
                preferences: Some(Preferences::default()),
                ..Default::default()
            };
            let mut frame = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 720.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    assert!(page.render(ui, false, None).is_none());
                },
            );
            frame.textures_delta.clear();
            for label in [
                "Enable Security Access",
                "Investigate Now",
                "Security Inbox",
                "Findings",
            ] {
                assert!(
                    frame.shapes.iter().any(|clipped| matches!(&clipped.shape,
                        egui::Shape::Text(text) if text.galley.job.text == label)),
                    "{label} was missing in the {width}-point view",
                );
            }
            assert!(!page.busy() && !page.inbox.monitoring());
            assert!(page.manual.is_none());
        }
    }
}
