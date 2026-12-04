use crate::{
    app::{Job, label},
    charts::{AMBER, GREEN, MUTED, RED, SILVER, WHITE},
    visual::{full_card, line},
};
use eframe::egui::{self, Button, Context, ScrollArea, Ui};
use open_gdu::{
    model::now,
    security::{
        self, Report, Severity,
        inbox::{self, Category, Disposition, Inbox, Sample},
    },
};
use std::{
    fs::File,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum Filter {
    #[default]
    All,
    Unread,
    Attention,
    InProgress,
    Resolved,
}

impl Filter {
    const ALL: [(Self, &'static str); 5] = [
        (Self::All, "All"),
        (Self::Unread, "Unread"),
        (Self::Attention, "Attention"),
        (Self::InProgress, "In progress"),
        (Self::Resolved, "Resolved"),
    ];
}

#[derive(Default)]
pub struct InboxUi {
    pub(crate) model: Inbox,
    initialized: bool,
    load_failed: bool,
    reload_pending: bool,
    load: Option<Job<(Inbox, Option<File>)>>,
    lease: Option<std::sync::Arc<File>>,
    save: Option<Job<()>>,
    dirty: bool,
    save_failed: bool,
    error: String,
    active: Option<u64>,
    filter: Filter,
    search: String,
    severity: Option<Severity>,
    category: Option<Category>,
    oldest: bool,
    clear: bool,
    last_prune: Option<Instant>,
    pending_alert: Option<u64>,
    sample: Option<Sample>,
}

pub enum Action {
    Ask(crate::assistant::SecurityCase),
    AuthorizeAlerts,
    ReviewAccess,
    Recheck(u64),
    Cleared,
}

impl InboxUi {
    pub fn ready(&self) -> bool {
        self.initialized
    }
    pub fn writable(&self) -> bool {
        self.lease.is_some()
    }

    pub fn monitoring(&self) -> bool {
        self.model.monitoring && self.writable()
    }

    pub fn set_monitoring(&mut self, monitoring: bool) {
        if self.writable() && self.model.monitoring != monitoring {
            self.model.monitoring = monitoring;
            self.dirty = true;
        }
    }

    pub(crate) fn schedule_load(&mut self, ctx: &Context) {
        if self.load.is_none() {
            self.load = Some(Job::spawn(ctx, "Opening Security Inbox", |_, _| {
                Inbox::load().map_err(|_| {
                    "Could not open local inbox data. Existing data was preserved.".into()
                })
            }));
        } else {
            self.reload_pending = true;
        }
    }

    pub(crate) fn tick(&mut self, ctx: &Context) {
        if !self.initialized && self.load.is_none() {
            self.schedule_load(ctx);
        }
        if let Some(result) = self.load.as_mut().and_then(Job::poll) {
            self.load = None;
            self.initialized = true;
            self.load_failed = result.is_err();
            match result {
                Ok((inbox, lease)) => self.apply_loaded(inbox, lease),
                Err(error) => self.error = error,
            }
            if std::mem::take(&mut self.reload_pending) && !self.writable() {
                self.schedule_load(ctx);
            }
        }
        if let Some(result) = self.save.as_mut().and_then(Job::poll) {
            self.save = None;
            self.save_failed = result.is_err();
            if let Err(error) = result {
                self.error = error;
            } else {
                self.error.clear();
            }
        }
        if self
            .last_prune
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(3600))
        {
            let pruned = self.model.prune(now());
            self.dirty |= pruned && self.writable();
            self.last_prune = Some(Instant::now());
        }
        if self.writable()
            && !self.model.events.is_empty()
            && let Some(last) = self.last_prune
        {
            ctx.request_repaint_after(Duration::from_secs(3600).saturating_sub(last.elapsed()));
        }
        self.start_save(ctx);
    }

    fn apply_loaded(&mut self, mut inbox: Inbox, lease: Option<File>) {
        self.lease = lease.map(std::sync::Arc::new);
        let alert = self
            .sample
            .as_ref()
            .filter(|_| self.lease.is_some())
            .and_then(|sample| {
                let (changed, alert) = inbox.record(sample, now());
                self.dirty |= changed && self.lease.is_some();
                alert
            });
        self.pending_alert = self.writable().then_some(alert).flatten();
        self.model = inbox;
        self.mark_read();
        self.last_prune = None;
        self.error = if self.writable() {
            String::new()
        } else {
            "Another Open-GDU window is managing the inbox. This view is read-only.".into()
        };
    }

    fn start_save(&mut self, ctx: &Context) {
        if self.dirty
            && self.save.is_none()
            && let Some(lease) = self.lease.clone()
        {
            self.dirty = false;
            let state = self.model.clone();
            self.save = Some(Job::spawn(ctx, "Saving Security Inbox", move |_, _| {
                let _lease = lease;
                state.save().map_err(|_| {
                    "Could not save Security Inbox changes. Retry from the inbox.".into()
                })
            }));
        }
    }

    pub(crate) fn finish_saves(&mut self) -> Result<(), String> {
        if !self.writable() {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let timed_out =
            || "The Security Inbox save did not finish before the app closed.".to_owned();
        if let Some(in_flight) = self.save.take() {
            // Never race a newer atomic replacement against an older writer.
            self.save_failed = in_flight
                .wait_until(deadline)
                .ok_or_else(timed_out)?
                .is_err();
        }
        self.dirty |= self.save_failed;
        if self.dirty && Instant::now() < deadline {
            self.start_save(&Context::default());
            if let Some(final_save) = self.save.take() {
                final_save.wait_until(deadline).ok_or_else(timed_out)??;
                self.save_failed = false;
            }
        }
        if self.dirty {
            return Err(timed_out());
        }
        Ok(())
    }

    pub(crate) fn record(&mut self, sample: Sample) {
        if self.writable() {
            let (changed, alert) = self.model.record(&sample, now());
            self.dirty |= changed;
            self.pending_alert = alert.or(self.pending_alert);
        }
        self.sample = Some(sample);
    }

    pub(crate) fn alert(&mut self) -> Option<u64> {
        // Wait for the snapshot carrying the notification target to commit.
        if self.dirty || self.save.is_some() || !self.error.is_empty() {
            return None;
        }
        let id = self.pending_alert.take()?;
        let floor = self.model.minimum_alert?;
        self.model
            .find(id)
            .filter(|event| {
                event.unread
                    && event.disposition == Disposition::Open
                    && event.observation.severity >= floor
            })
            .map(|_| id)
    }

    pub(crate) fn open(&mut self, id: Option<u64>) {
        self.filter = Filter::All;
        self.search.clear();
        self.severity = None;
        self.category = None;
        self.active = id;
        self.mark_read();
    }

    pub(crate) fn attention_count(&self) -> Option<usize> {
        (self.ready() && !self.load_failed && !self.save_failed && self.load.is_none()).then(|| {
            self.model
                .events
                .iter()
                .filter(|event| event.attention())
                .count()
        })
    }

    pub(crate) fn open_attention(&mut self) {
        self.open(None);
        self.filter = Filter::Attention;
    }

    fn mark_read(&mut self) {
        let writable = self.writable();
        if writable
            && let Some(event) = self.active.and_then(|id| self.model.find_mut(id))
            && event.unread
        {
            event.unread = false;
            self.dirty = true;
        }
    }

    pub(crate) fn save_assessment(&mut self, id: u64, revision: u32, text: &str) -> bool {
        let saved = self.writable() && self.model.assessment(id, revision, text, now());
        self.dirty |= saved;
        saved
    }

    pub(crate) fn counts(&self) -> (usize, usize, usize) {
        (
            self.model.unread(),
            self.model.events.iter().filter(|e| e.attention()).count(),
            self.model
                .events
                .iter()
                .filter(|e| e.attention() && e.observation.severity == Severity::Confirmed)
                .count(),
        )
    }

    pub fn render(
        &mut self,
        ui: &mut Ui,
        latest: Option<&Report>,
        progress: Option<(u64, &'static str)>,
        notification: &str,
        requestable: bool,
    ) -> Option<Action> {
        let mut action = None;
        if !self.ready() {
            ui.spinner();
            ui.label("Opening Security Inbox…");
            return None;
        }
        if !self.error.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(label(self.error.clone(), AMBER, 11.0));
                if self.load.is_none() && ui.small_button("Retry").clicked() {
                    if self.writable() {
                        self.dirty = true;
                    } else {
                        self.schedule_load(ui.ctx());
                    }
                }
            });
        }
        if self.load_failed {
            return self.preferences(ui, notification, requestable);
        }
        if self.model.events.is_empty() {
            ui.label("No findings in the local inbox.");
            return self.preferences(ui, notification, requestable);
        }
        let counts = self.counts();
        full_card(ui, |ui| {
            ui.columns(3, |columns| {
                for (column, (caption, count, tint)) in columns.iter_mut().zip([
                    ("Unread", counts.0, WHITE),
                    ("Needs attention", counts.1, AMBER),
                    ("Critical", counts.2, RED),
                ]) {
                    column.label(label(caption, SILVER, 11.0));
                    column.label(
                        label(
                            count.to_string(),
                            if count == 0 { SILVER } else { tint },
                            21.0,
                        )
                        .strong(),
                    );
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            for (mode, label) in Filter::ALL {
                ui.selectable_value(&mut self.filter, mode, label);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search security events")
                    .desired_width(210.0)
                    .char_limit(128),
            );
            ui.menu_button("Filter and sort", |ui| {
                ui.menu_button(
                    self.category.map_or("All categories", Category::label),
                    |ui| {
                        ui.selectable_value(&mut self.category, None, "All categories");
                        for cat in Category::ALL {
                            ui.selectable_value(&mut self.category, Some(cat), cat.label());
                        }
                    },
                );
                ui.menu_button(
                    self.severity
                        .map_or("All severities", inbox::severity_label),
                    |ui| {
                        ui.selectable_value(&mut self.severity, None, "All severities");
                        for sev in [
                            Severity::Informational,
                            Severity::Review,
                            Severity::Suspicious,
                            Severity::Confirmed,
                        ] {
                            ui.selectable_value(
                                &mut self.severity,
                                Some(sev),
                                inbox::severity_label(sev),
                            );
                        }
                    },
                );
                ui.checkbox(&mut self.oldest, "Oldest observations first");
            });
        });
        let query = self.search.trim().to_lowercase();
        let mut matches: Vec<_> = self
            .model
            .events
            .iter()
            .filter(|e| {
                let include = match self.filter {
                    Filter::All => true,
                    Filter::Unread => e.unread,
                    Filter::Attention => e.attention(),
                    Filter::InProgress => progress.is_some_and(|(id, _)| e.id == id),
                    Filter::Resolved => e.disposition.resolved(),
                };
                let o = &e.observation;
                let category = inbox::category(o.rule);
                include
                    && self.severity.is_none_or(|severity| {
                        inbox::severity_label(severity) == inbox::severity_label(o.severity)
                    })
                    && self.category.is_none_or(|selected| selected == category)
                    && (query.is_empty()
                        || o.title.to_lowercase().contains(&query)
                        || category.label().to_lowercase().contains(&query)
                        || o.pid.is_some_and(|pid| pid.to_string() == query)
                        || o.port.is_some_and(|port| port.to_string() == query))
            })
            .collect();
        if self.oldest {
            matches.sort_by_key(|e| (e.last, e.id));
        } else {
            matches.sort_by_key(|e| std::cmp::Reverse((e.unread, e.last, e.id)));
        }
        let mut selected = None;
        if matches.is_empty() {
            line(ui, "No events match these filters.", MUTED, 11.0);
        }
        ScrollArea::vertical()
            .id_salt("security-inbox-events")
            .max_height(260.0)
            .auto_shrink([false, true])
            .show_rows(ui, 48.0, matches.len(), |ui, range| {
                for event in &matches[range] {
                    let severity = event.observation.severity;
                    let title = format!(
                        "{}{}   ·   {}",
                        if event.unread { "● " } else { "" },
                        event.observation.title,
                        inbox::severity_label(severity)
                    );
                    let clicked = crate::security_view::row_button(
                        ui,
                        title,
                        color(severity),
                        self.active == Some(event.id),
                    );
                    line(
                        ui,
                        format!(
                            "{} · {} · {}",
                            crate::security_view::timestamp(event.last),
                            target(event.observation.pid, event.observation.port),
                            event.disposition.label()
                        ),
                        MUTED,
                        10.5,
                    );
                    if clicked {
                        selected = Some(event.id);
                    }
                }
            });
        if let Some(id) = selected {
            self.active = if self.active == Some(id) {
                None
            } else {
                Some(id)
            };
            self.mark_read();
        }
        if let Some(id) = self.active {
            if self.model.find(id).is_some() {
                action = self.detail(ui, id, latest, progress);
            } else if self.load.is_none() {
                line(
                    ui,
                    "This event is outside the stored inbox history.",
                    MUTED,
                    11.0,
                );
            }
        }
        self.preferences(ui, notification, requestable).or(action)
    }

    fn detail(
        &mut self,
        ui: &mut Ui,
        id: u64,
        report: Option<&Report>,
        progress: Option<(u64, &'static str)>,
    ) -> Option<Action> {
        let event = self.model.find(id)?;
        let o = &event.observation;
        let writing = self.writable();
        let pending = progress.filter(|(at, _)| *at == id).map(|(_, p)| p);
        let mut mark = false;
        let mut decision = None;
        let mut refresh = false;
        let mut access = false;
        let mut reveal_error = false;
        let mut ask = None;
        full_card(ui, |ui| {
            ui.label(label(o.title.as_str(), WHITE, 17.0).strong());
            ui.label(label(
                format!(
                    "{} · {} confidence · {}",
                    inbox::severity_label(o.severity),
                    o.confidence.label(),
                    event.disposition.label()
                ),
                color(o.severity),
                11.0,
            ));
            ui.weak(format!(
                "{} · First {} · Latest {}",
                target(o.pid, o.port),
                open_gdu::model::utc_minute(event.first),
                open_gdu::model::utc_minute(event.last)
            ));
            ui.add_space(5.);
            ui.label(label("What was observed", WHITE, 12.).strong());
            ui.label(plain(o.rule));
            ui.label(label(o.rule.alternative(), SILVER, 11.5));
            ui.add_space(4.);
            ui.label(label("What to do next", WHITE, 12.).strong());
            let next_step = match (o.rule, o.title.as_str()) {
                (security::Rule::SecuritySettingOff, "FileVault") => {
                    "Open System Settings › Privacy & Security › FileVault and check whether disk encryption should be enabled on this Mac."
                }
                _ => o.rule.next_step(),
            };
            ui.label(label(next_step, GREEN, 12.));
            if let Some(status) = pending {
                ui.label(label(status, GREEN, 11.0));
            }
            if let Some(text) = &event.analysis {
                ui.separator();
                ui.label(
                    label(
                        "AI assessment · review against local evidence",
                        SILVER,
                        11.0,
                    )
                    .strong(),
                );
                ui.add(egui::Label::new(text).selectable(true));
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        writing && pending.is_none() && !event.disposition.resolved(),
                        Button::new("Review with AI…"),
                    )
                    .clicked()
                {
                    ask = Some(Action::Ask(crate::assistant::SecurityCase {
                        id,
                        revision: event.revision,
                        facts: event.disclosure(),
                    }));
                }
                if ui
                    .add_enabled(
                        writing,
                        Button::new(if event.unread {
                            "Mark read"
                        } else {
                            "Mark unread"
                        }),
                    )
                    .clicked()
                {
                    mark = true;
                }
                ui.add_enabled_ui(writing, |ui| {
                    ui.menu_button("Manage event", |ui| {
                        if ui.button("Review macOS permissions").clicked() {
                            access = true;
                            ui.close();
                        }
                        if ui.button("Recheck with a local scan").clicked() {
                            refresh = true;
                            ui.close();
                        }
                        for (status, caption) in [
                            (Disposition::Open, "Reopen"),
                            (Disposition::Dismissed, "Dismiss · keep open"),
                            (
                                Disposition::RiskAcknowledged,
                                "Resolve as acknowledged risk",
                            ),
                            (Disposition::Expected, "Mark verified listener as expected"),
                        ] {
                            if (status != Disposition::Expected || event.can_trust())
                                && status != event.disposition
                                && ui.button(caption).clicked()
                            {
                                decision = Some(status);
                                ui.close();
                            }
                        }
                    });
                });
            });
            ui.collapsing("Technical evidence", |ui| {
                ui.label(format!("{} recorded observations",event.count));
                ui.label("Collector coverage excludes private permission grants and actual camera, microphone, screen and keyboard activity.");
                ui.label(o.rule.method());
                for (caption, observed) in [
                    (
                        "Matching executable in a collected process snapshot",
                        o.links.process,
                    ),
                    ("Verified listener beyond loopback", o.links.listener),
                    (
                        "Verified socket with a nonlocal peer",
                        o.links.external_peer,
                    ),
                    ("Indexed startup entry or matching program", o.links.startup),
                    ("Bounded static file observation", o.links.inspected_file),
                ] {
                    ui.label(format!(
                        "{caption} · {}",
                        if observed {
                            "observed"
                        } else {
                            "not established"
                        }
                    ));
                }
                if o.links.limited_network {
                    ui.label("Network visibility was limited or unavailable.");
                }
                if let (Some(report), Some(sample)) = (report, &self.sample)
                    && let Some(current) = sample.observations.iter().find(|current| {
                        self.model
                            .matching(&current.finding)
                            .is_some_and(|entry| entry.id == id)
                    })
                {
                    if let Some(f) = current.report_number.and_then(|n| report.findings.get(n)) {
                        ui.label(f.evidence.escape_debug().to_string());
                        if let Some(url) = f.source {
                            ui.hyperlink_to("Detection reference", url);
                        }
                        if let Some(file) = f
                            .path
                            .as_ref()
                            .and_then(|path| report.files.iter().find(|item| &item.path == path))
                            && ui.small_button("Reveal verified file in Finder").clicked()
                        {
                            reveal_error = security::reveal_observation(file).is_err();
                        }
                    }
                    if let Some(process) = current
                        .finding
                        .pid
                        .and_then(|pid| report.processes.iter().find(|p| p.pid == pid))
                        && let Some(path) = &process.path
                    {
                        ui.label(format!(
                            "Current sample executable · {}",
                            path.to_string_lossy().escape_debug()
                        ));
                    }
                }
            });
            ui.collapsing("Observation timeline", |ui| {
                if event.earlier_changes_trimmed {
                    ui.label(label(
                        "The first observation and most recent changes are retained.",
                        MUTED,
                        10.5,
                    ));
                }
                for (at, change) in &event.timeline {
                    ui.label(format!(
                        "{} · {}",
                        crate::security_view::timestamp(*at),
                        change.label()
                    ));
                }
            });
        });
        if mark && let Some(event) = self.model.find_mut(id) {
            event.unread = !event.unread;
            self.dirty = true;
        }
        if let Some(action) = decision {
            self.dirty |= self.model.decide(id, action, now());
        }
        if reveal_error {
            self.error =
                "Could not reveal the file. Collect a new static observation before trying again."
                    .into();
        }
        if access {
            Some(Action::ReviewAccess)
        } else if refresh {
            Some(Action::Recheck(id))
        } else {
            ask
        }
    }

    fn preferences(
        &mut self,
        ui: &mut Ui,
        notification: &str,
        requestable: bool,
    ) -> Option<Action> {
        let mut result = None;
        ui.collapsing("Alerts and local history", |ui| {
            let writable = self.writable();
            ui.label(label(notification, MUTED, 11.0));
            if writable && requestable && self.model.minimum_alert.is_some() && ui.button("Request macOS notification access").clicked() { result = Some(Action::AuthorizeAlerts); }
            ui.add_enabled_ui(writable, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let previous = (self.model.days, self.model.minimum_alert);
                    egui::ComboBox::from_id_salt("history-retention").selected_text(format!("Keep {} days", self.model.days)).show_ui(ui, |ui| {
                        for days in inbox::RETENTION { ui.selectable_value(&mut self.model.days, days, format!("Keep {days} days")); }
                    });
                    egui::ComboBox::from_id_salt("alert-floor")
                        .selected_text(self.model.minimum_alert.map_or("Notifications off", inbox::severity_label))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.model.minimum_alert, None, "Notifications off");
                            for level in [Severity::Informational, Severity::Review, Severity::Suspicious, Severity::Confirmed] {
                                ui.selectable_value(&mut self.model.minimum_alert, Some(level), format!("{} and above", inbox::severity_label(level)));
                            }
                        });
                    if previous != (self.model.days, self.model.minimum_alert) {
                        self.model.prune(now());
                        if self.model.minimum_alert.is_none() { self.pending_alert = None; }
                        self.dirty = true;
                    }
                    if ui.button("Clear inbox history…").clicked() { self.clear = true; }
                });
            });
            if self.clear {
                ui.label("Remove the saved incident records and AI assessments from this Mac? Monitoring can record future observations.");
                ui.horizontal(|ui| {
                    if ui.add_enabled(writable, Button::new(label("Clear local history", RED, 12.0))).clicked() {
                        self.model.events.clear(); self.active = None; self.pending_alert = None; self.dirty = true; self.clear = false; result = Some(Action::Cleared);
                    }
                    if ui.button("Keep history").clicked() { self.clear=false; }
                });
            }
        });
        result
    }
}

fn target(pid: Option<u32>, port: Option<u16>) -> String {
    match (pid, port) {
        (Some(p), Some(port)) => format!("PID {p} · TCP {port}"),
        (Some(p), None) => format!("PID {p} at observation"),
        (None, Some(port)) => format!("TCP port {port}"),
        _ => "Local snapshot".into(),
    }
}

fn color(severity: Severity) -> egui::Color32 {
    match severity {
        Severity::Informational => SILVER,
        Severity::Review | Severity::Suspicious | Severity::HighRisk => AMBER,
        Severity::Confirmed => RED,
    }
}

fn plain(rule: security::Rule) -> &'static str {
    use security::Rule::*;
    match rule {
        TestFile => "The file matched the standard benign scanner test digest.",
        PublishedDigest => {
            "The file’s bytes matched a published indicator. The sample does not establish that it ran."
        }
        InvalidSignature => "macOS could not validate the executable’s code signature.",
        TemporaryLaunchTarget => {
            "A startup item points to a program in a temporary location. Review the program and why it starts."
        }
        PublicListener => {
            "An identified process was accepting TCP connections beyond loopback. Reachability is unknown."
        }
        SecuritySettingOff => {
            "A read-only macOS check reported that this security setting was disabled."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn incident_inbox() -> Inbox {
        serde_json::from_value(json!({
            "next_id":7,"minimum_alert":"review","events":[{
                "id":7,"first":42,"last":42,"count":1,"unread":true,"disposition":"Open","revision":1,
                "observation":{"key":([0;16]),"version":([0;16]),"rule":"SecuritySettingOff","title":"Fixture setting",
                    "severity":"review","confidence":"High","time":42,"links":{
                        "process":false,"listener":false,"external_peer":false,"startup":false,
                        "inspected_file":false,"limited_network":false
                    }},
                "timeline":[[42,"FirstSeen"]],"reviewed":42
            }]
        })).unwrap()
    }

    #[test]
    fn attention_summary_distinguishes_unavailable_and_read_only_inboxes() {
        let mut ui = InboxUi::default();
        assert_eq!(ui.attention_count(), None);
        ui.initialized = true;
        ui.load_failed = true;
        assert_eq!(ui.attention_count(), None);
        ui.load_failed = false;
        ui.apply_loaded(incident_inbox(), None);
        assert!(!ui.writable());
        assert_eq!(ui.attention_count(), Some(1));
        ui.open_attention();
        assert!(ui.filter == Filter::Attention);
        assert_eq!(ui.model.unread(), 1);
    }

    #[test]
    fn change_during_initial_inbox_read_is_loaded_after_the_stale_result() {
        let _fixture = std::env::var_os("OPEN_GDU_DATA").expect("Use the disposable test profile");
        let ctx = Context::default();
        let (current, lease) = Inbox::load().unwrap();
        let _writer = lease.expect("fixture writer");
        let mut stale = current.clone();
        let expected = current.monitoring;
        stale.monitoring = !expected;
        let mut ui = InboxUi {
            load: Some(Job::spawn(&ctx, "Fixture stale read", move |_, _| {
                Ok((stale, None))
            })),
            ..Default::default()
        };
        ui.schedule_load(&ctx);
        ui.schedule_load(&ctx);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            ui.tick(&ctx);
            if ui.ready() && ui.load.is_none() {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(ui.model.monitoring, expected);
        assert!(!ui.writable() && !ui.reload_pending);
    }

    #[test]
    fn notification_opened_while_loading_marks_the_exact_incident_read() {
        let lock = tempfile::tempfile().unwrap();
        let mut ui = InboxUi::default();
        ui.open(Some(7));
        ui.apply_loaded(incident_inbox(), Some(lock));
        assert_eq!(ui.active, Some(7));
        assert_eq!(ui.model.unread(), 0);
        assert!(ui.dirty);
        assert_eq!(ui.model.find(7).unwrap().disposition, Disposition::Open);
    }

    #[test]
    fn pending_alerts_respect_the_current_incident_and_preferences() {
        let mut ui = InboxUi {
            model: incident_inbox(),
            pending_alert: Some(7),
            ..Default::default()
        };
        assert_eq!(ui.alert(), Some(7));
        ui.pending_alert = Some(7);
        ui.model.minimum_alert = Some(Severity::Suspicious);
        assert_eq!(ui.alert(), None);
        ui.model.minimum_alert = Some(Severity::Review);
        for disposition in [Disposition::Dismissed, Disposition::RiskAcknowledged] {
            ui.pending_alert = Some(7);
            ui.model.find_mut(7).unwrap().disposition = disposition;
            assert_eq!(ui.alert(), None);
        }
        ui.pending_alert = Some(7);
        ui.model.find_mut(7).unwrap().disposition = Disposition::Open;
        ui.model.find_mut(7).unwrap().unread = false;
        assert_eq!(ui.alert(), None);
    }
}
