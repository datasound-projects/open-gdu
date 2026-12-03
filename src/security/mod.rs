//! Local, read-only macOS security snapshots. GDU remains the disk index.
mod files;
pub mod inbox;
pub(crate) mod macos;

use crate::{history, model, platform};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

pub const RULE_VERSION: &str = "2026-11-29";
pub const MALWARE_DIGESTS: usize = files::INDICATORS.len();
pub const HISTORY_LIMIT: usize = 24;
pub const DEFAULT_POLL: u64 = 45;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Quick,
    Deep,
    Monitoring,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Quick => "Quick Scan",
            Self::Deep => "Deep Scan",
            Self::Monitoring => "Live snapshot",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Review,
    Suspicious,
    HighRisk,
    Confirmed,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Informational => "Informational",
            Self::Review => "Requires Review",
            Self::Suspicious => "Suspicious",
            Self::HighRisk => "High Risk",
            Self::Confirmed => "Confirmed Threat",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Limited,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Limited => "Context-dependent",
            Self::High => "High",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Rule {
    TestFile,
    PublishedDigest,
    InvalidSignature,
    TemporaryLaunchTarget,
    PublicListener,
    SecuritySettingOff,
}

impl Rule {
    pub fn method(self) -> &'static str {
        match self {
            Self::TestFile => "EICAR test-file digest",
            Self::PublishedDigest => "Published SHA-256 indicator",
            Self::InvalidSignature => "Offline Apple code-signature validation",
            Self::TemporaryLaunchTarget => "Launch configuration path comparison",
            Self::PublicListener => "Numeric TCP socket snapshot",
            Self::SecuritySettingOff => "Read-only macOS status command",
        }
    }

    pub fn alternative(self) -> &'static str {
        match self {
            Self::TestFile => "A benign file used to test malware scanners.",
            Self::PublishedDigest => {
                "A deliberately retained research sample is possible. The match identifies file bytes and does not establish execution."
            }
            Self::InvalidSignature => {
                "A partial update or corrupt download can invalidate a signature."
            }
            Self::TemporaryLaunchTarget => {
                "A legitimate installer or developer task can use a temporary directory."
            }
            Self::PublicListener => {
                "A development service or a sharing feature may be intentional. Routing and firewall reachability are unknown."
            }
            Self::SecuritySettingOff => {
                "A managed or intentionally configured Mac can have this setting disabled."
            }
        }
    }

    pub fn next_step(self) -> &'static str {
        match self {
            Self::TestFile => "Check whether this was an intentional detection test.",
            Self::PublishedDigest => {
                "Leave the file unopened and review the indicator source with your security provider."
            }
            Self::InvalidSignature => {
                "Check the publisher and compare with a fresh copy from the vendor."
            }
            Self::TemporaryLaunchTarget => {
                "Review the relevant login or background item in System Settings."
            }
            Self::PublicListener => {
                "Check whether this service is intended to listen on your network."
            }
            Self::SecuritySettingOff => "Review the setting in macOS System Settings.",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub rule: Rule,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: &'static str,
    pub evidence: String,
    pub observed: i64,
    pub path: Option<PathBuf>,
    pub pid: Option<u32>,
    pub source: Option<&'static str>,
}

impl Finding {
    pub fn disclosure(&self, number: usize) -> Value {
        // Send deterministic descriptors only. Paths, process names, command output,
        // endpoints, and file content never cross this boundary.
        json!({
            "finding": number,
            "observed_unix_seconds": self.observed,
            "title": self.title,
            "severity": self.severity.label(),
            "confidence": self.confidence.label(),
            "method": self.rule.method(),
            "possible_explanation": self.rule.alternative(),
            "suggested_review": self.rule.next_step(),
            "related_process_observed": self.pid.is_some(),
        })
    }
}

/// Keep file warnings until this workspace session ends. A bounded scan cannot
/// establish that a file omitted from its results has become safe to open.
#[derive(Default)]
pub struct FileWarnings {
    paths: HashSet<PathBuf>,
    bundles: HashSet<PathBuf>,
    identities: HashSet<platform::Identity>,
    full: bool,
}

impl FileWarnings {
    const LIMIT: usize = 4096;

    pub fn observe(&mut self, report: &Report) {
        for path in report.findings.iter().filter_map(|finding| {
            matches!(finding.rule, Rule::PublishedDigest | Rule::InvalidSignature)
                .then_some(finding.path.as_deref())
                .flatten()
        }) {
            let alias = platform::volume_alias(path);
            if self.paths.len() == Self::LIMIT && !self.paths.contains(alias) {
                self.full = true;
                return;
            }
            self.paths.insert(alias.to_owned());
            if let Some(bundle) = alias
                .ancestors()
                .filter(|p| {
                    p.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
                })
                .last()
            {
                self.bundles.insert(bundle.to_owned());
            }
            if let Some(file) = report.files.iter().find(|file| file.path == path) {
                if self.identities.len() == Self::LIMIT
                    && !self.identities.contains(&file.identity.identity)
                {
                    self.full = true;
                    return;
                }
                self.identities.insert(file.identity.identity.clone());
            }
        }
    }

    pub fn blocks(&self, path: &Path) -> bool {
        let alias = platform::volume_alias(path);
        self.full
            || self.paths.contains(alias)
            || alias.ancestors().any(|part| self.bundles.contains(part))
            || (!self.identities.is_empty()
                && platform::open_metadata(path).is_ok_and(|(_, meta)| {
                    meta.is_file()
                        && self
                            .identities
                            .contains(&platform::live_fingerprint(&meta).identity)
                }))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub uid: u32,
    pub cpu_percent: Option<f32>,
    pub resident_bytes: Option<u64>,
    pub started_unix: i64,
    #[serde(skip)]
    pub(crate) start_micros: u64,
    #[serde(skip)]
    pub(crate) cpu_nanos: Option<u64>,
    pub name: String,
    pub path: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Endpoint {
    pub ip: Option<IpAddr>,
    pub zone: Option<String>,
    pub port: Option<u16>,
}

impl Endpoint {
    pub fn display(&self) -> String {
        let port = self.port.map_or_else(|| "*".into(), |p| p.to_string());
        match self.ip {
            Some(IpAddr::V6(ip)) => {
                let zone = self
                    .zone
                    .as_ref()
                    .map_or_else(String::new, |z| format!("%{z}"));
                format!("[{ip}{zone}]:{port}")
            }
            Some(IpAddr::V4(ip)) => format!("{ip}:{port}"),
            None => format!("*:{port}"),
        }
    }

    pub fn loopback(&self) -> bool {
        self.ip.is_some_and(|ip| match ip {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback())
            }
        })
    }

    pub fn nonlocal(&self) -> bool {
        let Some(ip) = self.ip else { return false };
        match ip {
            IpAddr::V4(ip) => nonlocal_v4(ip),
            IpAddr::V6(ip) => {
                if let Some(ip) = ip.to_ipv4_mapped() {
                    return nonlocal_v4(ip);
                }
                // Use the IPv6 global-unicast range and exclude documentation addresses.
                let s = ip.segments();
                s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
            }
        }
    }
}

fn nonlocal_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || ip.is_broadcast()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_documentation())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Socket {
    pub pid: u32,
    pub owner_verified: bool,
    pub command: String,
    pub protocol: Protocol,
    pub local: Endpoint,
    pub peer: Option<Endpoint>,
    pub state: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

impl Socket {
    pub fn listening(&self) -> bool {
        self.protocol == Protocol::Tcp && self.state.as_deref() == Some("LISTEN")
    }
    pub fn nonlocal_peer(&self) -> bool {
        self.peer.as_ref().is_some_and(Endpoint::nonlocal)
    }
}

#[derive(Debug, Serialize)]
pub struct StartupItem {
    pub label: String,
    pub path: PathBuf,
    pub program: Option<PathBuf>,
    pub location: &'static str,
    pub modified: Option<i64>,
    pub run_at_load: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum CheckState {
    Enabled,
    Disabled,
    Observed,
    Unavailable,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub state: CheckState,
    pub detail: String,
    pub observed: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum CoverageState {
    Observed,
    Limited,
    Unavailable,
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub sensor: &'static str,
    pub state: CoverageState,
    pub detail: String,
}

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_file_bytes: u64,
}

impl Budget {
    pub fn for_mode(mode: Mode) -> Self {
        match mode {
            Mode::Quick => Self {
                max_files: 96,
                max_bytes: 24 << 20,
                max_file_bytes: 12 << 20,
            },
            Mode::Deep => Self {
                max_files: 1_200,
                max_bytes: 128 << 20,
                max_file_bytes: 24 << 20,
            },
            Mode::Monitoring => Self {
                max_files: 0,
                max_bytes: 0,
                max_file_bytes: 0,
            },
        }
    }

    fn bounded(self, mode: Mode) -> Self {
        let limit = Self::for_mode(mode);
        Self {
            max_files: self.max_files.min(limit.max_files),
            max_bytes: self.max_bytes.min(limit.max_bytes),
            max_file_bytes: self.max_file_bytes.min(limit.max_file_bytes),
        }
    }
}

#[derive(Clone)]
pub struct Indexed {
    pub index: Arc<model::Index>,
    pub scanned: i64,
    pub partial: bool,
    pub exclusions: Vec<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub id: u64,
    pub mode: Mode,
    pub started: i64,
    pub finished: i64,
    pub elapsed_ms: u64,
    pub index_time: Option<i64>,
    pub index_partial: bool,
    pub processes: Vec<Process>,
    pub sockets: Vec<Socket>,
    pub startup: Vec<StartupItem>,
    pub checks: Vec<Check>,
    pub files: Vec<FileObservation>,
    pub files_skipped: usize,
    pub file_issues: Vec<(PathBuf, String)>,
    pub bytes_read: u64,
    pub findings: Vec<Finding>,
    pub coverage: Vec<Coverage>,
}

#[derive(Debug, Serialize)]
pub struct FileObservation {
    pub path: PathBuf,
    pub format: &'static str,
    pub bytes: u64,
    pub modified: Option<i64>,
    pub owner_uid: u32,
    pub permissions: u32,
    pub sha256: Option<String>,
    pub download_provenance: Option<bool>,
    pub signature: Option<Signature>,
    pub archive: Option<String>,
    #[serde(skip)]
    pub identity: platform::Fingerprint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Signature {
    AppleSigned,
    SignedIntegrityVerified,
    Unsigned,
    Invalid,
    Unavailable(i32),
}

impl Signature {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AppleSigned => "Apple signature verified offline",
            Self::SignedIntegrityVerified => "Signature integrity verified offline",
            Self::Unsigned => "Unsigned",
            Self::Invalid => "Invalid signature",
            Self::Unavailable(_) => "Signing status unavailable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_id: Option<[u8; 16]>,
    pub mode: Mode,
    pub finished: i64,
    pub elapsed_ms: u64,
    pub processes: usize,
    pub listeners: usize,
    pub nonlocal: usize,
    pub startup: usize,
    pub files: usize,
    pub findings: usize,
    pub attention: usize,
    pub limited: usize,
}

#[derive(Default, Debug, Serialize)]
pub struct SnapshotChanges {
    pub process_records: Option<(usize, usize)>,
    pub socket_records: Option<(usize, usize)>,
    pub listeners: Option<(usize, usize)>,
    pub changed_startup: usize,
    pub changed_settings: usize,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub access_reviewed: bool,
    pub interval_seconds: Option<u64>,
    pub smaller_scan_budget: bool,
    pub history: Vec<HistoryEntry>,
}

#[derive(Clone)]
pub enum PreferenceEdit {
    AccessReviewed,
    Interval(u64),
    SmallerBudget(bool),
    AddReport(HistoryEntry),
}

impl PreferenceEdit {
    pub fn record(mut summary: HistoryEntry) -> Self {
        let mut id = [0u8; 16];
        // arc4random_buf initializes exactly the provided writable buffer.
        unsafe { libc::arc4random_buf(id.as_mut_ptr().cast(), id.len()) };
        summary.record_id = Some(id);
        Self::AddReport(summary)
    }
}

impl Preferences {
    const LIMIT: usize = 64 * 1024;

    pub fn load() -> Result<Self> {
        Self::load_at(&history::data_dir()?)
    }

    fn load_at(dir: &Path) -> Result<Self> {
        let mut state: Self = history::read_bounded_at(&dir.join("security.json"), Self::LIMIT)?;
        state.history.truncate(HISTORY_LIMIT);
        Ok(state)
    }

    pub fn apply(&mut self, edit: &PreferenceEdit) {
        match edit {
            PreferenceEdit::AccessReviewed => self.access_reviewed = true,
            PreferenceEdit::Interval(value) => self.interval_seconds = Some(*value),
            PreferenceEdit::SmallerBudget(value) => self.smaller_scan_budget = *value,
            PreferenceEdit::AddReport(report) => {
                if report.record_id.is_some()
                    && self.history.iter().any(|r| r.record_id == report.record_id)
                {
                    return;
                }
                self.history.insert(0, report.clone());
                self.history.sort_by_key(|r| std::cmp::Reverse(r.finished));
                self.history.truncate(HISTORY_LIMIT);
            }
        }
    }

    pub fn save_edits(edits: &[PreferenceEdit]) -> Result<Self> {
        Self::save_edits_at(&history::data_dir()?, edits)
    }

    fn save_edits_at(dir: &Path, edits: &[PreferenceEdit]) -> Result<Self> {
        let _lock = history::storage_lock(dir, "security-preferences.lock")?;
        let previous = Self::load_at(dir)?;
        let mut state = previous.clone();
        for edit in edits {
            state.apply(edit);
        }
        if state != previous {
            history::write_limited(&dir.join("security.json"), &state, Self::LIMIT as u64)?;
        } else {
            // A retry can follow a successful rename whose final directory sync failed.
            // Sync again without replacing the file or notifying every waiting window.
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(state)
    }
}

impl Report {
    pub fn summary(&self) -> HistoryEntry {
        HistoryEntry {
            record_id: None,
            mode: self.mode,
            finished: self.finished,
            elapsed_ms: self.elapsed_ms,
            processes: self.processes.len(),
            listeners: self.sockets.iter().filter(|s| s.listening()).count(),
            nonlocal: self.sockets.iter().filter(|s| s.nonlocal_peer()).count(),
            startup: self.startup.len(),
            files: self.files.len(),
            findings: self.findings.len(),
            attention: self
                .findings
                .iter()
                .filter(|f| f.severity > Severity::Informational)
                .count(),
            limited: self
                .coverage
                .iter()
                .filter(|c| c.state != CoverageState::Observed)
                .count(),
        }
    }

    pub fn set_first_observations(&mut self, previous: &Self) {
        let prev_pids: HashMap<_, _> = previous.processes.iter().map(|p| (p.pid, p)).collect();
        let running: HashSet<_> = self
            .processes
            .iter()
            .filter_map(|p| {
                let old = prev_pids.get(&p.pid)?;
                (p.started_unix == old.started_unix
                    && p.start_micros == old.start_micros
                    && p.uid == old.uid
                    && p.path == old.path
                    && p.path.is_some())
                .then_some(p.pid)
            })
            .collect();
        let key = |s: &Socket| (s.pid, s.protocol, s.local.clone(), s.peer.clone());
        let seen: HashMap<_, _> = previous
            .sockets
            .iter()
            .filter(|s| s.owner_verified && running.contains(&s.pid))
            .map(|s| (key(s), s.first_seen))
            .collect();
        for socket in &mut self.sockets {
            if socket.owner_verified
                && let Some(time) = seen.get(&key(socket))
            {
                socket.first_seen = *time;
            }
        }
        let seconds = self.started.saturating_sub(previous.started);
        if seconds > 0 {
            for process in self
                .processes
                .iter_mut()
                .filter(|p| running.contains(&p.pid))
            {
                if let (Some(now), Some(before)) =
                    (process.cpu_nanos, prev_pids[&process.pid].cpu_nanos)
                    && let Some(delta) = now.checked_sub(before)
                {
                    process.cpu_percent = Some((delta as f64 / (seconds as f64 * 1.0e7)) as f32);
                }
            }
        }
    }

    pub fn changes_from(&self, previous: &Self) -> SnapshotChanges {
        fn changes<T: Eq + std::hash::Hash>(
            previous: HashSet<T>,
            current: HashSet<T>,
        ) -> (usize, usize) {
            (
                current.difference(&previous).count(),
                previous.difference(&current).count(),
            )
        }
        let has = |r: &Report, sensor| {
            r.coverage
                .iter()
                .any(|c| c.sensor == sensor && c.state != CoverageState::Unavailable)
        };
        let process_records = (has(self, "Processes") && has(previous, "Processes")).then(|| {
            let before = previous
                .processes
                .iter()
                .map(|p| (p.pid, p.uid, p.started_unix, p.start_micros))
                .collect();
            let after = self
                .processes
                .iter()
                .map(|p| (p.pid, p.uid, p.started_unix, p.start_micros))
                .collect();
            changes(before, after)
        });
        let (socket_records, listeners) =
            if has(self, "Network sockets") && has(previous, "Network sockets") {
                let key = |s: &Socket| (s.pid, s.protocol, s.local.clone(), s.peer.clone());
                (
                    Some(changes(
                        previous.sockets.iter().map(key).collect(),
                        self.sockets.iter().map(key).collect(),
                    )),
                    Some(changes(
                        previous
                            .sockets
                            .iter()
                            .filter(|s| s.listening())
                            .map(key)
                            .collect(),
                        self.sockets
                            .iter()
                            .filter(|s| s.listening())
                            .map(key)
                            .collect(),
                    )),
                )
            } else {
                (None, None)
            };
        let old_startup: HashMap<_, _> = previous.startup.iter().map(|s| (&s.path, s)).collect();
        let changed_startup = self
            .startup
            .iter()
            .filter(|s| {
                old_startup.get(&s.path).is_some_and(|old| {
                    s.modified != old.modified
                        || s.program != old.program
                        || s.run_at_load != old.run_at_load
                })
            })
            .count();
        let changed_settings = self
            .checks
            .iter()
            .filter(|c| {
                c.state != CheckState::Unavailable
                    && previous.checks.iter().any(|p| {
                        p.name == c.name && p.state != CheckState::Unavailable && p.state != c.state
                    })
            })
            .count();
        SnapshotChanges {
            process_records,
            socket_records,
            listeners,
            changed_startup,
            changed_settings,
        }
    }

    pub fn disclosure(&self) -> Value {
        json!({
            "snapshot": self.id,
            "summary": self.summary(),
            "findings": self.findings.iter().take(12).enumerate().map(|(i, f)| f.disclosure(i+1)).collect::<Vec<_>>(),
            "sensors": self.coverage.iter().take(24).map(|c| json!({"name":c.sensor, "state":c.state})).collect::<Vec<_>>(),
            "named_file_and_process_context_is_local_only": true,
            "raw_privacy_activity": "unavailable",
            "visibility": "point-in-time snapshots of user-accessible surfaces",
        })
    }
}

fn checkpoint(cancel: &AtomicBool) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "Security scan cancelled");
    Ok(())
}

pub fn scan(
    mode: Mode,
    indexed: Option<Indexed>,
    home: Option<PathBuf>,
    budget: Budget,
    cancel: &AtomicBool,
    progress: impl Fn(&str),
) -> Result<Report> {
    static NEXT_REPORT: AtomicU64 = AtomicU64::new(1);
    let clock = Instant::now();
    let now = model::now();
    let mut report = Report {
        id: NEXT_REPORT.fetch_add(1, Ordering::Relaxed),
        mode,
        started: now,
        finished: now,
        elapsed_ms: 0,
        index_time: indexed.as_ref().map(|i| i.scanned),
        index_partial: indexed.as_ref().is_some_and(|i| i.partial),
        processes: Vec::new(),
        sockets: Vec::new(),
        startup: Vec::new(),
        checks: Vec::new(),
        files: Vec::new(),
        findings: Vec::new(),
        coverage: Vec::new(),
        files_skipped: 0,
        file_issues: Vec::new(),
        bytes_read: 0,
    };
    progress("Inspecting processes and sockets");
    macos::activity(&mut report, cancel)?;
    progress("Reading startup items and security settings");
    macos::configuration(&mut report, home.as_deref(), cancel)?;
    if mode != Mode::Monitoring {
        progress("Verifying selected files");
        files::scan(&mut report, indexed.as_ref(), budget.bounded(mode), cancel)?;
    }
    checkpoint(cancel)?;
    correlate(&mut report);
    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
    report.finished = model::now();
    report.elapsed_ms = clock.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
    Ok(report)
}

fn correlate(report: &mut Report) {
    let process_by_path: HashMap<_, _> = report
        .processes
        .iter()
        .filter_map(|p| p.path.as_ref().map(|path| (path.as_path(), p.pid)))
        .collect();
    let socket_counts = report.sockets.iter().filter(|s| s.owner_verified).fold(
        HashMap::<_, usize>::new(),
        |mut counts, s| {
            *counts.entry(s.pid).or_default() += 1;
            counts
        },
    );
    for item in &report.startup {
        let Some(path) = item.program.as_deref() else {
            continue;
        };
        let path = platform::volume_alias(path);
        if [
            "/tmp",
            "/private/tmp",
            "/var/tmp",
            "/private/var/tmp",
            "/var/folders",
            "/private/var/folders",
        ]
        .iter()
        .any(|p| path.starts_with(p))
        {
            let pid = process_by_path.get(path).copied();
            report.findings.push(Finding {
                rule: Rule::TemporaryLaunchTarget,
                severity: if pid.is_some() {
                    Severity::Suspicious
                } else {
                    Severity::Review
                },
                confidence: Confidence::Limited,
                title: "Startup item references a temporary location",
                evidence: format!(
                    "{} → {}. {}",
                    item.path.display(),
                    path.display(),
                    pid.map_or_else(
                        || "No executable path match in the process snapshot.".into(),
                        |pid| format!(
                            "Matched PID {pid} by executable path. {} associated socket records.",
                            socket_counts.get(&pid).copied().unwrap_or(0)
                        )
                    )
                ),
                observed: report.started,
                path: Some(item.path.clone()),
                pid,
                source: Some("https://attack.mitre.org/matrices/enterprise/macos/"),
            });
        }
    }
    let mut seen = HashSet::new();
    for s in &report.sockets {
        if s.listening() && !s.local.loopback() && seen.insert((s.pid, &s.local)) {
            // The snapshot establishes a bind beyond loopback. Reachability is separate.
            report.findings.push(Finding {
                rule: Rule::PublicListener,
                severity: Severity::Informational,
                confidence: Confidence::High,
                title: "Service listening beyond loopback",
                evidence: format!("{} (PID {}) · TCP {}", s.command, s.pid, s.local.display()),
                observed: s.last_seen,
                path: None,
                pid: Some(s.pid),
                source: None,
            });
        }
    }
    for check in &report.checks {
        if check.state == CheckState::Disabled {
            report.findings.push(Finding {
                rule: Rule::SecuritySettingOff,
                severity: Severity::Review,
                confidence: Confidence::High,
                title: check.name,
                evidence: check.detail.clone(),
                observed: check.observed,
                path: None,
                pid: None,
                source: None,
            });
        }
    }
    for finding in &mut report.findings {
        if matches!(finding.rule, Rule::PublishedDigest | Rule::InvalidSignature)
            && let Some(path) = finding.path.as_deref()
            && let Some(pid) = process_by_path.get(path).copied()
        {
            finding.pid = Some(pid);
            finding.evidence.push_str(&format!(
                " The same executable path appeared in the process snapshot (PID {pid})."
            ));
        }
    }
}

/// Show a currently identified observation without opening the file.
pub fn reveal_observation(item: &FileObservation) -> Result<()> {
    ensure!(
        platform::capture(&item.path)? == item.identity,
        "The file has changed. Run a new scan."
    );
    platform::select_in_finder(&item.path, false)
}

/// Export to an explicit new file, preserving an existing destination.
pub fn export(report: &Report, path: &Path) -> Result<()> {
    macos::export(report, path)
}

#[cfg(test)]
mod preferences_tests {
    use super::*;

    #[test]
    fn concurrent_security_edits_preserve_reports_and_unrelated_preferences() {
        let profile = tempfile::tempdir().unwrap();
        let dir = profile.path().canonicalize().unwrap();
        let report = HistoryEntry {
            record_id: None,
            mode: Mode::Quick,
            finished: 123,
            elapsed_ms: 20,
            processes: 0,
            listeners: 0,
            nonlocal: 0,
            startup: 0,
            files: 0,
            findings: 0,
            attention: 0,
            limited: 0,
        };
        let first = PreferenceEdit::record(report.clone());
        std::thread::scope(|s| {
            s.spawn(|| {
                Preferences::save_edits_at(&dir, &[first.clone(), PreferenceEdit::Interval(90)])
                    .unwrap()
            });
            s.spawn(|| {
                Preferences::save_edits_at(&dir, &[PreferenceEdit::SmallerBudget(true)]).unwrap()
            });
        });
        let saved = Preferences::load_at(&dir).unwrap();
        assert_eq!(saved.history.len(), 1);
        assert_eq!(saved.history[0].finished, 123);
        assert_eq!(saved.interval_seconds, Some(90));
        assert!(saved.smaller_scan_budget);
        // Retry an acknowledged file replacement whose final directory sync failed.
        let retried =
            Preferences::save_edits_at(&dir, &[first, PreferenceEdit::record(report)]).unwrap();
        assert_eq!(retried.history.len(), 2);
        let path = dir.join("security.json");
        std::fs::write(&path, "broken fixture").unwrap();
        assert!(Preferences::save_edits_at(&dir, &[PreferenceEdit::AccessReviewed]).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "broken fixture");
    }
}
