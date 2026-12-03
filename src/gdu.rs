use crate::{
    model::{Index, Match, Settings},
    platform,
    scratch::Scratch,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

pub mod last_scan;

pub const VERSION: &str = "v5.39.0";

fn protocol() -> String {
    format!("gdu-classify {VERSION} scan/7")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Drive {
    pub mount: PathBuf,
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

pub struct Scan {
    pub restored: bool,
    pub entire_system: bool,
    pub index: Arc<Index>,
    pub roots: Vec<PathBuf>,
    #[cfg(unix)]
    root_identities: Vec<Option<platform::Identity>>,
    pub drives: Vec<Drive>,
    pub warnings: Vec<String>,
    pub started_at: SystemTime,
    pub duration: Duration,
    pub engine_time: Duration,
    pub classification_time: Duration,
    pub settings: Settings,
    pub exports: Vec<PathBuf>,
    pub capacity: Vec<Option<crate::growth::Volume>>,
    pub skipped_mounts: Vec<PathBuf>,
    pub effective_exclusions: Vec<PathBuf>,
    pub no_delete: bool,
    policy: Policy,
    _scratch: Scratch,
}

pub fn command(path: &Path) -> Command {
    let mut command = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    for variable in [
        "GDU_ALLOW_DELETE_WITH_FILTER",
        "GDU_BLOCK_SIZE",
        "DU_BLOCK_SIZE",
        "BLOCK_SIZE",
        "BLOCKSIZE",
    ] {
        command.env_remove(variable);
    }
    command
}

fn classifier() -> Result<PathBuf> {
    let name = format!("gdu-classify{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe()?;
    let parent = exe
        .parent()
        .context("Open-GDU executable has no parent directory")?;
    #[cfg(target_os = "macos")]
    if parent.ends_with("Contents/MacOS")
        && let Some(bundle) = parent.parent().and_then(Path::parent)
    {
        let helper = bundle.join("Contents/Resources").join(&name);
        verify_bundle(bundle, &helper)?;
        return Ok(helper);
    }
    let local = parent.join(&name);
    if local.is_file() {
        return Ok(local);
    }
    if let Some(path) = std::env::var_os("OPEN_GDU_CLASSIFIER").map(PathBuf::from) {
        ensure!(
            path.is_absolute() && path.is_file(),
            "OPEN_GDU_CLASSIFIER must refer to an absolute file path"
        );
        return Ok(path);
    }
    #[cfg(debug_assertions)]
    {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tools")
            .join(&name);
        if source.is_file() {
            return Ok(source);
        }
    }
    bail!(
        "GDU {VERSION} is missing. Reinstall Open-GDU or build the pinned helper with scripts/fetch-engine.py."
    );
}

#[cfg(target_os = "macos")]
fn verify_bundle(bundle: &Path, helper: &Path) -> Result<()> {
    use core_foundation::url::CFURL;
    use security_framework::os::macos::code_signing::{Flags, SecStaticCode};
    use std::sync::Mutex;

    // The enclosing app seal binds the specific helper. A signature on the
    // helper alone would also accept an unrelated ad hoc signed executable.
    static VERIFIED: Mutex<Option<(PathBuf, platform::Fingerprint)>> = Mutex::new(None);
    let fingerprint = platform::capture(helper).context("Checking the bundled GDU helper")?;
    let mut verified = VERIFIED
        .lock()
        .map_err(|_| anyhow!("GDU verification failed"))?;
    if verified
        .as_ref()
        .is_some_and(|(path, identity)| path == helper && *identity == fingerprint)
    {
        return Ok(());
    }
    let url = CFURL::from_path(bundle, true).context("Invalid Open-GDU bundle path")?;
    let code = SecStaticCode::from_path(&url, Flags::NONE)?;
    code.check_validity(
        Flags::STRICT_VALIDATE | Flags::NO_NETWORK_ACCESS,
        &"always".parse()?,
    )
    .context("The Open-GDU bundle failed its integrity check. Reinstall a verified package.")?;
    ensure!(
        platform::capture(helper)? == fingerprint,
        "The bundled GDU helper changed during verification"
    );
    *verified = Some((helper.to_owned(), fingerprint));
    Ok(())
}

pub fn verify_review_policy(scan: &Scan) -> Result<()> {
    let policy = read_policy()?;
    ensure!(
        !policy.blocked,
        "Removal review is disabled by GDU configuration"
    );
    ensure!(
        policy == scan.policy,
        "GDU configuration changed. Rescan before reviewing removal."
    );
    Ok(())
}

impl Scan {
    #[cfg(unix)]
    pub(crate) fn root_identity(&self, root: &Path) -> Option<&platform::Identity> {
        self.roots
            .iter()
            .position(|path| path == root)
            .and_then(|index| self.root_identities.get(index)?.as_ref())
    }

    #[cfg(unix)]
    pub(crate) fn matches_review_root(&self, root: &Path, identity: &platform::Identity) -> bool {
        #[cfg(target_os = "macos")]
        if self.restored {
            // Device numbers can change across mounts. Verify the saved volume
            // UUID and root birth time/inode against the current open directory.
            return self
                .roots
                .iter()
                .position(|p| p == root)
                .and_then(|i| self.capacity.get(i)?.as_ref())
                .is_some_and(|saved| {
                    crate::growth::volume(root).is_some_and(|live| {
                        saved.same_root(&live)
                            && live.device == identity.volume
                            && live.inode == identity.inode
                    })
                });
        }
        self.root_identity(root) == Some(identity)
    }

    pub(crate) fn configuration_revision(&self) -> &str {
        &self.policy.revision
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Policy {
    blocked: bool,
    revision: String,
}

#[derive(Deserialize)]
struct Reply<T> {
    protocol: String,
    value: T,
}

impl<T> Reply<T> {
    fn validated(self, expected: &str) -> Result<T> {
        ensure!(
            self.protocol == expected,
            "Incompatible bundled GDU helper. Reinstall Open-GDU."
        );
        Ok(self.value)
    }
}

fn query<T: serde::de::DeserializeOwned>(
    helper: &Path,
    flag: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<T> {
    const OUTPUT_LIMIT: u64 = 1 << 20;
    let mut child = Running(
        command(helper)
            .arg(flag)
            .arg("--parent")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let stdout = child.0.stdout.take().context("Missing GDU reply pipe")?;
    let stderr = child
        .0
        .stderr
        .take()
        .context("Missing GDU diagnostic pipe")?;
    let output = thread::Builder::new()
        .name("GDU reply".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            stdout.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes)?;
            Ok::<_, io::Error>(bytes)
        })?;
    let diagnostics = thread::Builder::new()
        .name("GDU diagnostics".into())
        .spawn(move || diagnostic_tail(stderr))?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        ensure!(
            !cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)),
            "Cancelled"
        );
        ensure!(
            Instant::now() < deadline,
            "GDU {flag} timed out. Check the drive connection and try again."
        );
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let bytes = output
        .join()
        .map_err(|_| anyhow!("GDU reply worker stopped"))??;
    let details = diagnostics
        .join()
        .map_err(|_| anyhow!("GDU diagnostic worker stopped"))??;
    ensure!(
        bytes.len() as u64 <= OUTPUT_LIMIT,
        "GDU reply exceeded 1 MiB"
    );
    ensure!(status.success(), "GDU {flag} failed: {}", details.trim());
    serde_json::from_slice::<Reply<T>>(&bytes)?.validated(&protocol())
}

fn read_policy() -> Result<Policy> {
    query(&classifier()?, "--policy", Duration::from_secs(10), None)
        .context("Could not verify GDU removal policy")
}

#[cfg(target_os = "macos")]
pub(crate) fn check_access(cancel: &AtomicBool) -> Result<crate::scan_access::Access> {
    query(
        &classifier()?,
        "--check-access",
        Duration::from_secs(3),
        Some(cancel),
    )
}

pub fn drives() -> Result<Vec<Drive>> {
    drives_from(&classifier()?, None)
}

fn drives_from(helper: &Path, cancel: Option<&AtomicBool>) -> Result<Vec<Drive>> {
    #[cfg(windows)]
    {
        let _ = (helper, cancel);
        Ok(platform::windows_drives())
    }
    #[cfg(not(windows))]
    query(helper, "--drives", Duration::from_secs(10), cancel)
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Request<'a> {
    protocol: &'a str,
    root: &'a Path,
    export: &'a Path,
    matches: &'a Path,
    exclude: &'a [PathBuf],
    protect: &'a [PathBuf],
    sequential: bool,
    exclusive: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum Stage {
    #[serde(skip)]
    Volumes,
    #[serde(skip)]
    Starting,
    Scanning,
    Classifying,
    Exporting,
    Complete,
    #[serde(skip)]
    Summaries,
    #[serde(skip)]
    Restoring,
    #[serde(skip)]
    Retaining,
}

impl Stage {
    pub fn title(self) -> &'static str {
        match self {
            Self::Restoring => "Opening your last scan",
            Self::Retaining => "Keeping this scan for next time",
            Self::Volumes => "Finding local volumes",
            Self::Starting => "Preparing to scan",
            Self::Scanning => "Discovering files and folders",
            Self::Classifying => "Checking for cleanup candidates",
            Self::Exporting => "Saving measurements",
            Self::Complete => "Indexing files and folders",
            Self::Summaries => "Preparing storage totals",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanProgress {
    pub stage: Stage,
    pub location: Option<PathBuf>,
    pub location_number: usize,
    pub locations: usize,
    pub location_items: Option<u64>,
    pub discovered: Option<u64>,
}

impl ScanProgress {
    pub fn new(stage: Stage) -> Self {
        Self {
            stage,
            location: None,
            location_number: 0,
            locations: 0,
            location_items: None,
            discovered: None,
        }
    }

    // Preserve the text callback used by library clients and bundle-size jobs.
    fn legacy_label(&self) -> String {
        let stage = match self.stage {
            Stage::Restoring | Stage::Retaining => self.stage.title(),
            Stage::Volumes => "Discovering eligible local volumes",
            Stage::Starting => "Starting GDU",
            Stage::Scanning => "Scanning",
            Stage::Classifying => "Applying GDU cleanup rules",
            Stage::Exporting => "Exporting GDU measurements",
            Stage::Complete => "Indexing",
            Stage::Summaries => "Building storage summaries",
        };
        match (&self.location, self.location_items) {
            (Some(root), Some(items)) => format!(
                "{stage} · {} of {} · {items} entries · {}",
                self.location_number,
                self.locations,
                root.display()
            ),
            (Some(root), None) => format!(
                "{stage} · {} of {} · {}",
                self.location_number,
                self.locations,
                root.display()
            ),
            (None, _) => stage.into(),
        }
    }
}

pub enum ScanScope {
    EntireSystem,
    Locations(Vec<PathBuf>),
}

#[derive(Deserialize)]
struct ScanEvent {
    stage: Stage,
    #[serde(default)]
    items: u64,
    #[serde(default)]
    scan_seconds: f64,
    #[serde(default)]
    classify_seconds: f64,
    #[serde(default)]
    skip_mounts: Vec<PathBuf>,
    #[serde(default)]
    notices: Vec<String>,
    policy: Option<Policy>,
}

fn diagnostic_tail(mut input: impl Read) -> io::Result<String> {
    const LIMIT: usize = 16 << 10;
    let mut tail = VecDeque::new();
    let mut chunk = [0; 4096];
    loop {
        let count = input.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let overflow = (tail.len() + count).saturating_sub(LIMIT);
        tail.drain(..overflow);
        tail.extend(&chunk[..count]);
    }
    Ok(String::from_utf8_lossy(tail.make_contiguous()).into_owned())
}

fn scan_root(
    helper: &Path,
    request: Request<'_>,
    cores: usize,
    cancel: &AtomicBool,
    mut progress: impl FnMut(&ScanEvent),
) -> Result<ScanEvent> {
    let child = command(helper)
        .arg("--scan")
        .env("GOMAXPROCS", cores.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Starting bundled GDU analyzer")?;
    let mut child = Running(child);
    let stdout = child.0.stdout.take().context("Missing progress pipe")?;
    let stderr = child.0.stderr.take().context("Missing diagnostic pipe")?;
    let diagnostics = thread::Builder::new()
        .name("GDU diagnostics".into())
        .spawn(move || diagnostic_tail(stderr))?;
    let mut stdin = child.0.stdin.take().context("Missing request pipe")?;
    let expected = request.protocol.to_owned();
    serde_json::to_writer(&mut stdin, &request)?;
    // The helper uses this pipe as a parent-lifetime signal after the request.
    stdin.write_all(b"\n")?;
    let (tx, rx) = mpsc::sync_channel(8);
    thread::Builder::new()
        .name("GDU progress".into())
        .spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let event = line.map_err(anyhow::Error::from).and_then(|line| {
                    serde_json::from_str::<Reply<ScanEvent>>(&line)
                        .context("Could not read the GDU progress protocol")?
                        .validated(&expected)
                });
                if tx.send(event).is_err() {
                    break;
                }
            }
        })?;
    let mut complete = None;
    loop {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(event) => {
                let event = event?;
                progress(&event);
                if matches!(event.stage, Stage::Complete) {
                    complete = Some(event);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = loop {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let diagnostics = diagnostics
        .join()
        .ok()
        .and_then(|read| read.ok())
        .unwrap_or_default();
    ensure!(
        status.success(),
        "GDU exited with {status}\n{}",
        diagnostics.trim()
    );
    drop(stdin);
    complete.context("GDU did not finish classification and export")
}

pub fn scan(
    roots: Vec<PathBuf>,
    settings: Settings,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<Scan> {
    scan_reporting(ScanScope::Locations(roots), settings, cancel, |p| {
        progress(p.legacy_label())
    })
}

pub fn scan_system(
    settings: Settings,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<Scan> {
    scan_reporting(ScanScope::EntireSystem, settings, cancel, |p| {
        progress(p.legacy_label())
    })
}

pub fn scan_reporting(
    scope: ScanScope,
    settings: Settings,
    cancel: &AtomicBool,
    progress: impl Fn(ScanProgress),
) -> Result<Scan> {
    if let ScanScope::Locations(roots) = scope {
        return scan_scope(roots, settings, cancel, progress, None);
    }
    progress(ScanProgress::new(Stage::Volumes));
    let helper = classifier()?;
    let inventory = drives_from(&helper, Some(cancel))?;
    let roots = inventory
        .iter()
        .filter(|d| d.total != 0 && eligible_mount(&d.mount))
        .map(|d| d.mount.clone())
        .collect();
    scan_scope(roots, settings, cancel, progress, Some(inventory))
}

fn eligible_mount(path: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    path == Path::new("/")
        || path == Path::new("/System/Volumes/Data")
        || (path.parent() == Some(Path::new("/Volumes"))
            && !path
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b".")))
}

fn policy_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut resolved = Vec::with_capacity(paths.len());
    for path in paths {
        let path = platform::canonical(path).unwrap_or_else(|_| path.clone());
        #[cfg(target_os = "macos")]
        {
            let data = Path::new("/System/Volumes/Data");
            if let Ok(relative) = path.strip_prefix(data) {
                if relative != Path::new("") {
                    resolved.push(Path::new("/").join(relative));
                }
            } else if let Ok(relative) = path.strip_prefix("/")
                && relative != Path::new("")
            {
                resolved.push(data.join(relative));
            }
        }
        resolved.push(path);
    }
    resolved.sort_unstable();
    resolved.dedup();
    resolved
}

fn scan_scope(
    roots: Vec<PathBuf>,
    mut settings: Settings,
    cancel: &AtomicBool,
    progress: impl Fn(ScanProgress),
    inventory: Option<Vec<Drive>>,
) -> Result<Scan> {
    let entire_system = inventory.is_some();
    let start = Instant::now();
    let started_at = SystemTime::now();
    ensure!(!roots.is_empty(), "Choose at least one directory or drive.");
    let allow_partial = entire_system || roots.len() > 1;
    let mut warnings = Vec::new();
    let mut skipped_mounts = Vec::new();
    let mut candidates = Vec::new();
    for root in &roots {
        let accessible = platform::canonical(root).and_then(|path| {
            let metadata = fs::metadata(&path)?;
            ensure!(metadata.is_dir(), "{} is not a directory", path.display());
            Ok((path, metadata))
        });
        match accessible {
            Ok(candidate) => candidates.push(candidate),
            Err(error)
                if allow_partial
                    && error.downcast_ref::<io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            io::ErrorKind::PermissionDenied
                                | io::ErrorKind::NotFound
                                | io::ErrorKind::NotADirectory
                        )
                    }) =>
            {
                skipped_mounts.push(root.clone());
                warnings.push(format!("Skipped {} · {error}", root.display()));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Opening scan location {}", root.display()));
            }
        }
    }
    ensure!(
        !candidates.is_empty(),
        "No scan location could be opened. {}",
        warnings.join("\n")
    );
    candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    candidates.dedup_by(|a, b| a.0 == b.0);
    #[cfg(unix)]
    if entire_system {
        use std::{collections::HashSet, os::unix::fs::MetadataExt};
        let mut devices = HashSet::new();
        candidates.retain(|(_, meta)| devices.insert(meta.dev()));
    }
    let mut canonical: Vec<_> = candidates.into_iter().map(|(path, _)| path).collect();
    for (i, p) in canonical.iter().enumerate() {
        if inventory.is_some() {
            continue;
        }
        if let Some(outer) = canonical[..i]
            .iter()
            .find(|outer| platform::roots_overlap(p, outer))
        {
            bail!(
                "Scan roots overlap: {} and {}",
                p.display(),
                outer.display()
            );
        }
    }

    let exclusions = policy_paths(&settings.exclusions);
    let protections = policy_paths(&settings.protected);
    for path in &protections {
        if !settings.protected.contains(path) {
            settings.protected.push(path.clone());
        }
    }
    let is_excluded = |path: &Path| {
        exclusions
            .iter()
            .any(|root| platform::location_contains(root, path))
    };
    if inventory.is_some() {
        canonical.retain(|path| !is_excluded(path));
    }
    ensure!(
        !canonical.is_empty(),
        "Every eligible scan location is excluded."
    );
    let classifier = classifier()?;
    let scratch = Scratch::new().context("Preparing private scan storage")?;
    let mut completed_roots = Vec::with_capacity(canonical.len());
    let mut exports = Vec::new();
    #[cfg(unix)]
    let mut root_identities = Vec::with_capacity(canonical.len());
    let mut capacity = Vec::with_capacity(canonical.len());
    let mut engine_time = Duration::ZERO;
    let mut classification_time = Duration::ZERO;
    let drives = inventory
        .map_or_else(|| drives_from(&classifier, Some(cancel)), Ok)
        .unwrap_or_else(|e| {
            warnings.push(e.to_string());
            Vec::new()
        });
    let mut index = Index::default();
    let mut matches = Vec::new();
    let mut policy = None;
    let protocol = protocol();
    for path in &settings.exclusions {
        warnings.push(format!("Excluded by you · {}", path.display()));
    }
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    let cores = if settings.scan_cores == 0 {
        available
    } else {
        available.min(settings.scan_cores as usize)
    };
    for (i, root) in canonical.iter().enumerate() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        ensure!(
            !is_excluded(root),
            "Selected root is excluded: {}",
            root.display()
        );
        let export = scratch.path().join(format!("{i}.json.gz"));
        let match_file = scratch.path().join(format!("{i}.matches.jsonl.gz"));
        let original_volume = crate::growth::volume(root);
        #[cfg(unix)]
        let original_identity = platform::capture_directory(root).ok().map(|fp| fp.identity);
        let previous_items = index.nodes.len() as u64;
        let report = |stage, items: Option<u64>| {
            progress(ScanProgress {
                stage,
                location: Some(root.clone()),
                location_number: i + 1,
                locations: canonical.len(),
                location_items: items,
                discovered: items
                    .map(|count| previous_items + count)
                    .or_else(|| (previous_items > 0).then_some(previous_items)),
            });
        };
        report(Stage::Starting, None);
        let summary = scan_root(
            &classifier,
            Request {
                protocol: &protocol,
                root,
                export: &export,
                matches: &match_file,
                exclude: &exclusions,
                protect: &protections,
                sequential: settings.sequential,
                exclusive: settings.exclusive,
            },
            cores,
            cancel,
            |event| {
                warnings.extend(event.notices.iter().cloned());
                if !event.skip_mounts.is_empty() {
                    skipped_mounts.extend(event.skip_mounts.iter().cloned());
                    warnings.extend(
                        event
                            .skip_mounts
                            .iter()
                            .map(|p| format!("GDU excluded nested mount · {}", p.display())),
                    );
                }
                report(event.stage, Some(event.items));
            },
        )
        .with_context(|| format!("Scan of {}", root.display()))?;
        #[cfg(unix)]
        if let Some(identity) = &original_identity
            && !platform::capture_directory(root).is_ok_and(|end| end.identity == *identity)
        {
            let reason = format!(
                "A scan location moved or disconnected during the scan: {}",
                root.display()
            );
            if !allow_partial {
                bail!(reason);
            }
            warnings.push(reason);
            skipped_mounts.push(root.clone());
            continue;
        }
        let current = summary
            .policy
            .context("GDU did not report its review policy")?;
        ensure!(
            policy.as_ref().is_none_or(|previous| *previous == current),
            "GDU configuration changed during the scan"
        );
        policy = Some(current);
        engine_time += Duration::try_from_secs_f64(summary.scan_seconds)?;
        classification_time += Duration::try_from_secs_f64(summary.classify_seconds)?;
        let root_id = index
            .ingest_export(File::open(&export)?, root, cancel)
            .with_context(|| format!("Reading GDU export for {}", root.display()))?;
        ensure!(
            index.get(root_id).a.items == summary.items
                && u64::from(index.get(root_id).end - root_id) == summary.items,
            "GDU item count disagrees with the completed scan"
        );
        if index.get(root_id).a.read_error && index.get(root_id).end == root_id + 1 {
            let reason = format!("GDU could not read {}", root.display());
            if !allow_partial {
                bail!(reason);
            }
            index.nodes.truncate(root_id as usize);
            index.roots.pop();
            warnings.push(reason);
            skipped_mounts.push(root.clone());
            continue;
        }
        completed_roots.push(root.clone());
        #[cfg(unix)]
        root_identities.push(original_identity);
        capacity.push(crate::growth::volume(root).filter(|end| {
            original_volume
                .as_ref()
                .is_some_and(|start| start.same_root(end))
        }));
        let compressed = MultiGzDecoder::new(File::open(&match_file)?);
        for (i, line) in BufReader::new(compressed).lines().enumerate() {
            if i % 2048 == 0 {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            }
            let mut record: Match = serde_json::from_str(&line?)?;
            record.path = platform::normalize_path(record.path);
            matches.push(record);
        }
        fs::remove_file(&match_file)?;
        exports.push(export);
    }
    if cfg!(windows) {
        warnings.push("GDU does not expose Windows mount-boundary filtering. Reparse paths are excluded from file operations.".into());
    }
    if cancel.load(Ordering::Relaxed) {
        bail!("Cancelled");
    }
    ensure!(
        !completed_roots.is_empty(),
        "No scan location could be indexed. {}",
        warnings.join("\n")
    );
    progress(ScanProgress {
        discovered: Some(index.nodes.len() as u64),
        ..ScanProgress::new(Stage::Summaries)
    });
    index.finish_checked(&settings, matches, cancel)?;
    let policy = policy.context("GDU did not complete a scan")?;
    skipped_mounts.sort_unstable();
    skipped_mounts.dedup();
    if index.summary.category_overcount != 0 {
        warnings.push(format!("Assigned file bytes exceed the GDU root allocation by {}. The root allocation is shown as the scanned total.", crate::model::size(index.summary.category_overcount)));
    }
    Ok(Scan {
        restored: false,
        entire_system,
        index: Arc::new(index),
        roots: completed_roots,
        #[cfg(unix)]
        root_identities,
        drives,
        warnings,
        started_at,
        duration: start.elapsed(),
        engine_time,
        classification_time,
        settings,
        exports,
        capacity,
        skipped_mounts,
        effective_exclusions: exclusions,
        no_delete: policy.blocked,
        policy,
        _scratch: scratch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn stalled_helper_query_is_bounded() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = tempfile::tempdir().unwrap();
        let helper = fixture.path().join("blocked-helper");
        fs::write(&helper, "#!/bin/sh\nexec /bin/sleep 60\n").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        let error =
            query::<serde_json::Value>(&helper, "--drives", Duration::from_millis(50), None)
                .unwrap_err();
        assert!(error.to_string().contains("timed out"));
    }

    #[test]
    fn large_diagnostics_keep_the_failure_cause_and_bound_memory() {
        let mut details = vec![b'x'; 96 << 10];
        let reason = b"\nsaving GDU measurements: no space left on device\n";
        details.extend_from_slice(reason);
        let tail = diagnostic_tail(details.as_slice()).unwrap();
        assert_eq!(tail.len(), 16 << 10);
        assert!(tail.as_bytes().ends_with(reason));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn scan_policy_covers_both_apfs_spellings_without_excluding_the_system_root() {
        let logical = PathBuf::from("/Users/Sample/Excluded fixture");
        let physical = PathBuf::from("/System/Volumes/Data/Users/Sample/Excluded fixture");
        assert_eq!(
            policy_paths(std::slice::from_ref(&logical)),
            policy_paths(std::slice::from_ref(&physical))
        );
        assert_eq!(
            policy_paths(&[logical.clone(), physical.clone()]),
            [physical, logical]
        );
        let data = PathBuf::from("/System/Volumes/Data");
        assert_eq!(policy_paths(std::slice::from_ref(&data)), [data]);
    }
}
