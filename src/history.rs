use crate::{
    gdu::Scan,
    growth::Volume,
    inventory,
    model::{Id, Index, Settings},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BinaryHeap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

pub fn data_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("OPEN_GDU_DATA") {
        return Ok(PathBuf::from(dir));
    }
    Ok(dirs::data_local_dir()
        .context("Local data folder unavailable")?
        .join("open-gdu"))
}

pub fn read<T: serde::de::DeserializeOwned + Default>(name: &str) -> T {
    data_dir()
        .ok()
        .and_then(|dir| open_state_file(&dir.join(name), false).ok())
        .and_then(|f| serde_json::from_reader(BufReader::new(f)).ok())
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
pub fn setup_completed() -> Result<bool> {
    setup_at(&data_dir()?, false)
}

#[cfg(target_os = "macos")]
pub fn complete_setup() -> Result<()> {
    setup_at(&data_dir()?, true).map(|_| ())
}

#[cfg(target_os = "macos")]
fn setup_at(dir: &Path, finish: bool) -> Result<bool> {
    use std::io::{ErrorKind, Read};
    let _lock = storage_lock(dir, "setup.lock")?;
    let path = dir.join("setup.json");
    let complete = if finish {
        true
    } else {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let file = open_state_file(&path, false)?;
                ensure!(file.metadata()?.len() <= 16, "Invalid setup record");
                return Ok(serde_json::from_reader(file.take(17))?);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // Older versions did not write a setup marker. Check before any startup
        // worker can create these files, then record pending even on a fresh Mac.
        [
            "settings.json",
            "scan-access.json",
            "chatgpt-registrations.json",
            BASKET_FILE,
            JOURNAL_NAME,
        ]
        .iter()
        .any(|name| fs::symlink_metadata(dir.join(name)).is_ok_and(|m| m.is_file()))
            || dir.join("snapshots").is_dir()
    };
    write_limited(&path, &complete, 16)?;
    Ok(complete)
}

const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;

pub fn read_settings() -> Result<Settings> {
    read_settings_at(&data_dir()?.join("settings.json")).context(
        "Protection settings could not be loaded. Review settings.json and restart Open-GDU",
    )
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn setup_migrates_existing_profiles_and_remembers_interrupted_setup() {
    let fresh = tempfile::tempdir().unwrap();
    let dir = fresh.path().canonicalize().unwrap();
    assert!(!setup_at(&dir, false).unwrap());
    fs::write(dir.join("scan-access.json"), r#""verified""#).unwrap();
    assert!(!setup_at(&dir, false).unwrap());
    assert!(setup_at(&dir, true).unwrap());
    assert!(setup_at(&dir, false).unwrap());
    fs::write(dir.join("setup.json"), b"truncated").unwrap();
    assert!(setup_at(&dir, false).is_err());
    assert!(setup_at(&dir, true).unwrap());
    assert_eq!(
        fs::read(dir.join("scan-access.json")).unwrap(),
        br#""verified""#
    );

    let legacy = tempfile::tempdir().unwrap();
    let dir = legacy.path().canonicalize().unwrap();
    fs::write(dir.join("settings.json"), b"{}").unwrap();
    assert!(setup_at(&dir, false).unwrap());
    assert_eq!(fs::read(dir.join("settings.json")).unwrap(), b"{}");
}

fn read_settings_at(path: &Path) -> Result<Settings> {
    use std::io::Read;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Settings::default());
        }
        Err(error) => return Err(error.into()),
        Ok(metadata) => ensure!(metadata.is_file(), "Settings must be a regular file"),
    }
    let file = open_state_file(path, false)?;
    ensure!(
        file.metadata()?.len() <= MAX_SETTINGS_BYTES,
        "Settings exceed the size limit"
    );
    let settings: Settings =
        serde_json::from_reader(BufReader::new(file.take(MAX_SETTINGS_BYTES + 1)))?;
    validate_settings(&settings)?;
    Ok(settings)
}

fn validate_settings(settings: &Settings) -> Result<()> {
    use std::path::Component;
    for path in settings.protected.iter().chain(&settings.exclusions) {
        ensure!(
            path.is_absolute() && !path.components().any(|part| part == Component::ParentDir),
            "Protection and exclusion paths must be absolute and contain no parent components"
        );
    }
    ensure!(
        settings.workspace_rules.len() <= crate::workspace::catalog::Rule::LIMIT
            && settings
                .workspace_rules
                .iter()
                .all(crate::workspace::catalog::Rule::valid),
        "Workspace provider rules must specify bounded labels and absolute folder paths"
    );
    ensure!(
        settings.rescue.valid(),
        "Invalid Storage Rescue preferences"
    );
    Ok(())
}

pub fn save_settings(previous: &Settings, updated: &Settings) -> Result<()> {
    save_settings_in(&data_dir()?, previous, updated)
}

fn save_settings_in(dir: &Path, previous: &Settings, updated: &Settings) -> Result<()> {
    validate_settings(updated)?;
    let _lock = storage_lock(dir, "settings.lock")?;
    let path = dir.join("settings.json");
    let live = read_settings_at(&path)?;
    ensure!(
        &live == previous,
        "Preferences changed in another window or process. Restart Open-GDU to load them."
    );
    write_limited(&path, updated, MAX_SETTINGS_BYTES)
}

pub fn read_bounded<T: serde::de::DeserializeOwned + Default>(name: &str, max_bytes: usize) -> T {
    try_read_bounded(name, max_bytes).unwrap_or_default()
}

pub fn try_read_bounded<T: serde::de::DeserializeOwned + Default>(
    name: &str,
    max_bytes: usize,
) -> Result<T> {
    read_bounded_at(&data_dir()?.join(name), max_bytes)
}

pub(crate) fn read_bounded_at<T: serde::de::DeserializeOwned + Default>(
    path: &Path,
    max_bytes: usize,
) -> Result<T> {
    use std::io::Read;
    let file = match open_state_file(path, false) {
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(T::default());
        }
        other => other?,
    };
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= max_bytes,
        "Application state exceeds its size limit"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn open_state_file(path: &Path, append: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).create(append).append(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        let no_links = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        let no_links = libc::O_NOFOLLOW;
        options
            .mode(0o600)
            .custom_flags(no_links | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    ensure!(
        crate::platform::current(&file)?.links == 1,
        "Application state must be a regular file without hard links"
    );
    Ok(file)
}

pub fn write<T: Serialize>(name: &str, value: &T) -> Result<()> {
    let dir = data_dir()?;
    fs::create_dir_all(&dir)?;
    write_limited(&dir.join(name), value, u64::MAX)
}

fn write_json(file: &File, value: &impl Serialize) -> Result<()> {
    use std::io::{BufWriter, Write};
    let mut buffer = BufWriter::new(file);
    serde_json::to_writer(&mut buffer, value)?;
    buffer.flush()?;
    Ok(())
}

pub(crate) fn write_limited(path: &Path, value: &impl Serialize, max_bytes: u64) -> Result<()> {
    let tmp =
        tempfile::NamedTempFile::new_in(path.parent().context("Destination folder unavailable")?)?;
    write_json(tmp.as_file(), value)?;
    ensure!(
        tmp.as_file().metadata()?.len() <= max_bytes,
        "Application state exceeds its size limit"
    );
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    File::open(path.parent().context("Destination folder unavailable")?)?.sync_all()?;
    Ok(())
}

const SNAPSHOT_METADATA_LIMIT: u64 = 4 << 20;
const SNAPSHOT_QUOTA: u64 = 1024 << 20;
const JOURNAL_LIMIT: u64 = 8 << 20;
const JOURNAL_RECORD_LIMIT: u64 = 64 << 10;
pub const QUEUE_LIMIT_BYTES: usize = 12 << 20;
pub const JOURNAL_NAME: &str = "operation-journal.jsonl";
pub const BASKET_FILE: &str = "cleanup-basket.json";
pub const BASKET_LIMIT: usize = 10_000;

pub fn read_basket() -> Result<Vec<crate::operations::Target>> {
    read_basket_at(&data_dir()?.join(BASKET_FILE))
}

fn read_basket_at(path: &Path) -> Result<Vec<crate::operations::Target>> {
    let mut entries: Vec<crate::operations::Target> = read_bounded_at(path, QUEUE_LIMIT_BYTES)
        .context("Could not read the saved cleanup basket")?;
    for entry in &mut entries {
        entry.ensure_id();
    }
    Ok(entries)
}

/// Check the saved basket against one journal snapshot while no removal can start.
pub fn reconcile_basket() -> Result<Vec<crate::operations::Target>> {
    let dir = data_dir()?;
    let Some(_removal) = try_removal_lock(&dir)? else {
        return read_basket();
    };
    reconcile_basket_in(&dir, &operations_in(&dir)?)
}

fn reconcile_basket_in(
    dir: &Path,
    outcomes: &[crate::operations::Outcome],
) -> Result<Vec<crate::operations::Target>> {
    let _lock = storage_lock(dir, "basket.lock")?;
    let basket = dir.join(BASKET_FILE);
    if !read_settings_at(&dir.join("settings.json"))?
        .retention
        .remember_cleanup_queue
    {
        return Ok(Vec::new());
    }
    let mut entries = read_basket_at(&basket)?;
    let original: Vec<_> = entries.iter().map(|item| item.lifecycle.clone()).collect();
    crate::operations::reconcile_entries(&mut entries, outcomes, true);
    if entries.len() != original.len()
        || entries
            .iter()
            .zip(&original)
            .any(|(item, original)| &item.lifecycle != original)
    {
        write_limited(&basket, &entries, QUEUE_LIMIT_BYTES as u64)?;
    }
    Ok(entries)
}

/// Reconcile an ephemeral basket without racing an operation in another window.
pub fn reconcile_unsaved_basket(
    entries: Vec<crate::operations::Target>,
) -> Result<crate::operations::BasketReconciliation> {
    let _lock = lock_removal()?;
    let outcomes = operations()?;
    Ok(crate::operations::BasketReconciliation::run(
        entries,
        &[],
        &outcomes,
        true,
    ))
}

/// Bind the exact bookmarked identities to their journal keys before mutating
/// any files. The caller holds the removal lock for the entire authorization.
pub fn start_basket_operations(
    authorization: &[crate::operations::Target],
    remember: bool,
) -> Result<()> {
    if authorization.is_empty() || !remember {
        return Ok(());
    }
    let dir = data_dir()?;
    let _lock = storage_lock(&dir, "basket.lock")?;
    if !read_settings_at(&dir.join("settings.json"))?
        .retention
        .remember_cleanup_queue
    {
        anyhow::bail!("Basket retention changed. Open the review again.");
    }
    let path = dir.join(BASKET_FILE);
    let mut entries = read_basket_at(&path)?;
    let approvals: HashMap<_, _> = authorization.iter().map(|item| (&item.id, item)).collect();
    let mut matched = 0;
    for item in &mut entries {
        if let Some(approval) = approvals.get(&item.id) {
            ensure!(
                item.path == approval.path && !item.lifecycle.state.busy(),
                "A saved basket item changed or is already being processed"
            );
            item.lifecycle = approval.lifecycle.clone();
            matched += 1;
        }
    }
    ensure!(
        matched == authorization.len(),
        "The saved basket changed. Reopen the review before removing files."
    );
    write_limited(&path, &entries, QUEUE_LIMIT_BYTES as u64)
}

#[derive(Clone)]
pub enum BasketEdit {
    Add(Box<crate::operations::Target>),
    Dismiss(String),
}

pub type BasketEdits = HashMap<PathBuf, BasketEdit>;
pub type BasketStates = HashMap<String, crate::operations::Lifecycle>;

/// Keep concurrent edits to unrelated bookmarks inside the same locked transaction.
pub fn update_basket_states(
    edits: &BasketEdits,
    states: &BasketStates,
    remember: bool,
) -> Result<Option<Vec<crate::operations::Target>>> {
    write_basket_changes(&data_dir()?, edits, states, remember)
}

#[cfg(test)]
fn update_basket_in(
    dir: &Path,
    edits: &BasketEdits,
    remember: bool,
) -> Result<Option<Vec<crate::operations::Target>>> {
    write_basket_changes(dir, edits, &BasketStates::new(), remember)
}

fn write_basket_changes(
    dir: &Path,
    edits: &BasketEdits,
    states: &BasketStates,
    remember: bool,
) -> Result<Option<Vec<crate::operations::Target>>> {
    let _lock = storage_lock(dir, "basket.lock")?;
    let path = dir.join(BASKET_FILE);
    if !read_settings_at(&dir.join("settings.json"))?
        .retention
        .remember_cleanup_queue
    {
        remove_state_file(&path)?;
        return Ok(None);
    }
    if !remember {
        return Ok(None);
    }
    let stored = read_basket_at(&path)?;
    if edits.is_empty() && states.is_empty() {
        return Ok(Some(stored));
    }
    let mut entries: BTreeMap<_, _> = stored
        .into_iter()
        .map(|item| (crate::platform::volume_alias(&item.path).to_owned(), item))
        .collect();
    for (path, change) in edits {
        let alias = crate::platform::volume_alias(path);
        let previous = entries.get(alias);
        if previous.is_some_and(|item| item.lifecycle.state.busy()) {
            continue;
        }
        match change {
            BasketEdit::Add(item) => {
                ensure!(&item.path == path, "Cleanup bookmark path mismatch");
                let mut item = (**item).clone();
                item.ensure_id();
                if let Some(previous) = previous {
                    item.merge_evidence(previous);
                }
                entries.insert(alias.to_owned(), item);
            }
            BasketEdit::Dismiss(id) => {
                if previous.is_some_and(|item| item.id == *id) {
                    entries.remove(alias);
                }
            }
        }
    }
    for item in entries.values_mut() {
        if let Some(state) = states.get(&item.id)
            && !item.lifecycle.state.busy()
            && item.lifecycle.at < state.at
        {
            item.lifecycle = state.clone();
        }
    }
    ensure!(
        entries.len() <= BASKET_LIMIT,
        "Saved cleanup basket is full"
    );
    let entries: Vec<_> = entries.into_values().collect();
    write_limited(&path, &entries, QUEUE_LIMIT_BYTES as u64)?;
    Ok(Some(entries))
}

pub fn save_basket(entries: &[crate::operations::Target], remember: bool) -> Result<()> {
    let dir = data_dir()?;
    let _lock = storage_lock(&dir, "basket.lock")?;
    if !remember {
        return remove_state_file(&dir.join(BASKET_FILE));
    }
    write_limited(&dir.join(BASKET_FILE), &entries, QUEUE_LIMIT_BYTES as u64)
}

pub(crate) fn storage_lock(dir: &Path, name: &str) -> Result<File> {
    fs::create_dir_all(dir)?;
    crate::platform::check_chain(dir)?;
    let file = open_state_file(&dir.join(name), true)?;
    file.lock()?;
    Ok(file)
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub time: i64,
    pub roots: Vec<PathBuf>,
    pub bytes: u64,
    pub complete: bool,
    pub exclusive: bool,
    pub exclusions: Vec<PathBuf>,
    pub categories: BTreeMap<String, u64>,
    #[serde(default)]
    pub category_names_summed: bool,
    pub exports: Vec<PathBuf>,
    pub settings: Settings,
    #[serde(default, deserialize_with = "crate::growth::read_capacities")]
    pub capacity: Vec<Option<Volume>>,
    #[serde(default)]
    pub configuration: Option<String>,
    #[serde(default)]
    pub skipped_mounts: Vec<PathBuf>,
    #[serde(default)]
    pub effective_exclusions: Vec<PathBuf>,
    #[serde(default)]
    pub applications: Vec<inventory::Footprint>,
    #[serde(default)]
    pub witnesses: Vec<FileWitness>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, u64>,
    #[serde(default)]
    pub workspace_providers: Option<BTreeMap<String, u64>>,
}

pub fn save(scan: &Scan) -> Result<Snapshot> {
    save_with_apps(scan, &[], &AtomicBool::new(false))
}

pub fn save_with_apps(
    scan: &Scan,
    applications: &[inventory::Application],
    cancel: &AtomicBool,
) -> Result<Snapshot> {
    let state = data_dir()?;
    let _lock = storage_lock(&state, "snapshot.lock")?;
    let dir = state.join("snapshots");
    fs::create_dir_all(&dir)?;
    let saved = snapshot_directories(&dir)?;
    reclaim_pending_snapshots(&dir)?;
    let retention = read_settings()?.retention;
    ensure!(
        saved.len() < usize::from(retention.snapshot_limit.clamp(1, 100)),
        "Saved scan limit reached. Review stored data in Preferences."
    );
    let mut bytes = 0u64;
    for export in &scan.exports {
        bytes = bytes.saturating_add(fs::metadata(export)?.len());
    }
    for snapshot in &saved {
        for entry in fs::read_dir(snapshot)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                bytes = bytes.saturating_add(entry.metadata()?.len());
            }
        }
    }
    ensure!(
        bytes.saturating_add(SNAPSHOT_METADATA_LIMIT) <= SNAPSHOT_QUOTA,
        "Saved scans would exceed 1 GiB. Review stored data in Preferences."
    );
    let scratch = tempfile::Builder::new()
        .prefix(".pending-scan-")
        .tempdir_in(&dir)?;
    let name = scratch
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(".pending-"))
        .context("Invalid temporary scan name")?;
    let destination = dir.join(name);
    let mut exports = Vec::with_capacity(scan.exports.len());
    for (i, export) in scan.exports.iter().enumerate() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let name = if export.extension().is_some_and(|ext| ext == "gz") {
            format!("{i}.json.gz")
        } else {
            format!("{i}.json")
        };
        let mut reader = BufReader::new(File::open(export)?);
        let mut output = File::create(scratch.path().join(&name))?;
        use std::io::{Read, Write};
        let mut buffer = [0u8; 128 << 10];
        loop {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            let used = reader.read(&mut buffer)?;
            if used == 0 {
                break;
            }
            output.write_all(&buffer[..used])?;
        }
        output.sync_all()?;
        exports.push(destination.join(&name));
    }
    let mut snapshot = Snapshot::measurement(scan, applications);
    snapshot.witnesses = file_witnesses(scan);
    snapshot.workspaces = workspace_totals(&scan.index, cancel)?;
    snapshot.workspace_providers = Some(
        crate::workspace::catalog::build(&scan.index, &scan.settings.workspace_rules, cancel)?
            .provider_totals(),
    );
    snapshot.exports = exports;
    let metadata = File::create_new(scratch.path().join("snapshot.json"))?;
    write_json(&metadata, &snapshot)?;
    ensure!(
        metadata.metadata()?.len() <= SNAPSHOT_METADATA_LIMIT,
        "Saved scan metadata exceeds 4 MiB"
    );
    metadata.sync_all()?;
    drop(metadata);
    #[cfg(unix)]
    File::open(scratch.path())?.sync_all()?;
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    ensure!(
        fs::symlink_metadata(&destination)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "Saved scan destination already exists"
    );
    fs::rename(scratch.path(), destination)?;
    let _ = scratch.keep();
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(snapshot)
}

impl Snapshot {
    pub fn measurement(scan: &Scan, apps: &[inventory::Application]) -> Self {
        let mut categories = BTreeMap::new();
        for &(category, bytes) in &scan.index.summary.categories {
            let name = scan.index.category(category).to_owned();
            *categories.entry(name).or_default() += bytes;
        }
        Self {
            time: crate::platform::unix_seconds(Some(scan.started_at)).unwrap_or(0),
            roots: scan.roots.clone(),
            bytes: scan.index.summary.allocated,
            complete: scan.index.summary.uncertain_entries == 0,
            exclusive: scan.settings.exclusive,
            exclusions: scan.settings.exclusions.clone(),
            exports: Vec::new(),
            categories,
            category_names_summed: true,
            settings: Settings {
                rescue: crate::rescue::Preferences::default(),
                ..scan.settings.clone()
            },
            capacity: scan.capacity.clone(),
            configuration: Some(scan.configuration_revision().to_owned()),
            skipped_mounts: scan.skipped_mounts.clone(),
            effective_exclusions: scan.effective_exclusions.clone(),
            applications: inventory::footprints(&scan.index, apps),
            witnesses: Vec::new(),
            workspaces: BTreeMap::new(),
            workspace_providers: None,
        }
    }

    /// Older snapshots stored only the last nonzero category for a repeated label.
    pub fn category_bytes(&self, name: &str) -> Option<u64> {
        let Some(&bytes) = self.categories.get(name) else {
            return Some(0);
        };
        if !self.category_names_summed {
            let builtin = usize::from(crate::model::CATEGORIES.contains(&name));
            let custom = self
                .settings
                .categories
                .iter()
                .filter(|c| c.name == name)
                .count();
            if builtin + custom > 1 {
                return None;
            }
        }
        Some(bytes)
    }

    /// Some(false) means the legacy snapshot can only be compared by path.
    pub fn same_scope(&self, other: &Self) -> Option<bool> {
        if self.roots.is_empty()
            || self.roots != other.roots
            || self.exclusive != other.exclusive
            || self.exclusions != other.exclusions
            || !self.complete
            || !other.complete
        {
            return None;
        }
        if self.configuration.is_none() || other.configuration.is_none() {
            return Some(false);
        }
        if self.configuration != other.configuration
            || self.skipped_mounts != other.skipped_mounts
            || self.effective_exclusions != other.effective_exclusions
            || self.capacity.len() != self.roots.len()
            || other.capacity.len() != self.roots.len()
        {
            return None;
        }
        let mut verified = true;
        for (a, b) in self.capacity.iter().zip(&other.capacity) {
            match (a, b) {
                (Some(a), Some(b)) if !a.same_root(b) => return None,
                (Some(_), Some(_)) => {}
                _ => verified = false,
            }
        }
        #[cfg(target_os = "macos")]
        if !verified {
            return None;
        }
        Some(verified)
    }
}

pub fn sort_snapshots(snapshots: &mut [Snapshot]) {
    snapshots.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.exports.cmp(&b.exports)));
}

pub struct SnapshotCatalog {
    pub scans: Vec<Snapshot>,
    pub unreadable: usize,
}

pub fn list() -> Result<SnapshotCatalog> {
    list_at(&data_dir()?.join("snapshots"))
}

fn list_at(dir: &Path) -> Result<SnapshotCatalog> {
    let mut scans = Vec::new();
    let mut unreadable = 0;
    for dir in snapshot_directories(dir)? {
        match read_snapshot(&dir) {
            Ok(scan) => scans.push(scan),
            Err(_) => unreadable += 1,
        }
    }
    sort_snapshots(&mut scans);
    Ok(SnapshotCatalog { scans, unreadable })
}

fn read_snapshot(dir: &Path) -> Result<Snapshot> {
    let file = open_state_file(&dir.join("snapshot.json"), false)?;
    ensure!(
        file.metadata()?.len() <= SNAPSHOT_METADATA_LIMIT,
        "Saved scan metadata exceeds 4 MiB"
    );
    use std::io::Read;
    let mut snapshot: Snapshot =
        serde_json::from_reader(BufReader::new(file.take(SNAPSHOT_METADATA_LIMIT)))?;
    ensure!(
        snapshot.exports.len() == snapshot.roots.len(),
        "Saved scan root count mismatch"
    );
    for (i, export) in snapshot.exports.iter_mut().enumerate() {
        let compressed = format!("{i}.json.gz");
        let name = if export
            .file_name()
            .is_some_and(|name| name == compressed.as_str())
        {
            compressed
        } else {
            format!("{i}.json")
        };
        *export = dir.join(name);
    }
    Ok(snapshot)
}

fn snapshot_directories(dir: &Path) -> Result<Vec<PathBuf>> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(metadata) => ensure!(metadata.is_dir(), "Saved scan folder is not a directory"),
    }
    let mut directories = Vec::new();
    for (i, entry) in fs::read_dir(dir)?.enumerate() {
        ensure!(i < 512, "Saved scan directory exceeds its entry limit");
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.file_name().to_string_lossy().starts_with("scan-") {
            directories.push(entry.path());
        }
    }
    Ok(directories)
}

pub fn recover_pending_snapshots() -> Result<()> {
    let state = data_dir()?;
    let _lock = storage_lock(&state, "snapshot.lock")?;
    remove_state_file(&state.join(crate::gdu::last_scan::PENDING_NAME))?;
    let snapshots = state.join("snapshots");
    if !snapshots.try_exists()? {
        return Ok(());
    }
    reclaim_pending_snapshots(&snapshots)
}

fn reclaim_pending_snapshots(dir: &Path) -> Result<()> {
    crate::platform::check_chain(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix(".pending-scan-")) else {
            continue;
        };
        if suffix.len() != 6
            || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            || !entry.file_type()?.is_dir()
        {
            continue;
        }
        let path = entry.path();
        // Incomplete directories may lack metadata. Unexpected files and
        // directories are left alone, so recovery only removes generated data.
        if let Ok(files) = snapshot_files(&path) {
            for file in files {
                remove_state_file(&file)?;
            }
            fs::remove_dir(path)?;
        }
    }
    Ok(())
}

fn snapshot_files(snapshot: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(snapshot)? {
        // Even the shortest JSON export name consumes more than seven metadata bytes.
        // This bound admits every snapshot the writer can publish.
        let max_exports = (SNAPSHOT_METADATA_LIMIT / 7) as usize;
        ensure!(
            files.len() <= max_exports,
            "Saved scan contains too many files"
        );
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("Unrecognized saved scan file")?;
        let known = name == "snapshot.json"
            || name
                .strip_suffix(".json.gz")
                .or_else(|| name.strip_suffix(".json"))
                .is_some_and(|i| {
                    i.parse::<usize>()
                        .is_ok_and(|n| n < max_exports && i == n.to_string())
                });
        ensure!(
            known && entry.file_type()?.is_file(),
            "Unrecognized saved scan file"
        );
        open_state_file(&entry.path(), false)?;
        files.push(entry.path());
    }
    Ok(files)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StoredData {
    Scans,
    Journal,
    Fingerprints,
    Basket,
}

impl StoredData {
    pub fn name(self) -> &'static str {
        match self {
            Self::Scans => "Saved scans",
            Self::Journal => "Removal history",
            Self::Fingerprints => "Duplicate fingerprints",
            Self::Basket => "Cleanup basket",
        }
    }
}

pub fn clear_stored_data(category: StoredData) -> Result<()> {
    let dir = data_dir()?;
    match category {
        StoredData::Scans => {
            let _lock = storage_lock(&dir, "snapshot.lock")?;
            remove_state_file(&dir.join(crate::gdu::last_scan::PENDING_NAME))?;
            remove_state_file(&dir.join(crate::gdu::last_scan::FILE_NAME))?;
            for snapshot in snapshot_directories(&dir.join("snapshots"))? {
                let files = snapshot_files(&snapshot)?;
                ensure!(
                    files.iter().any(|p| p.ends_with("snapshot.json")),
                    "Saved scan metadata is missing"
                );
                for file in files {
                    remove_state_file(&file)?;
                }
                fs::remove_dir(snapshot)?;
            }
            Ok(())
        }
        StoredData::Journal => {
            let _removal_lock = lock_removal()?;
            let _lock = storage_lock(&dir, "journal.lock")?;
            let entries = read_journal(&dir.join(JOURNAL_NAME))?;
            ensure!(
                entries.values().all(|outcome| !recoverable_record(outcome)),
                "Resolve pending removal recovery before clearing history"
            );
            remove_state_file(&dir.join(JOURNAL_NAME))?;
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name();
                let saved_tail = name
                    .to_str()
                    .and_then(|name| name.strip_prefix("operation-journal-tail-"))
                    .and_then(|name| name.strip_suffix(".bin"))
                    .is_some_and(|hash| {
                        hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    });
                if saved_tail {
                    remove_state_file(&entry.path())?;
                }
            }
            remove_state_file(&dir.join("last-impact.json"))
        }
        StoredData::Fingerprints => remove_state_file(&dir.join("duplicate-fingerprints.v3")),
        StoredData::Basket => {
            let _lock = storage_lock(&dir, "basket.lock")?;
            remove_state_file(&dir.join(BASKET_FILE))
        }
    }
}

pub(crate) fn remove_state_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(metadata) => ensure!(
            metadata.is_file(),
            "Refusing to clear a non-regular stored file"
        ),
    }
    crate::platform::check_chain(path.parent().context("Missing stored data directory")?)?;
    open_state_file(path, false)?;
    fs::remove_file(path)?;
    Ok(())
}

/// Inferred associations from saved inventories that were covered by both scans.
pub fn leftovers<'a>(
    scan: &Scan,
    apps: &[inventory::Application],
    saved: &'a [Snapshot],
    query: &str,
) -> Vec<(&'a inventory::Footprint, Vec<inventory::Component>)> {
    let reference = Snapshot::measurement(scan, &[]);
    let installed = apps
        .iter()
        .map(|app| app.identifier.as_str())
        .collect::<HashSet<_>>();
    let home = dirs::home_dir();
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for (_, snapshot) in crate::growth::series(&reference, saved).into_iter().rev() {
        for app in &snapshot.applications {
            if app.bundle_bytes.is_none()
                || installed.contains(app.identifier.as_str())
                || (!query.is_empty()
                    && !app.name.to_lowercase().contains(query)
                    && !app.identifier.to_lowercase().contains(query))
                || !seen.insert(app.identifier.as_str())
                || scan.index.find_alias(&app.bundle).is_some()
            {
                continue;
            }
            let lookup = inventory::Application {
                identifier: app.identifier.clone(),
                ..Default::default()
            };
            let (parts, _) = inventory::components(&scan.index, &lookup, home.as_deref(), true);
            if !parts.is_empty() {
                candidates.push((app, parts));
                if candidates.len() == 16 {
                    return candidates;
                }
            }
        }
    }
    candidates
}

#[derive(Default)]
pub struct Changes {
    pub dirs: Vec<(PathBuf, i128)>,
    pub files: Vec<(PathBuf, i128)>,
    pub events: Vec<FileEvent>,
    pub counts: [usize; 4],
    pub allocation: i128,
    pub percent: Option<f64>,
    pub before: i64,
    pub after: i64,
    pub verified_scope: bool,
    pub historical_target: bool,
    pub categories: Vec<(String, i128)>,
    pub applications: Vec<ApplicationChange>,
    pub workspaces: Vec<(String, i128)>,
}

pub struct ApplicationChange {
    pub name: String,
    pub bundle: PathBuf,
    pub allocated_delta: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum EventKind {
    Appeared,
    Disappeared,
    Modified,
    Relocated,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Appeared => "Appeared",
            Self::Disappeared => "Disappeared",
            Self::Modified => "Modified",
            Self::Relocated => "Relocated",
        }
    }
}

pub struct FileEvent {
    pub kind: EventKind,
    pub path: PathBuf,
    pub previous_path: Option<PathBuf>,
    pub delta: i128,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FileWitness {
    path: PathBuf,
    identity: (u64, (i64, u32), [u8; 16]),
    length: u64,
    modified: i64,
    allocation: u64,
}

pub fn compare(scan: &Scan, snapshot: &Snapshot) -> Result<Changes> {
    compare_checked(scan, snapshot, &AtomicBool::new(false))
}

pub fn compare_checked(scan: &Scan, snapshot: &Snapshot, cancel: &AtomicBool) -> Result<Changes> {
    compare_with_apps(scan, snapshot, &[], cancel)
}

pub fn compare_with_apps(
    scan: &Scan,
    before: &Snapshot,
    apps: &[inventory::Application],
    cancel: &AtomicBool,
) -> Result<Changes> {
    let mut after = Snapshot::measurement(scan, apps);
    let verified_scope = compatible(before, &after)?;
    if verified_scope {
        after.witnesses = file_witnesses(scan);
        if !before.workspaces.is_empty() {
            after.workspaces = workspace_totals(&scan.index, cancel)?;
        }
    }
    let old = load_index(before, cancel)?;
    compare_indexes(
        before,
        &old,
        &after,
        &scan.index,
        verified_scope,
        false,
        cancel,
    )
}

pub fn compare_saved(before: &Snapshot, after: &Snapshot, cancel: &AtomicBool) -> Result<Changes> {
    let verified_scope = compatible(before, after)?;
    let old = load_index(before, cancel)?;
    let new = load_index(after, cancel)?;
    compare_indexes(before, &old, after, &new, verified_scope, true, cancel)
}

fn compatible(before: &Snapshot, after: &Snapshot) -> Result<bool> {
    ensure!(
        before.time <= after.time,
        "Choose the earlier scan as the starting point"
    );
    before.same_scope(after).context(
        "Comparisons require complete scans of the same roots, volumes, mount coverage and GDU settings.",
    )
}

fn load_index(snapshot: &Snapshot, cancel: &AtomicBool) -> Result<Index> {
    ensure!(
        snapshot.roots.len() == snapshot.exports.len(),
        "Missing snapshot exports"
    );
    let mut index = Index::default();
    for (root, export) in snapshot.roots.iter().zip(&snapshot.exports) {
        let id = index.ingest_export(open_state_file(export, false)?, root, cancel)?;
        ensure!(
            (id..index.get(id).end).all(|i| {
                let node = index.get(i);
                !node.a.read_error && !node.unsafe_name
            }),
            "The saved export contains inaccessible or ambiguous paths"
        );
    }
    let measured = index
        .roots
        .iter()
        .map(|&id| u128::from(index.get(id).a.allocated))
        .sum::<u128>();
    ensure!(
        measured == u128::from(snapshot.bytes),
        "Saved allocation disagrees with GDU exports"
    );
    Ok(index)
}

fn workspace_totals(index: &Index, cancel: &AtomicBool) -> Result<BTreeMap<String, u64>> {
    let report = crate::workspace::analyse(index, cancel)?;
    let mut groups = crate::workspace::Ecosystem::ALL
        .into_iter()
        .map(|group| (group.label().to_owned(), 0))
        .collect::<BTreeMap<_, _>>();
    for group in report.groups {
        groups.insert(group.ecosystem.label().to_owned(), group.allocated);
    }
    Ok(groups)
}

#[cfg(target_os = "macos")]
fn file_witnesses(scan: &Scan) -> Vec<FileWitness> {
    use crate::platform;
    use std::os::unix::fs::MetadataExt;
    let index = &scan.index;
    let start = scan.started_at.duration_since(std::time::UNIX_EPOCH).ok();
    index
        .summary
        .top_files
        .iter()
        .filter_map(|&id| {
            let entry = index.get(id);
            if entry.a.hlnkc || entry.a.notreg || entry.unsafe_name || entry.a.apparent < 16 << 20 {
                return None;
            }
            let start = start?;
            let root = index.roots.binary_search(&index.root(id)).ok()?;
            let volume = scan.capacity.get(root)?.as_ref()?;
            let path = index.path(id);
            if platform::cloud_location(&path) {
                return None;
            }
            let (_, meta) = platform::open_metadata(&path).ok()?;
            let fingerprint = platform::live_fingerprint(&meta);
            let modified = entry.a.mtime?;
            if !meta.is_file()
                || meta.dev() != volume.device
                || meta.nlink() != 1
                || !crate::duplicates::matches_scan(index, id, &fingerprint)
                || !fingerprint.changed.is_some_and(|(secs, nanos)| {
                    (secs, nanos) <= (start.as_secs() as i64, i64::from(start.subsec_nanos()))
                })
            {
                return None;
            }
            Some(FileWitness {
                path,
                identity: (meta.ino(), crate::growth::birth(&meta)?, volume.uuid),
                length: meta.len(),
                modified,
                allocation: entry.a.allocated,
            })
        })
        .collect()
}

#[cfg(not(target_os = "macos"))]
fn file_witnesses(_: &Scan) -> Vec<FileWitness> {
    Vec::new()
}

fn compare_indexes(
    before: &Snapshot,
    old: &Index,
    after: &Snapshot,
    new: &Index,
    verified_scope: bool,
    historical_target: bool,
    cancel: &AtomicBool,
) -> Result<Changes> {
    let allocation = i128::from(after.bytes) - i128::from(before.bytes);
    let mut result = Changes {
        allocation,
        before: before.time,
        after: after.time,
        percent: (before.bytes != 0).then(|| allocation as f64 * 100.0 / before.bytes as f64),
        historical_target,
        verified_scope,
        ..Changes::default()
    };
    if before.settings.categories == after.settings.categories {
        result.categories = deltas(
            before
                .categories
                .iter()
                .map(|(name, b)| (name.as_str(), *b)),
            after.categories.iter().map(|(name, b)| (name.as_str(), *b)),
        );
        result.categories.retain(|(name, _)| {
            before.category_bytes(name).is_some() && after.category_bytes(name).is_some()
        });
    }
    if verified_scope && !before.workspaces.is_empty() && !after.workspaces.is_empty() {
        result.workspaces = deltas(
            before
                .workspaces
                .iter()
                .map(|(name, b)| (name.as_str(), *b)),
            after.workspaces.iter().map(|(name, b)| (name.as_str(), *b)),
        );
    }
    let earlier: HashMap<_, _> = before
        .applications
        .iter()
        .map(|a| ((a.identifier.as_str(), a.bundle.as_path()), a))
        .collect();
    for app in &after.applications {
        if let Some(old) = earlier.get(&(app.identifier.as_str(), app.bundle.as_path()))
            && app.coverage == old.coverage
        {
            let delta = i128::from(app.allocated) - i128::from(old.allocated);
            if delta != 0 {
                result.applications.push(ApplicationChange {
                    name: app.name.clone(),
                    bundle: app.bundle.clone(),
                    allocated_delta: delta,
                });
            }
        }
    }
    result
        .applications
        .sort_unstable_by_key(|app| std::cmp::Reverse(app.allocated_delta.abs()));
    result.applications.truncate(20);
    let mut moved_old = HashSet::new();
    let mut moved_new = HashSet::new();
    if verified_scope {
        for to in &after.witnesses {
            if let Some(from) = before.witnesses.iter().find(|from| {
                from.identity == to.identity
                    && from.path != to.path
                    && from.length == to.length
                    && from.modified == to.modified
                    && from.allocation == to.allocation
            }) && let (Some(old_id), Some(new_id)) = (old.find(&from.path), new.find(&to.path))
                && old.find(&to.path).is_none()
                && new.find(&from.path).is_none()
                && moved_old.insert(old_id)
                && moved_new.insert(new_id)
            {
                result.counts[EventKind::Relocated as usize] += 1;
                result.events.push(FileEvent {
                    kind: EventKind::Relocated,
                    path: to.path.clone(),
                    previous_path: Some(from.path.clone()),
                    delta: 0,
                });
            }
        }
    }

    // Match one sibling list at a time. Keep IDs for the largest changes;
    // only those rows need to reconstruct full absolute paths.
    let mut pending = old
        .roots
        .iter()
        .copied()
        .zip(new.roots.iter().copied())
        .map(|(a, b)| (Some(a), Some(b)))
        .collect::<Vec<_>>();
    let mut top_dirs = BinaryHeap::new();
    let mut top_files = BinaryHeap::new();
    let mut visited = 0_usize;
    while let Some((a, b)) = pending.pop() {
        visited += 1;
        if visited.is_multiple_of(1024) {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        }
        let left = a.map(|id| old.get(id));
        let right = b.map(|id| new.get(id));
        let was_folder = left.is_some_and(|n| n.folder);
        let is_folder = right.is_some_and(|n| n.folder);
        if was_folder || is_folder {
            if was_folder && b.is_some() && !is_folder {
                pending.push((a, None));
                pending.push((None, b));
                continue;
            }
            if is_folder && a.is_some() && !was_folder {
                pending.push((a, None));
                pending.push((None, b));
                continue;
            }
            let delta = i128::from(right.map_or(0, |n| n.a.allocated))
                - i128::from(left.map_or(0, |n| n.a.allocated));
            if delta != 0 && right.or(left).is_some_and(|n| n.parent.is_some()) {
                retain(&mut top_dirs, delta, a, b, 0);
            }
            let mut left = a
                .iter()
                .flat_map(|&id| old.children(id))
                .collect::<Vec<_>>();
            let mut right = b
                .iter()
                .flat_map(|&id| new.children(id))
                .collect::<Vec<_>>();
            if left.is_empty() {
                pending.extend(right.into_iter().map(|id| (None, Some(id))));
                continue;
            }
            if right.is_empty() {
                pending.extend(left.into_iter().map(|id| (Some(id), None)));
                continue;
            }
            left.sort_unstable_by_key(|&id| old.get(id).a.name.as_str());
            right.sort_unstable_by_key(|&id| new.get(id).a.name.as_str());
            let mut l = left.into_iter().peekable();
            let mut r = right.into_iter().peekable();
            while let (Some(&a), Some(&b)) = (l.peek(), r.peek()) {
                use std::cmp::Ordering::*;
                pending.push(match old.get(a).a.name.cmp(&new.get(b).a.name) {
                    Less => (l.next(), None),
                    Greater => (None, r.next()),
                    Equal => (l.next(), r.next()),
                });
            }
            pending.extend(l.map(|id| (Some(id), None)));
            pending.extend(r.map(|id| (None, Some(id))));
            continue;
        }

        if left
            .into_iter()
            .chain(right)
            .any(|n| n.a.hlnkc || n.a.notreg)
            || a.is_some_and(|id| moved_old.contains(&id))
            || b.is_some_and(|id| moved_new.contains(&id))
        {
            continue;
        }
        let (kind, delta) = match (left, right) {
            (None, Some(n)) => (EventKind::Appeared, i128::from(n.a.allocated)),
            (Some(n), None) => (EventKind::Disappeared, -i128::from(n.a.allocated)),
            (Some(a), Some(b))
                if a.a.allocated != b.a.allocated
                    || a.a.apparent != b.a.apparent
                    || a.a
                        .mtime
                        .zip(b.a.mtime)
                        .is_some_and(|(before, after)| before != after) =>
            {
                (
                    EventKind::Modified,
                    i128::from(b.a.allocated) - i128::from(a.a.allocated),
                )
            }
            _ => continue,
        };
        result.counts[kind as usize] += 1;
        retain(&mut top_files, delta, a, b, kind as usize);
    }
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let path =
        |a: Option<Id>, b: Option<Id>| b.map_or_else(|| old.path(a.unwrap()), |id| new.path(id));
    for std::cmp::Reverse((_, a, b, _, delta)) in top_dirs.into_sorted_vec() {
        result.dirs.push((path(a, b), delta));
    }
    for std::cmp::Reverse((_, a, b, kind, delta)) in top_files.into_sorted_vec() {
        let path = path(a, b);
        if delta != 0 {
            result.files.push((path.clone(), delta));
        }
        result.events.push(FileEvent {
            kind: [
                EventKind::Appeared,
                EventKind::Disappeared,
                EventKind::Modified,
            ][kind],
            path,
            previous_path: None,
            delta,
        });
    }
    Ok(result)
}

type ChangeHeap = BinaryHeap<std::cmp::Reverse<(u128, Option<Id>, Option<Id>, usize, i128)>>;

fn retain(heap: &mut ChangeHeap, delta: i128, a: Option<Id>, b: Option<Id>, kind: usize) {
    let entry = std::cmp::Reverse((delta.unsigned_abs(), a, b, kind, delta));
    if heap.len() < 20 {
        heap.push(entry);
    } else if heap.peek().is_some_and(|lowest| entry < *lowest) {
        *heap.peek_mut().expect("nonempty heap") = entry;
    }
}

fn deltas<'a>(
    before: impl Iterator<Item = (&'a str, u64)>,
    after: impl Iterator<Item = (&'a str, u64)>,
) -> Vec<(String, i128)> {
    let mut values = BTreeMap::new();
    for (name, bytes) in before {
        *values.entry(name).or_default() -= i128::from(bytes);
    }
    for (name, bytes) in after {
        *values.entry(name).or_default() += i128::from(bytes);
    }
    let mut rows = values
        .into_iter()
        .filter(|(_, delta)| *delta != 0)
        .map(|(name, delta): (&str, i128)| (name.to_owned(), delta))
        .collect::<Vec<_>>();
    rows.sort_unstable_by_key(|(_, delta)| std::cmp::Reverse(delta.abs()));
    rows
}

#[derive(Serialize, Deserialize)]
struct JournalRecord {
    key: String,
    outcome: crate::operations::Outcome,
}

pub fn journal_key() -> String {
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };
    static ORDINAL: AtomicU64 = AtomicU64::new(0);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "{time:032}-{}-{}",
        std::process::id(),
        ORDINAL.fetch_add(1, Ordering::Relaxed)
    )
}

fn try_state_lock(dir: &Path, name: &str) -> Result<Option<File>> {
    fs::create_dir_all(dir)?;
    crate::platform::check_chain(dir)?;
    let file = open_state_file(&dir.join(name), true)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn try_removal_lock(dir: &Path) -> Result<Option<File>> {
    try_state_lock(dir, "removal.lock")
}

#[cfg(target_os = "macos")]
pub fn try_menu_lock() -> Result<Option<File>> {
    try_state_lock(&data_dir()?, "menu-capacity.lock")
}

#[cfg(target_os = "macos")]
pub fn try_scan_access_lock() -> Result<Option<File>> {
    try_state_lock(&data_dir()?, "scan-access.lock")
}

#[cfg(target_os = "macos")]
pub fn try_security_inbox_lock() -> Result<Option<File>> {
    try_state_lock(&data_dir()?, "security-inbox.lock")
}

pub fn lock_removal() -> Result<File> {
    try_removal_lock(&data_dir()?)?
        .context("A removal review is in progress in another Open-GDU window")
}

pub fn record(key: &str, outcome: &crate::operations::Outcome) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let dir = data_dir()?;
    let _lock = storage_lock(&dir, "journal.lock")?;
    let path = dir.join(JOURNAL_NAME);
    let mut line = serde_json::to_vec(&JournalRecord {
        key: key.into(),
        outcome: outcome.clone(),
    })?;
    line.push(b'\n');
    ensure!(
        line.len() as u64 <= JOURNAL_RECORD_LIMIT,
        "Removal record exceeds 64 KiB"
    );
    let mut file = open_state_file(&path, true)?;
    let current_bytes = file.metadata()?.len();
    if current_bytes != 0 {
        let mut ending = [0];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut ending)?;
        ensure!(
            ending[0] == b'\n',
            "Removal journal is interrupted. Keep a copy and review outstanding recoveries."
        );
    }
    if current_bytes.saturating_add(line.len() as u64) > JOURNAL_LIMIT {
        drop(file);
        let mut entries = read_journal(&path)?;
        entries.insert(key.into(), outcome.clone());
        let limit = read_settings()?.retention.journal_entries;
        return rewrite_journal(&path, entries, limit, Some(key));
    }
    file.write_all(&line)?;
    file.sync_all()?;
    #[cfg(unix)]
    if current_bytes == 0 {
        File::open(&dir)?.sync_all()?;
    }
    Ok(())
}

fn read_journal(path: &Path) -> Result<BTreeMap<String, crate::operations::Outcome>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
        Ok(metadata) => ensure!(
            metadata.len() <= JOURNAL_LIMIT,
            "Removal journal exceeds 8 MiB. Keep a copy and review outstanding recoveries."
        ),
    }
    use std::io::Read;
    let file = open_state_file(path, false)?;
    parse_journal(BufReader::new(file.take(JOURNAL_LIMIT + 1)))
}

fn parse_journal(mut input: impl BufRead) -> Result<BTreeMap<String, crate::operations::Outcome>> {
    let mut entries = BTreeMap::new();
    let mut line = Vec::new();
    while input.read_until(b'\n', &mut line)? != 0 {
        ensure!(
            line.ends_with(b"\n"),
            "Removal journal is interrupted. Keep a copy and review outstanding recoveries."
        );
        if line != b"\n" {
            let record: JournalRecord = serde_json::from_slice(&line)
                .context("Removal journal is unreadable. Keep a copy for recovery.")?;
            entries.insert(record.key, record.outcome);
        }
        line.clear();
    }
    Ok(entries)
}

fn recover_journal_tail(path: &Path) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut file = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => open_state_file(path, true)?,
    };
    let len = file.metadata()?.len();
    ensure!(
        len <= JOURNAL_LIMIT,
        "Removal journal exceeds 8 MiB. Keep a copy and review outstanding recoveries."
    );
    if len == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let start = len.saturating_sub(JOURNAL_RECORD_LIMIT + 1);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    (&mut file)
        .take(JOURNAL_RECORD_LIMIT + 1)
        .read_to_end(&mut tail)?;
    let split = tail
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map(|index| index + 1);
    ensure!(
        split.is_some() || start == 0,
        "No complete removal journal boundary found. Keep a copy for recovery."
    );
    let split = split.unwrap_or_default();
    let prefix = start + split as u64;
    let tail = &tail[split..];
    ensure!(
        tail.len() as u64 <= JOURNAL_RECORD_LIMIT,
        "Interrupted removal record exceeds 64 KiB"
    );
    file.seek(SeekFrom::Start(0))?;
    parse_journal(BufReader::new((&mut file).take(prefix)))?;
    if serde_json::from_slice::<JournalRecord>(tail).is_ok() {
        // A process can stop between the complete JSON object and its delimiter.
        file.write_all(b"\n")?;
        file.sync_all()?;
        return Ok(());
    }

    let dir = path.parent().context("Missing journal directory")?;
    let archive = dir.join(format!("operation-journal-tail-{}.bin", blake3::hash(tail)));
    if !archive.exists() {
        let count = fs::read_dir(dir)?
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("operation-journal-tail-")
            })
            .take(16)
            .count();
        ensure!(
            count < 16,
            "Removal journal recovery archive is full. Keep a copy for review."
        );
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(tail)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&archive)?;
    }
    let mut saved = Vec::new();
    open_state_file(&archive, false)?
        .take(JOURNAL_RECORD_LIMIT + 1)
        .read_to_end(&mut saved)?;
    ensure!(saved == tail, "Interrupted record could not be preserved");
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    file.set_len(prefix)?;
    file.sync_all()?;
    Ok(())
}

pub fn local_recovery_pending(outcome: &crate::operations::Outcome) -> bool {
    if outcome.recovery_reviewed_at.is_none()
        && outcome.removal.as_ref().is_some_and(|trace| {
            matches!(
                trace.phase.state,
                crate::operations::State::Processing
                    | crate::operations::State::Verifying
                    | crate::operations::State::Reconciling
            )
        })
    {
        return true;
    }
    outcome.recovery_reviewed_at.is_none()
        && !outcome.verified
        && outcome.finder_witness.is_none()
        && (outcome.result.starts_with("Approved. If interrupted")
            || outcome.result.contains("Restore returned:"))
}

fn recoverable_record(outcome: &crate::operations::Outcome) -> bool {
    outcome.finder_witness.is_some() || local_recovery_pending(outcome)
}

pub fn acknowledge_local_recovery(key: &str) -> Result<()> {
    acknowledge_local_recovery_at(&data_dir()?, key)
}

fn acknowledge_local_recovery_at(dir: &Path, key: &str) -> Result<()> {
    let _removal = try_removal_lock(dir)?.context("A removal is still in progress")?;
    let _journal = storage_lock(dir, "journal.lock")?;
    let path = dir.join(JOURNAL_NAME);
    let mut entries = read_journal(&path)?;
    let outcome = entries
        .get_mut(key)
        .context("This journal record is no longer available")?;
    ensure!(
        local_recovery_pending(outcome),
        "This record has no pending local recovery"
    );
    if let Some(trace) = &outcome.removal
        && trace.phase.state == crate::operations::State::Reconciling
    {
        use crate::operations::State;
        match trace.witness.observe(&outcome.path) {
            Ok(true) => outcome.transition(State::Missing, "Recovery reviewed. The original path is absent, and the removal outcome remains unverified.")?,
            Ok(false) => outcome.transition(State::Failed, "Recovery reviewed. The original item remains in place. Validate it again to retry.")?,
            Err(_) => (),
        }
    }
    outcome.recovery_reviewed_at = Some(crate::model::now());
    let limit = read_settings_at(&dir.join("settings.json"))?
        .retention
        .journal_entries;
    rewrite_journal(&path, entries, limit, Some(key))
}

fn removal_reservations(journal: &Path) -> Result<HashSet<String>> {
    Ok(read_basket_at(&journal.with_file_name(BASKET_FILE))?
        .into_iter()
        .filter(|item| {
            matches!(
                item.lifecycle.state,
                crate::operations::State::Processing
                    | crate::operations::State::Verifying
                    | crate::operations::State::Reconciling
            )
        })
        .filter_map(|item| item.lifecycle.operation)
        .collect())
}

fn rewrite_journal(
    path: &Path,
    entries: BTreeMap<String, crate::operations::Outcome>,
    limit: u16,
    new_record: Option<&str>,
) -> Result<()> {
    use std::io::Write;
    let limit = usize::from(limit.clamp(32, 4096));
    let reserved = removal_reservations(path)?;
    let mut required = Vec::new();
    let mut completed = Vec::new();
    let mut required_bytes = 0;
    let mut required_completed = 0;
    for (key, outcome) in entries.into_iter().rev() {
        let recovery = recoverable_record(&outcome) || reserved.contains(&key);
        let keep = recovery || new_record == Some(key.as_str());
        if !keep && completed.len() == limit {
            continue;
        }
        let mut line = serde_json::to_vec(&JournalRecord { key, outcome })?;
        line.push(b'\n');
        if keep {
            required_bytes += line.len() as u64;
            required_completed += usize::from(!recovery);
            required.push(line);
        } else {
            completed.push(line);
        }
    }
    ensure!(
        required_bytes <= JOURNAL_LIMIT,
        "Removal journal is full. Review pending recoveries."
    );
    let parent = path.parent().context("Missing app data folder")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    for line in required {
        tmp.write_all(&line)?;
    }
    let mut remaining = JOURNAL_LIMIT - required_bytes;
    for line in completed.into_iter().take(limit - required_completed) {
        let bytes = line.len() as u64;
        if bytes > remaining {
            break;
        }
        tmp.write_all(&line)?;
        remaining -= bytes;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn operations() -> Result<Vec<crate::operations::Outcome>> {
    operations_in(&data_dir()?)
}

fn operations_in(dir: &Path) -> Result<Vec<crate::operations::Outcome>> {
    let _lock = storage_lock(dir, "journal.lock")?;
    let mut outcomes: Vec<_> = read_journal(&dir.join(JOURNAL_NAME))?
        .into_iter()
        .rev()
        .map(|(key, mut outcome)| {
            outcome.journal_key = Some(key);
            outcome
        })
        .collect();
    outcomes.sort_by_key(|outcome| std::cmp::Reverse(outcome.at));
    Ok(outcomes)
}

pub fn validate_removal_journal() -> Result<()> {
    operations().map(|_| ())
}

pub fn reconcile_finder_handoffs() -> Result<()> {
    reconcile_finder_handoffs_at(&data_dir()?)
}

pub(crate) fn reconcile_finder_handoffs_at(dir: &Path) -> Result<()> {
    let Some(_removal_lock) = try_removal_lock(dir)? else {
        return Ok(());
    };
    let _lock = storage_lock(dir, "journal.lock")?;
    let path = dir.join(JOURNAL_NAME);
    recover_journal_tail(&path)?;
    let mut entries = read_journal(&path)?;
    let mut updated = false;
    for outcome in entries.values_mut() {
        use crate::operations::State;
        if let Some(trace) = &outcome.removal {
            let phase = trace.phase.state;
            if outcome.recovery_reviewed_at.is_none()
                && matches!(
                    phase,
                    State::Processing | State::Verifying | State::Reconciling
                )
            {
                let observed = trace.witness.observe(&outcome.path);
                let staged = trace.staged.as_ref().is_some_and(|path| {
                    !path
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                });
                if phase != State::Verifying
                    && trace.checked_mutation
                    && phase == State::Reconciling
                {
                    outcome.transition(State::Verifying, "Rechecking the recorded removal")?;
                }
                let trace = outcome.removal.as_ref().expect("typed removal");
                let finder = trace.finder;
                let checked_mutation = trace.checked_mutation;
                if outcome.state() == State::Verifying
                    && outcome
                        .verify("Recovered removal using the recorded filesystem evidence.")
                        .is_ok()
                {
                    updated = true;
                } else if finder && matches!(&observed, Ok(true)) {
                    outcome.transition(State::Missing, "Original path is absent. Finder did not provide a verified removal outcome.")?;
                } else if observed.is_ok_and(|missing| !missing) && !staged && !checked_mutation {
                    outcome.transition(
                        State::Cancelled,
                        "Interrupted before removal. The reviewed item is still in place.",
                    )?;
                } else if outcome.state() != State::Reconciling {
                    let detail = format!("Interrupted removal requires review. {}", outcome.result);
                    outcome.transition(State::Reconciling, detail)?;
                }
                outcome.finder_witness = None;
                updated |= phase != outcome.state();
            }
            continue;
        }
        let Some(witness) = outcome.finder_witness.take() else {
            continue;
        };
        outcome.verified = false;
        outcome.result = match witness.observe(&outcome.path) {
            Ok(true) => "Interrupted Finder review. Original path is absent. Destination and removal are unconfirmed.".into(),
            Ok(false) => "Interrupted Finder review. The reviewed item is still at the original path.".into(),
            Err(error) => format!("Interrupted Finder review. The original item could not be verified. {error:#}"),
        };
        updated = true;
    }
    let limit = read_settings_at(&dir.join("settings.json"))
        .map_or(1024, |settings| settings.retention.journal_entries);
    if !updated {
        let limit = usize::from(limit.clamp(32, 4096));
        if entries.len() <= limit {
            return Ok(());
        }
        let reserved = removal_reservations(&path)?;
        if entries
            .iter()
            .filter(|(key, outcome)| !recoverable_record(outcome) && !reserved.contains(*key))
            .take(limit + 1)
            .count()
            <= limit
        {
            // Recoverable entries can exceed retention. Rewriting them would wake every open window again.
            return Ok(());
        }
    }
    rewrite_journal(&path, entries, limit, None)?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Impact {
    pub time: i64,
    pub before: u64,
    pub after: u64,
    pub roots: Vec<PathBuf>,
    pub verified_paths: usize,
    #[serde(default)]
    pub available_change: Option<i64>,
}

impl Impact {
    pub fn measure(before: &Scan, after: &Scan, verified_paths: usize) -> Option<Self> {
        if before.roots != after.roots
            || before.settings.exclusive != after.settings.exclusive
            || before.settings.exclusions != after.settings.exclusions
            || before.effective_exclusions != after.effective_exclusions
            || before.configuration_revision() != after.configuration_revision()
            || before.index.summary.uncertain_entries != 0
            || after.index.summary.uncertain_entries != 0
            || before.skipped_mounts != after.skipped_mounts
            || before.capacity.len() != after.capacity.len()
            || before
                .capacity
                .iter()
                .zip(&after.capacity)
                .any(|(old, new)| match (old, new) {
                    (Some(old), Some(new)) => !old.same_root(new),
                    (None, None) => false,
                    _ => true,
                })
        {
            return None;
        }
        let available_change = match (before.capacity.as_slice(), after.capacity.as_slice()) {
            ([Some(a)], [Some(b)])
                if a.same_root(b) && a.total == b.total && before.skipped_mounts.is_empty() =>
            {
                i64::try_from(i128::from(b.available) - i128::from(a.available)).ok()
            }
            _ => None,
        };
        Some(Self {
            time: crate::model::now(),
            before: before.index.summary.allocated,
            after: after.index.summary.allocated,
            roots: after.roots.clone(),
            verified_paths,
            available_change,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_history_reports_damage_and_retains_healthy_siblings() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let valid = dir.join("scan-good");
        let damaged = dir.join("scan-bad");
        fs::create_dir(&valid).unwrap();
        fs::create_dir(&damaged).unwrap();
        fs::write(
            valid.join("snapshot.json"),
            serde_json::to_vec(&Snapshot::default()).unwrap(),
        )
        .unwrap();
        fs::write(damaged.join("snapshot.json"), b"{").unwrap();
        let catalog = list_at(&dir).unwrap();
        assert_eq!((catalog.scans.len(), catalog.unreadable), (1, 1));
        assert_eq!(fs::read(damaged.join("snapshot.json")).unwrap(), b"{");
        assert!(list_at(&damaged.join("snapshot.json")).is_err());
    }

    #[test]
    fn pending_snapshot_cleanup_supports_more_than_255_generated_exports() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let pending = dir.join(".pending-scan-a12345");
        fs::create_dir(&pending).unwrap();
        for n in 0..256 {
            fs::write(pending.join(format!("{n}.json.gz")), b"data").unwrap();
        }
        fs::write(pending.join("snapshot.json"), b"manifest").unwrap();
        assert_eq!(snapshot_files(&pending).unwrap().len(), 257);
        reclaim_pending_snapshots(&dir).unwrap();
        assert!(!pending.exists());
    }

    #[test]
    fn acknowledging_local_recovery_updates_only_the_exact_inactive_journal_record() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let file = dir.join("fixture");
        fs::write(&file, b"restored content").unwrap();
        let journal = dir.join(JOURNAL_NAME);
        let outcome = crate::operations::Outcome {
            at: 1,
            path: file.clone(),
            action: "Move to Trash".into(),
            result: "Approved. If interrupted, inspect the original and staging paths.".into(),
            verified: false,
            finder_witness: None,
            recovery_reviewed_at: None,
            journal_key: None,
            removal: None,
        };
        let entries = BTreeMap::from([("one".into(), outcome.clone()), ("two".into(), outcome)]);
        rewrite_journal(&journal, entries, 32, None).unwrap();
        let lock = try_removal_lock(&dir).unwrap().unwrap();
        assert!(acknowledge_local_recovery_at(&dir, "one").is_err());
        lock.unlock().unwrap();
        drop(lock);
        acknowledge_local_recovery_at(&dir, "one").unwrap();
        assert!(acknowledge_local_recovery_at(&dir, "one").is_err());
        let saved = read_journal(&journal).unwrap();
        assert!(!recoverable_record(&saved["one"]) && !saved["one"].verified);
        assert!(saved["one"].recovery_reviewed_at.is_some());
        assert!(recoverable_record(&saved["two"]));
        assert_eq!(fs::read(&file).unwrap(), b"restored content");
    }

    #[test]
    fn recovery_records_over_retention_do_not_rewrite_the_journal_on_each_read() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let journal = dir.join(JOURNAL_NAME);
        let mut settings = Settings::default();
        settings.retention.journal_entries = 32;
        write_limited(&dir.join("settings.json"), &settings, MAX_SETTINGS_BYTES).unwrap();
        let records = (0..33)
            .map(|id| {
                (
                    format!("{id:03}"),
                    crate::operations::Outcome {
                        at: 1,
                        path: dir.join(format!("item-{id}")),
                        action: "Move to Trash".into(),
                        result: "Approved. If interrupted, inspect the original and staging paths."
                            .into(),
                        verified: false,
                        finder_witness: None,
                        recovery_reviewed_at: None,
                        removal: None,
                        journal_key: None,
                    },
                )
            })
            .collect();
        rewrite_journal(&journal, records, 32, None).unwrap();
        let original = fs::File::open(&journal).unwrap();
        reconcile_finder_handoffs_at(&dir).unwrap();
        assert_eq!(read_journal(&journal).unwrap().len(), 33);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                original.metadata().unwrap().ino(),
                fs::metadata(&journal).unwrap().ino()
            );
        }
    }

    #[test]
    fn legacy_journal_never_prunes_without_identity_and_removal_evidence() {
        use crate::operations::{Outcome, State, Target};
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let removed = dir.join("removed");
        let child = removed.join("child");
        let failed = dir.join("failed");
        let replaced = dir.join("replacement");
        fs::create_dir(&removed).unwrap();
        for path in [&child, &failed, &replaced] {
            fs::write(path, b"recorded data").unwrap();
        }
        let entries = [
            (&removed, true),
            (&child, false),
            (&failed, false),
            (&replaced, false),
        ]
        .into_iter()
        .map(|(path, folder)| Target::bookmark(path.clone(), 1, folder, "Fixture".into()))
        .collect::<Vec<_>>();
        let basket = dir.join(BASKET_FILE);
        write_limited(&basket, &entries, QUEUE_LIMIT_BYTES as u64).unwrap();
        fs::remove_file(&child).unwrap();
        fs::remove_dir(&removed).unwrap();
        fs::write(&replaced, b"new data at the same path").unwrap();
        let legacy = Outcome {
            at: 1,
            path: removed,
            action: "Move to Trash".into(),
            result: String::new(),
            verified: true,
            finder_witness: None,
            recovery_reviewed_at: None,
            journal_key: None,
            removal: None,
        };
        let entries = reconcile_basket_in(&dir, &[legacy]).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].lifecycle.state, State::Missing);
        assert_eq!(entries[2].lifecycle.state, State::Queued);
        assert_eq!(entries[3].lifecycle.state, State::Stale);
        assert_eq!(
            read_basket_at(&basket).unwrap()[3].lifecycle.state,
            State::Stale
        );
        assert_eq!(fs::read(&replaced).unwrap(), b"new data at the same path");
    }

    #[test]
    fn basket_writers_preserve_unrelated_changes_and_report_unreadable_state() {
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().canonicalize().unwrap();
        assert!(
            update_basket_in(&dir, &BasketEdits::new(), true)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(!dir.join(BASKET_FILE).exists());
        let bookmark = |name| {
            let path = dir.join(name);
            (
                path.clone(),
                BasketEdit::Add(Box::new(crate::operations::Target::bookmark(
                    path,
                    123,
                    false,
                    "Fixture".into(),
                ))),
            )
        };
        let add_a = BasketEdits::from([bookmark("a")]);
        let add_b = BasketEdits::from([bookmark("b")]);
        std::thread::scope(|s| {
            let one = s.spawn(|| update_basket_in(&dir, &add_a, true));
            let two = s.spawn(|| update_basket_in(&dir, &add_b, true));
            one.join().unwrap().unwrap();
            two.join().unwrap().unwrap();
        });
        let from_disk = read_basket_at(&dir.join(BASKET_FILE)).unwrap();
        let id = from_disk
            .iter()
            .find(|item| item.path == dir.join("a"))
            .unwrap()
            .id
            .clone();
        let wrong_id = BasketEdits::from([(
            dir.join("a"),
            BasketEdit::Dismiss("different identity".into()),
        )]);
        assert_eq!(
            update_basket_in(&dir, &wrong_id, true)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        let remove_a = BasketEdits::from([(dir.join("a"), BasketEdit::Dismiss(id.clone()))]);
        let saved = update_basket_in(&dir, &remove_a, true).unwrap().unwrap();
        assert_eq!(saved.len(), 1);
        let stale_update = BasketStates::from([(id, crate::operations::Lifecycle::queued())]);
        assert_eq!(
            write_basket_changes(&dir, &BasketEdits::new(), &stale_update, true)
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(saved[0].path, dir.join("b"));
        let file = dir.join(BASKET_FILE);
        fs::write(&file, b"incomplete JSON").unwrap();
        assert!(update_basket_in(&dir, &add_a, true).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"incomplete JSON");
        let mut settings = Settings::default();
        settings.retention.remember_cleanup_queue = false;
        save_settings_in(&dir, &Settings::default(), &settings).unwrap();
        assert!(update_basket_in(&dir, &add_b, true).unwrap().is_none());
        assert!(!file.exists());
    }

    #[test]
    fn interrupted_pending_snapshots_do_not_count_or_touch_committed_history() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let abandoned = dir.join(".pending-scan-abc123");
        let unknown = dir.join(".pending-scan-abc456");
        let committed = dir.join("scan-abc789");
        for entry in [&abandoned, &unknown, &committed] {
            fs::create_dir(entry).unwrap();
        }
        fs::write(abandoned.join("0.json.gz"), b"partial export").unwrap();
        fs::write(unknown.join("notes.txt"), b"keep").unwrap();
        fs::write(committed.join("snapshot.json"), b"keep").unwrap();
        assert_eq!(
            snapshot_directories(&dir).unwrap().as_slice(),
            std::slice::from_ref(&committed)
        );
        reclaim_pending_snapshots(&dir).unwrap();
        assert!(!abandoned.exists());
        assert!(unknown.join("notes.txt").exists());
        assert!(committed.join("snapshot.json").exists());
    }

    #[test]
    fn journal_recovery_archives_only_a_torn_tail_and_keeps_pending_work() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let journal = dir.join(JOURNAL_NAME);
        let staged = dir.join("staged-item");
        fs::write(&staged, b"disposable recovery contents").unwrap();
        let pending = JournalRecord {
            key: "approved".into(),
            outcome: crate::operations::Outcome {
                at: 0,
                path: staged.clone(),
                action: "Fixture".into(),
                result: "Approved. If interrupted, check the staged item.".into(),
                verified: false,
                finder_witness: None,
                recovery_reviewed_at: None,
                journal_key: None,
                removal: None,
            },
        };
        let mut prefix = serde_json::to_vec(&pending).unwrap();
        prefix.push(b'\n');
        let torn = b"{\"key\":\"completed";
        fs::write(&journal, [prefix.as_slice(), torn].concat()).unwrap();
        reconcile_finder_handoffs_at(&dir).unwrap();
        assert_eq!(fs::read(&journal).unwrap(), prefix);
        let records = read_journal(&journal).unwrap();
        assert!(recoverable_record(&records["approved"]));
        let archive = dir.join(format!("operation-journal-tail-{}.bin", blake3::hash(torn)));
        assert_eq!(fs::read(&archive).unwrap(), torn);
        assert_eq!(fs::read(staged).unwrap(), b"disposable recovery contents");
        fs::write(&journal, &prefix[..prefix.len() - 1]).unwrap();
        reconcile_finder_handoffs_at(&dir).unwrap();
        assert_eq!(fs::read(&journal).unwrap(), prefix);
        let corrupt = [b"invalid complete line\n", torn.as_slice()].concat();
        fs::write(&journal, &corrupt).unwrap();
        assert!(reconcile_finder_handoffs_at(&dir).is_err());
        assert_eq!(fs::read(journal).unwrap(), corrupt);
    }

    #[test]
    fn settings_save_preserves_new_protections_and_unreadable_documents() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let path = dir.join("settings.json");
        let old = Settings::default();
        let protected = Settings {
            protected: vec!["/protected".into()],
            ..old.clone()
        };
        save_settings_in(&dir, &old, &protected).unwrap();
        let stale = Settings {
            exclusive: true,
            ..old.clone()
        };
        assert!(save_settings_in(&dir, &old, &stale).is_err());
        assert_eq!(
            read_settings_at(&path).unwrap().protected,
            protected.protected
        );
        let current = read_settings_at(&path).unwrap();
        fs::write(&path, "interrupted settings").unwrap();
        assert!(save_settings_in(&dir, &current, &protected).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "interrupted settings");
    }

    #[test]
    fn settings_fail_closed_for_invalid_documents_and_links() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        assert!(read_settings_at(&file).unwrap().protected.is_empty());
        for invalid in [
            "{",
            r#"{"protected":["relative"]}"#,
            r#"{"exclusions":["/allowed/../blocked"]}"#,
            r#"{"rescue":{"target_gb":0}}"#,
        ] {
            fs::write(&file, invalid).unwrap();
            assert!(read_settings_at(&file).is_err());
        }
        fs::write(&file, r#"{"protected":["/protected"]}"#).unwrap();
        assert_eq!(
            read_settings_at(&file).unwrap().protected,
            [PathBuf::from("/protected")]
        );
        let link = dir.path().join("linked.json");
        symlink(&file, &link).unwrap();
        assert!(read_settings_at(&link).is_err());
    }

    #[test]
    fn journal_compaction_retains_recovery_even_when_it_is_oldest() {
        use crate::operations::Outcome;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(JOURNAL_NAME);
        let mut entries = BTreeMap::new();
        for i in 0..64 {
            entries.insert(
                format!("{i:03}"),
                Outcome {
                    at: i,
                    path: dir.path().join("fixture.txt"),
                    action: "Synthetic outcome".into(),
                    result: if i == 0 {
                        "Approved. If interrupted, check the staged item."
                    } else {
                        "Completed"
                    }
                    .into(),
                    verified: i != 0,
                    finder_witness: None,
                    recovery_reviewed_at: None,
                    journal_key: None,
                    removal: None,
                },
            );
        }
        rewrite_journal(&path, entries, 32, None).unwrap();
        let latest = read_journal(&path).unwrap();
        assert_eq!(latest.len(), 33);
        assert!(recoverable_record(&latest["000"]));
        assert!(!latest.contains_key("031"));
        assert!(latest.contains_key("032"));
    }

    #[test]
    fn active_removal_blocks_another_review_and_defers_reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("fixture.txt");
        fs::write(&path, b"preserve this fixture").unwrap();
        let cancel = AtomicBool::new(false);
        let scan =
            crate::gdu::scan(vec![root.clone()], Settings::default(), &cancel, |_| {}).unwrap();
        let review = crate::operations::FinderReview::prepare(
            &scan,
            scan.index.find(&path).unwrap(),
            &scan.settings,
            None,
            &cancel,
        )
        .unwrap();
        let journal = root.join(JOURNAL_NAME);
        let lock = try_removal_lock(&root).unwrap().unwrap();
        let entries = BTreeMap::from([(
            "pending".to_owned(),
            crate::operations::Outcome {
                at: 0,
                path: path.clone(),
                action: "Synthetic Finder review".into(),
                result: "Awaiting verification".into(),
                verified: false,
                finder_witness: Some(review.witness()),
                recovery_reviewed_at: None,
                journal_key: None,
                removal: None,
            },
        )]);
        rewrite_journal(&journal, entries, 32, None).unwrap();
        assert!(try_removal_lock(&root).unwrap().is_none());
        reconcile_finder_handoffs_at(&root).unwrap();
        assert!(
            read_journal(&journal).unwrap()["pending"]
                .finder_witness
                .is_some()
        );
        drop(lock);
        reconcile_finder_handoffs_at(&root).unwrap();
        let recovered = &read_journal(&journal).unwrap()["pending"];
        assert!(recovered.finder_witness.is_none());
        assert!(recovered.result.contains("still at the original path"));
        assert!(!recovered.verified);
        assert_eq!(fs::read(path).unwrap(), b"preserve this fixture");
    }

    #[test]
    fn journal_uses_byte_budget_and_keeps_the_current_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(JOURNAL_NAME);
        let mut entries = BTreeMap::new();
        for n in 0..150 {
            entries.insert(
                format!("{n:03}"),
                crate::operations::Outcome {
                    at: n,
                    path: dir.path().join("fixture.txt"),
                    action: "Fixture".into(),
                    result: if n == 0 {
                        "Approved. If interrupted, check the staged item.".into()
                    } else {
                        "x".repeat(60 * 1024)
                    },
                    verified: n != 0,
                    finder_witness: None,
                    recovery_reviewed_at: None,
                    journal_key: None,
                    removal: None,
                },
            );
        }
        rewrite_journal(&path, entries, 1024, Some("001")).unwrap();
        assert!(fs::metadata(&path).unwrap().len() <= JOURNAL_LIMIT);
        let entries = read_journal(&path).unwrap();
        assert!(recoverable_record(&entries["000"]));
        assert!(entries.contains_key("001") && entries.contains_key("149"));
        assert!(!entries.contains_key("002"));
        let mut incomplete = fs::read(&path).unwrap();
        incomplete.pop();
        fs::write(&path, incomplete).unwrap();
        assert!(
            matches!(read_journal(&path), Err(error) if error.to_string().contains("interrupted"))
        );
    }

    #[test]
    fn application_state_does_not_write_through_links() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("original");
        let symbolic = dir.path().join("symbolic");
        let shared = dir.path().join("shared");
        fs::write(&target, b"fixture").unwrap();
        symlink(&target, &symbolic).unwrap();
        fs::hard_link(&target, &shared).unwrap();
        for link in [&symbolic, &shared] {
            assert!(open_state_file(link, true).is_err());
            assert!(open_state_file(link, false).is_err());
        }
        assert_eq!(fs::read(target).unwrap(), b"fixture");
    }
}
