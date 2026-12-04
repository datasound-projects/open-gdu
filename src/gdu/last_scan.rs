//! One private, atomically replaced file containing the original compressed GDU
//! exports. Restoring rebuilds the normal index without traversing the filesystem.
use super::*;
use crate::{growth::Volume, history};

pub const FILE_NAME: &str = "last-scan.v1";
// Serialized by snapshot.lock. A terminated writer can leave at most one staging file.
pub(crate) const PENDING_NAME: &str = ".last-scan.v1.pending";
const HEADER_LIMIT: u64 = 32 << 20;
const LIMIT: u64 = 1 << 30;

#[derive(Serialize, Deserialize)]
struct Header {
    format: String,
    roots: Vec<PathBuf>,
    lengths: Vec<u64>,
    entire_system: bool,
    drives: Vec<Drive>,
    warnings: Vec<String>,
    started_at: SystemTime,
    duration: Duration,
    engine_time: Duration,
    classification_time: Duration,
    settings: Settings,
    matches: Vec<Match>,
    #[serde(deserialize_with = "crate::growth::read_capacities")]
    capacity: Vec<Option<Volume>>,
    mounts: Vec<Option<PathBuf>>,
    skipped_mounts: Vec<PathBuf>,
    effective_exclusions: Vec<PathBuf>,
    revision: String,
    items: usize,
}

fn transfer(
    input: &mut impl Read,
    output: &mut impl Write,
    mut bytes: u64,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut buffer = [0; 128 << 10];
    while bytes > 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let length = bytes.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..length])?;
        output.write_all(&buffer[..length])?;
        bytes -= length as u64;
    }
    Ok(())
}

pub fn save(scan: &Scan, cancel: &AtomicBool) -> Result<()> {
    let dir = history::data_dir()?;
    let _lock = history::storage_lock(&dir, "snapshot.lock")?;
    let lengths = scan
        .exports
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<io::Result<Vec<_>>>()?;
    let header = Header {
        format: protocol(),
        roots: scan.roots.clone(),
        lengths,
        entire_system: scan.entire_system,
        drives: scan.drives.clone(),
        warnings: scan.warnings.clone(),
        started_at: scan.started_at,
        duration: scan.duration,
        engine_time: scan.engine_time,
        classification_time: scan.classification_time,
        settings: scan.settings.clone(),
        matches: scan.index.matches.clone(),
        capacity: scan.capacity.clone(),
        mounts: scan
            .capacity
            .iter()
            .map(|sample| sample.as_ref().map(|v| v.mount.clone()))
            .collect(),
        skipped_mounts: scan.skipped_mounts.clone(),
        effective_exclusions: scan.effective_exclusions.clone(),
        revision: scan.configuration_revision().into(),
        items: scan.index.nodes.len(),
    };
    let encoded = serde_json::to_vec(&header)?;
    let len = encoded.len() as u64;
    ensure!(
        len <= HEADER_LIMIT
            && header
                .lengths
                .iter()
                .fold(len + 8, |sum, n| sum.saturating_add(*n))
                <= LIMIT,
        "Last scan exceeds the local cache limit"
    );
    history::remove_state_file(&dir.join(PENDING_NAME))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(PENDING_NAME)
        .rand_bytes(0)
        .tempfile_in(&dir)?;
    tmp.write_all(&len.to_le_bytes())?;
    tmp.write_all(&encoded)?;
    for (path, len) in scan.exports.iter().zip(header.lengths) {
        transfer(&mut File::open(path)?, &mut tmp, len, cancel)?;
    }
    tmp.as_file().sync_all()?;
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    tmp.persist(dir.join(FILE_NAME))?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn restore(cancel: &AtomicBool) -> Result<Scan> {
    let file = history::open_state_file(&history::data_dir()?.join(FILE_NAME), false)?;
    let size = file.metadata()?.len();
    ensure!(size <= LIMIT, "Saved scan exceeds its size limit");
    let mut reader = BufReader::new(file);
    let mut prefix = [0; 8];
    reader.read_exact(&mut prefix)?;
    let length = u64::from_le_bytes(prefix);
    ensure!(
        length <= HEADER_LIMIT && length + 8 <= size,
        "Invalid saved scan header"
    );
    let mut header: Header = serde_json::from_reader(reader.by_ref().take(length))?;
    ensure!(
        header.format == protocol()
            && !header.roots.is_empty()
            && header.roots.len() == header.lengths.len()
            && header.roots.len() == header.capacity.len()
            && header.roots.len() == header.mounts.len()
            && header
                .lengths
                .iter()
                .fold(8 + length, |sum, n| sum.saturating_add(*n))
                == size,
        "Incomplete or incompatible saved scan"
    );
    for (sample, mount) in header.capacity.iter_mut().zip(header.mounts) {
        if let (Some(volume), Some(mount)) = (sample, mount) {
            volume.mount = mount;
        }
    }
    let scratch = Scratch::new()?;
    let mut index = Index::default();
    let mut exports = Vec::new();
    for (i, (root, length)) in header.roots.iter().zip(header.lengths).enumerate() {
        ensure!(root.is_absolute(), "Invalid saved scan location");
        let path = scratch.path().join(format!("{i}.json.gz"));
        transfer(&mut reader, &mut File::create_new(&path)?, length, cancel)?;
        index.ingest_export(File::open(&path)?, root, cancel)?;
        exports.push(path);
    }
    ensure!(
        index.nodes.len() == header.items,
        "Saved item count does not match the GDU export"
    );
    index.finish_checked(&header.settings, header.matches, cancel)?;
    // The existing cache stores a digest of the complete GDU policy, including
    // its deletion restrictions. Unverified caches remain available for browsing.
    let no_delete = !cfg!(target_os = "macos")
        || !read_policy()
            .is_ok_and(|current| !current.blocked && current.revision == header.revision);
    Ok(Scan {
        restored: true,
        entire_system: header.entire_system,
        index: Arc::new(index),
        roots: header.roots,
        #[cfg(unix)]
        root_identities: vec![],
        drives: header.drives,
        warnings: header.warnings,
        started_at: header.started_at,
        duration: header.duration,
        engine_time: header.engine_time,
        classification_time: header.classification_time,
        settings: header.settings,
        exports,
        capacity: header.capacity,
        skipped_mounts: header.skipped_mounts,
        effective_exclusions: header.effective_exclusions,
        no_delete,
        policy: Policy {
            blocked: no_delete,
            revision: header.revision,
        },
        _scratch: scratch,
    })
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn recovery_removes_only_the_interrupted_scan_write() {
        let profile = std::env::var_os("OPEN_GDU_DATA").expect("Use the disposable test profile");
        let dir = PathBuf::from(profile);
        let pending = dir.join(PENDING_NAME);
        let unrelated = tempfile::NamedTempFile::new_in(&dir).unwrap();
        fs::write(&pending, b"partial scan").unwrap();
        history::recover_pending_snapshots().unwrap();
        assert!(!pending.exists());
        assert!(unrelated.path().is_file());
    }

    #[test]
    fn changed_gdu_policy_preserves_browsing_and_blocks_saved_removal() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let file = root.join("fixture.txt");
        fs::write(&file, b"preserve").unwrap();
        let cancel = AtomicBool::new(false);
        let mut original = scan(vec![root], Settings::default(), &cancel, |_| {}).unwrap();
        original.policy.revision = "previous configuration".to_owned();
        save(&original, &cancel).unwrap();
        let restored = restore(&cancel).unwrap();
        assert!(restored.no_delete && restored.index.find(&file).is_some());
        assert!(verify_review_policy(&restored).is_err());
    }
}
