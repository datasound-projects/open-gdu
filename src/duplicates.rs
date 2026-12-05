mod cache;

use crate::{
    model::{Id, Index, Settings, size},
    platform::{self, Fingerprint},
};
use anyhow::{Result, bail, ensure};
use cache::{Cache, Digests, Volumes};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const CHUNK: usize = 256 * 1024;
const SAMPLE: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub struct Copy {
    pub id: Id,
    pub path: PathBuf,
    pub fingerprint: Fingerprint,
    pub shared: bool,
    pub allocated: u64,
    pub protected: bool,
}

impl Copy {
    pub fn reclaimable_upper_bound(&self) -> u64 {
        if self.shared { 0 } else { self.allocated }
    }
}

#[derive(Clone, Debug)]
pub struct Group {
    pub files: Vec<Copy>,
    pub apparent: u64,
    pub allocated_upper_bound: u64,
    pub latest_modified: Option<i64>,
    pub protected_copies: usize,
}

#[derive(Clone, Default)]
pub struct Report {
    pub groups: Vec<Arc<Group>>,
    pub membership: HashMap<Id, (usize, usize)>,
    pub skipped: usize,
    pub examples: Vec<String>,
    pub hard_links: usize,
    pub nonregular: usize,
    pub candidates: usize,
    pub cache_hits: usize,
    pub cache_queries: usize,
    pub bytes_read: u64,
    pub cache_warning: Option<String>,
}

impl Report {
    pub fn non_keeper(&self, id: Id) -> Option<(usize, &Copy)> {
        let &(group, position) = self.membership.get(&id)?;
        if position == 0 {
            return None;
        }
        let copy = self.groups.get(group)?.files.get(position)?;
        (copy.id == id).then_some((group, copy))
    }

    pub fn set_keeper(&mut self, group_index: usize, id: Id) {
        let group = Arc::make_mut(&mut self.groups[group_index]);
        if let Some(position) = group.files.iter().position(|file| file.id == id) {
            group.files.swap(0, position);
            group.allocated_upper_bound = estimate(&group.files);
            for (position, file) in group.files.iter().enumerate() {
                self.membership.insert(file.id, (group_index, position));
            }
        }
    }
}

pub enum Update {
    Progress(String),
    Verified(Arc<Group>),
}

fn estimate(files: &[Copy]) -> u64 {
    files
        .iter()
        .skip(1)
        .filter(|copy| !copy.protected)
        .fold(0u64, |total, copy| {
            total.saturating_add(copy.reclaimable_upper_bound())
        })
}

pub fn matches_scan(index: &Index, id: Id, fp: &Fingerprint) -> bool {
    let a = &index.get(id).a;
    fp.len == a.apparent && a.mtime.is_some() && platform::unix_seconds(fp.modified) == a.mtime
}

fn cancel_check(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        bail!("Cancelled");
    }
    Ok(())
}

struct Throttle {
    start: Instant,
    bytes: u64,
    rate: u64,
    cpu_percent: u32,
}

impl Throttle {
    fn new(mib_s: u32, cpu_percent: u32) -> Self {
        Self {
            start: Instant::now(),
            bytes: 0,
            rate: u64::from(mib_s) << 20,
            cpu_percent: cpu_percent.clamp(1, 100),
        }
    }
    fn update(&self, hasher: &mut blake3::Hasher, bytes: &[u8], cancel: &AtomicBool) -> Result<()> {
        let start = Instant::now();
        hasher.update(bytes);
        if self.cpu_percent == 100 {
            return Ok(());
        }
        let end = start + start.elapsed().mul_f64(100.0 / f64::from(self.cpu_percent));
        while let Some(remaining) = end.checked_duration_since(Instant::now()) {
            cancel_check(cancel)?;
            // Small intervals are best-effort; this also yields to UI input.
            thread::sleep(remaining.min(Duration::from_millis(30)));
        }
        Ok(())
    }
    fn consumed(&mut self, bytes: usize, cancel: &AtomicBool) -> Result<()> {
        if self.rate == 0 {
            return cancel_check(cancel);
        }
        let elapsed = self.start.elapsed();
        self.bytes += bytes as u64;
        let required = Duration::from_secs_f64(self.bytes as f64 / self.rate as f64);
        let end = self.start + required;
        if required < elapsed {
            self.start = Instant::now();
            self.bytes = 0;
        }
        while let Some(remaining) = end.checked_duration_since(Instant::now()) {
            cancel_check(cancel)?;
            thread::sleep(remaining.min(Duration::from_millis(30)));
        }
        Ok(())
    }
}

fn capture(path: &Path) -> Result<Fingerprint> {
    #[cfg(target_os = "macos")]
    {
        let (_, meta) = platform::open_metadata(path)?;
        ensure!(meta.is_file(), "Expected a regular file");
        Ok(platform::live_fingerprint(&meta))
    }
    #[cfg(not(target_os = "macos"))]
    platform::capture(path)
}

pub(crate) fn retained_copy_is_current(copy: &Copy) -> bool {
    capture(&copy.path).is_ok_and(|current| current == copy.fingerprint)
}

fn open_copy(copy: &Copy) -> Result<File> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
            .open(&copy.path)?;
        ensure!(
            platform::current(&file)? == copy.fingerprint,
            "File changed while opening"
        );
        Ok(file)
    }
    #[cfg(not(target_os = "macos"))]
    platform::open_checked(&copy.path, &copy.fingerprint)
}

fn unchanged(copy: &Copy, handle: &File) -> Result<()> {
    ensure!(
        platform::current(handle)? == copy.fingerprint && capture(&copy.path)? == copy.fingerprint,
        "File changed during verification"
    );
    Ok(())
}

struct Progress<'a> {
    start: Instant,
    emit: &'a (dyn Fn(Update) + Sync),
    files: usize,
    candidates: usize,
    finished: AtomicUsize,
    groups: AtomicUsize,
    confirmed: AtomicUsize,
    lookups: AtomicUsize,
    hits: AtomicUsize,
    bytes: AtomicU64,
    next: AtomicU64,
}

impl Progress<'_> {
    fn update(&self, stage: &str, force: bool) {
        let millis = self.start.elapsed().as_millis() as u64;
        let is_due = |next| (millis >= next).then_some(millis + 180);
        if !force
            && self
                .next
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, is_due)
                .is_err()
        {
            return;
        }
        let done = self.finished.load(Ordering::Relaxed);
        let speed = (done as f64 / self.start.elapsed().as_secs_f64().max(0.01)) as usize;
        let hits = self.hits.load(Ordering::Relaxed);
        let lookups = self.lookups.load(Ordering::Relaxed);
        let groups = self.groups.load(Ordering::Relaxed);
        let confirmed = self.confirmed.load(Ordering::Relaxed);
        let remaining = self.candidates.saturating_sub(done);
        let bytes = size(self.bytes.load(Ordering::Relaxed));
        (self.emit)(Update::Progress(format!(
            "{stage} · {} files · {remaining} candidates left · {groups} groups / {confirmed} copies verified · {speed} candidates/s · {bytes} read · cache {hits}/{lookups}",
            self.files,
        )));
    }
}

type PartialBuckets = HashMap<blake3::Hash, Vec<(Copy, Digests)>>;

struct Worker<'a> {
    index: &'a Index,
    settings: &'a Settings,
    cancel: &'a AtomicBool,
    cache: &'a Mutex<Cache>,
    volumes: &'a Volumes,
    progress: &'a Progress<'a>,
    throttle: Throttle,
    buffers: [Vec<u8>; 2],
    report: Report,
}

impl Worker<'_> {
    fn read(&mut self, file: &mut File, buffer: usize, amount: usize, stage: &str) -> Result<()> {
        cancel_check(self.cancel)?;
        file.read_exact(&mut self.buffers[buffer][..amount])?;
        self.progress
            .bytes
            .fetch_add(amount as u64, Ordering::Relaxed);
        self.progress.update(stage, false);
        self.throttle.consumed(amount, self.cancel)
    }

    fn hash(&mut self, copy: &Copy, partial: bool) -> Result<blake3::Hash> {
        let mut file = open_copy(copy)?;
        let mut hasher = blake3::Hasher::new();
        let stage = if partial {
            "Sampling content"
        } else {
            "Hashing with BLAKE3"
        };
        if partial && copy.fingerprint.len > (2 * SAMPLE) as u64 {
            self.read(&mut file, 0, SAMPLE, stage)?;
            self.throttle
                .update(&mut hasher, &self.buffers[0][..SAMPLE], self.cancel)?;
            file.seek(SeekFrom::End(-(SAMPLE as i64)))?;
            self.read(&mut file, 0, SAMPLE, stage)?;
            self.throttle
                .update(&mut hasher, &self.buffers[0][..SAMPLE], self.cancel)?;
        } else {
            let mut remaining = copy.fingerprint.len;
            while remaining > 0 {
                let amount = remaining.min(CHUNK as u64) as usize;
                self.read(&mut file, 0, amount, stage)?;
                self.throttle
                    .update(&mut hasher, &self.buffers[0][..amount], self.cancel)?;
                remaining -= amount as u64;
            }
        }
        unchanged(copy, &file)?;
        Ok(hasher.finalize())
    }

    fn skip(&mut self, path: &Path, message: impl std::fmt::Display) {
        self.report.skipped += 1;
        self.example(path, message);
    }

    fn example(&mut self, path: &Path, message: impl std::fmt::Display) {
        if self.report.examples.len() < 12 {
            self.report
                .examples
                .push(format!("{} · {message}", path.display()));
        }
    }

    fn sample(&mut self, ids: Vec<Id>) -> Result<PartialBuckets> {
        let mut identities = HashSet::new();
        let mut partial = HashMap::<_, Vec<_>>::new();
        for id in ids {
            cancel_check(self.cancel)?;
            self.progress
                .update("Checking identities and sampling blocks", false);
            let path = self.index.path(id);
            let node = self.index.get(id);
            #[cfg(target_os = "macos")]
            if let Err(error) = crate::operations::safety_classification(self.index, id).check() {
                self.skip(&path, error);
                continue;
            }
            if platform::protected(&path)
                || platform::cloud_location(&path)
                || self
                    .settings
                    .protected
                    .iter()
                    .chain(&self.settings.exclusions)
                    .any(|p| platform::location_contains(p, &path))
                || matches!(node.category, 0 | 1 | 10 | 12 | 18 | 24 | 26)
            {
                self.skip(
                    &path,
                    "Protected system, application, cloud or dependency item",
                );
                continue;
            }
            let fingerprint = match capture(&path) {
                Ok(fp)
                    if matches_scan(self.index, id, &fp)
                        && (node.a.inode == 0 || node.a.inode == fp.identity.inode) =>
                {
                    fp
                }
                Ok(_) => {
                    self.skip(&path, "Changed since GDU scanned it");
                    continue;
                }
                Err(error) => {
                    self.skip(&path, error);
                    continue;
                }
            };
            if fingerprint.links != 1 || !identities.insert(fingerprint.identity.clone()) {
                self.report.hard_links += 1;
                self.example(&path, "Hard link or repeated filesystem identity");
                continue;
            }
            let copy = Copy {
                id,
                path,
                fingerprint,
                shared: node.a.shared > 0,
                allocated: node.a.counted_allocation(),
                protected: self
                    .index
                    .ancestors(id)
                    .any(|id| self.index.get(id).a.read_error),
            };
            let key = self.volumes.key(&copy.path, &copy.fingerprint);
            let cached = key.and_then(|key| self.cache.lock().expect("cache lock").get(key));
            if key.is_some() {
                self.progress.lookups.fetch_add(1, Ordering::Relaxed);
            }
            let digests = if let Some(cached) = cached {
                self.progress.hits.fetch_add(1, Ordering::Relaxed);
                cached
            } else {
                match self.hash(&copy, true) {
                    Ok(sample) => {
                        let digests = Digests {
                            sample,
                            full: (copy.fingerprint.len <= (2 * SAMPLE) as u64).then_some(sample),
                        };
                        if let Some(key) = key {
                            self.cache.lock().expect("cache lock").put(key, digests);
                        }
                        digests
                    }
                    Err(error) => {
                        self.skip(&copy.path, error);
                        continue;
                    }
                }
            };
            partial
                .entry(digests.sample)
                .or_default()
                .push((copy, digests));
        }
        Ok(partial)
    }

    fn compare(&mut self, a: &Copy, b: &Copy) -> Result<(bool, bool, bool)> {
        let mut first = open_copy(a)?;
        let mut second = open_copy(b)?;
        let mut remaining = a.fingerprint.len;
        let mut equal = true;
        while remaining != 0 {
            let amount = remaining.min(CHUNK as u64) as usize;
            self.read(&mut first, 0, amount, "Comparing bytes")?;
            self.read(&mut second, 1, amount, "Comparing bytes")?;
            if self.buffers[0][..amount] != self.buffers[1][..amount] {
                equal = false;
                break;
            }
            remaining -= amount as u64;
        }
        unchanged(a, &first)?;
        unchanged(b, &second)?;
        Ok((
            equal,
            equal && platform::clone_references(&first).is_some_and(|n| n > 1),
            equal && platform::clone_references(&second).is_some_and(|n| n > 1),
        ))
    }

    fn verify_hashes(&mut self, candidates: Vec<Copy>) -> Result<()> {
        let mut matches: Vec<Vec<Copy>> = Vec::new();
        'copies: for mut copy in candidates {
            cancel_check(self.cancel)?;
            self.progress.update("Comparing bytes", false);
            for group in &mut matches {
                match self.compare(&group[0], &copy) {
                    Ok((true, first_shared, second_shared)) => {
                        group[0].shared |= first_shared;
                        copy.shared |= second_shared;
                        group.push(copy);
                        continue 'copies;
                    }
                    Ok((false, _, _)) => (),
                    Err(error) => {
                        self.skip(&copy.path, error);
                        continue 'copies;
                    }
                }
            }
            matches.push(vec![copy]);
        }

        for mut files in matches.into_iter().filter(|files| files.len() > 1) {
            cancel_check(self.cancel)?;
            files.retain(|copy| {
                if capture(&copy.path).is_ok_and(|fp| fp == copy.fingerprint) {
                    true
                } else {
                    self.skip(
                        &copy.path,
                        "File changed before the group could be reported",
                    );
                    false
                }
            });
            if files.len() < 2 {
                continue;
            }
            files.sort_unstable_by_key(|copy| {
                let parent = self.index.get(copy.id).parent.unwrap_or(copy.id);
                (
                    self.index.label(parent).eq_ignore_ascii_case("downloads"),
                    Reverse(self.index.get(copy.id).a.mtime),
                    copy.id,
                )
            });
            let group = Arc::new(Group {
                apparent: files[0].fingerprint.len,
                allocated_upper_bound: estimate(&files),
                protected_copies: files.iter().filter(|copy| copy.protected).count(),
                latest_modified: files
                    .iter()
                    .filter_map(|copy| self.index.get(copy.id).a.mtime)
                    .max(),
                files,
            });
            self.progress.groups.fetch_add(1, Ordering::Relaxed);
            self.progress
                .confirmed
                .fetch_add(group.files.len(), Ordering::Relaxed);
            (self.progress.emit)(Update::Verified(group.clone()));
            self.report.groups.push(group);
        }
        Ok(())
    }

    fn bucket(&mut self, ids: Vec<Id>) -> Result<()> {
        let count = ids.len();
        for candidates in self.sample(ids)?.into_values().filter(|v| v.len() > 1) {
            let mut full = HashMap::<_, Vec<_>>::new();
            for (copy, mut digests) in candidates {
                cancel_check(self.cancel)?;
                self.progress
                    .update("Hashing matching candidates with BLAKE3", false);
                let digest = match digests.full {
                    Some(digest) => digest,
                    None => match self.hash(&copy, false) {
                        Ok(digest) => {
                            digests.full = Some(digest);
                            if let Some(key) = self.volumes.key(&copy.path, &copy.fingerprint) {
                                self.cache.lock().expect("cache lock").put(key, digests);
                            }
                            digest
                        }
                        Err(error) => {
                            self.skip(&copy.path, error);
                            continue;
                        }
                    },
                };
                full.entry(digest).or_default().push(copy);
            }
            for candidates in full.into_values().filter(|v| v.len() > 1) {
                self.verify_hashes(candidates)?;
            }
        }
        self.progress.finished.fetch_add(count, Ordering::Relaxed);
        Ok(())
    }
}

fn worker_count(index: &Index, settings: &Settings) -> usize {
    if settings.sequential
        || settings.duplicate_mib_per_second != 0
        || (1..100).contains(&settings.duplicate_cpu_percent)
    {
        return 1;
    }

    // Built-in SSDs on Apple Silicon tolerate a small number of concurrent
    // streams. External, rotational and unidentified devices use one stream.
    let builtin = cfg!(all(target_os = "macos", target_arch = "aarch64"))
        && !index.roots.is_empty()
        && index.roots.iter().all(|&id| {
            crate::growth::volume(&index.path(id)).is_some_and(|volume| {
                matches!(volume.mount.to_str(), Some("/" | "/System/Volumes/Data"))
            })
        });
    if !builtin {
        return 1;
    }
    let available = thread::available_parallelism().map_or(1, |n| n.get());
    let requested = if settings.scan_cores == 0 {
        available
    } else {
        settings.scan_cores as usize
    };
    available.min(requested).clamp(1, 4)
}

pub fn find(
    index: &Index,
    settings: &Settings,
    cancel: &AtomicBool,
    progress: impl Fn(String) + Sync,
) -> Result<Report> {
    verify(index, settings, cancel, &|update| {
        if let Update::Progress(text) = update {
            progress(text);
        }
    })
}

pub fn verify(
    index: &Index,
    settings: &Settings,
    cancel: &AtomicBool,
    emit: &(dyn Fn(Update) + Sync),
) -> Result<Report> {
    let start = Instant::now();
    let mut report = Report::default();
    let ordered = index
        .nodes
        .iter()
        .filter(|node| {
            !node.folder
                && !node.a.notreg
                && !node.unsafe_name
                && !node.a.read_error
                && !node.a.hlnkc
        })
        .map(|node| node.a.apparent)
        .is_sorted();
    let mut singles = HashMap::<u64, Id>::new();
    let mut repeated = HashMap::<u64, Vec<Id>>::new();
    let mut buckets: Vec<Vec<Id>> = Vec::new();
    let mut previous = None;
    let mut continuing = false;
    let mut files = 0;
    for id in index.ids() {
        if id.is_multiple_of(8192) {
            cancel_check(cancel)?;
            if id.is_multiple_of(262_144) {
                emit(Update::Progress(format!(
                    "Grouping GDU entries by exact logical size · {id} / {}",
                    index.nodes.len()
                )));
            }
        }
        let node = index.get(id);
        if node.folder {
            continue;
        }
        if node.a.notreg || node.unsafe_name {
            report.nonregular += 1;
            continue;
        }
        if node.a.read_error {
            report.skipped += 1;
            continue;
        }
        if node.a.hlnkc {
            report.hard_links += 1;
            if report.examples.len() < 12 {
                report.examples.push(format!(
                    "{} · Hard link reported by GDU",
                    index.path(id).display()
                ));
            }
            continue;
        }
        files += 1;
        let size = node.a.apparent;
        if ordered {
            if let Some((last_size, last_id)) = previous
                && last_size == size
            {
                if continuing {
                    buckets.last_mut().expect("repeated size bucket").push(id);
                } else {
                    buckets.push(vec![last_id, id]);
                    continuing = true;
                }
            } else {
                continuing = false;
            }
            previous = Some((size, id));
        } else if let Some(ids) = repeated.get_mut(&size) {
            ids.push(id);
        } else {
            use std::collections::hash_map::Entry;
            match singles.entry(size) {
                Entry::Vacant(entry) => {
                    entry.insert(id);
                }
                Entry::Occupied(entry) => {
                    repeated.insert(size, vec![entry.remove(), id]);
                }
            }
        }
    }
    drop(singles);
    buckets.extend(repeated.into_values());
    cancel_check(cancel)?;
    report.candidates = buckets.iter().map(Vec::len).sum();
    if buckets.is_empty() {
        return Ok(report);
    }
    let threads = worker_count(index, settings).min(buckets.len());
    // Pop the smaller jobs first so a dense size bucket does not delay all
    // early results. Keep nearby GDU entries together within every bucket.
    buckets.sort_unstable_by_key(|ids| (Reverse(ids.len()), Reverse(ids[0])));
    let buckets = Mutex::new(buckets);
    let cache = Mutex::new(Cache::load(settings.retention.cache_fingerprints));
    let volumes = Volumes::default();
    let progress = Progress {
        start,
        emit,
        files,
        candidates: report.candidates,
        finished: AtomicUsize::new(0),
        groups: AtomicUsize::new(0),
        confirmed: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        hits: AtomicUsize::new(0),
        bytes: AtomicU64::new(0),
        next: AtomicU64::new(0),
    };
    progress.update("Starting identity checks", true);
    let workers = thread::scope(|scope| {
        let run = || -> Result<Report> {
            let mut worker = Worker {
                index,
                settings,
                cancel,
                cache: &cache,
                volumes: &volumes,
                progress: &progress,
                throttle: Throttle::new(
                    settings.duplicate_mib_per_second,
                    if settings.duplicate_cpu_percent == 0 {
                        100
                    } else {
                        settings.duplicate_cpu_percent
                    },
                ),
                buffers: [vec![0; CHUNK], vec![0; CHUNK]],
                report: Report::default(),
            };
            loop {
                cancel_check(cancel)?;
                let next = buckets.lock().expect("bucket lock").pop();
                let Some(ids) = next else { break };
                worker.bucket(ids)?;
            }
            Ok(worker.report)
        };
        let mut tasks = Vec::with_capacity(threads.saturating_sub(1));
        for _ in 1..threads {
            tasks.push(
                thread::Builder::new()
                    .name("Duplicate verification".into())
                    .spawn_scoped(scope, run)?,
            );
        }
        let first = run();
        let mut reports = Vec::with_capacity(threads);
        for task in tasks {
            reports.push(
                task.join()
                    .map_err(|_| anyhow::anyhow!("Duplicate verification worker stopped"))?,
            );
        }
        reports.push(first);
        Ok::<_, anyhow::Error>(reports)
    });
    if let Err(error) = cache.into_inner().expect("cache lock").save() {
        report.cache_warning = Some(error.to_string());
    }
    for worker in workers? {
        let mut worker = worker?;
        report.groups.append(&mut worker.groups);
        report.skipped += worker.skipped;
        report.hard_links += worker.hard_links;
        report
            .examples
            .extend(worker.examples.into_iter().take(12 - report.examples.len()));
    }
    cancel_check(cancel)?;
    report.cache_hits = progress.hits.load(Ordering::Relaxed);
    report.cache_queries = progress.lookups.load(Ordering::Relaxed);
    report.bytes_read = progress.bytes.load(Ordering::Relaxed);
    report
        .groups
        .sort_unstable_by_key(|group| (Reverse(group.allocated_upper_bound), group.files[0].id));
    for (group, item) in report.groups.iter().enumerate() {
        for (position, copy) in item.files.iter().enumerate() {
            report.membership.insert(copy.id, (group, position));
        }
    }
    progress.update("Verification complete", true);
    Ok(report)
}
pub fn confirm(
    path: &Path,
    selected: &Fingerprint,
    keeper: &Copy,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(
        selected.identity != keeper.fingerprint.identity,
        "These paths share the same file"
    );
    let mut a = platform::open_checked(path, selected)?;
    let mut b = platform::open_checked(&keeper.path, &keeper.fingerprint)?;
    let mut chunks = [vec![0u8; CHUNK], vec![0u8; CHUNK]];
    let mut remaining = selected.len;
    ensure!(
        remaining == keeper.fingerprint.len,
        "Duplicate lengths differ"
    );
    while remaining > 0 {
        cancel_check(cancel)?;
        let n = remaining.min(CHUNK as u64) as usize;
        a.read_exact(&mut chunks[0][..n])?;
        b.read_exact(&mut chunks[1][..n])?;
        ensure!(
            chunks[0][..n] == chunks[1][..n],
            "The retained copy no longer matches"
        );
        remaining -= n as u64;
    }
    ensure!(
        platform::current(&a)? == *selected
            && platform::current(&b)? == keeper.fingerprint
            && platform::capture(path)? == *selected
            && platform::capture(&keeper.path)? == keeper.fingerprint,
        "Duplicate content changed"
    );
    Ok(())
}
