use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::bufread::MultiGzDecoder;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{BufRead, BufReader},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub type Id = u32;
pub const DAY: i64 = 86_400;
pub const GIB: u64 = 1 << 30;
pub const CATEGORIES: &[&str] = &[
    "Applications",
    "Operating system",
    "Documents",
    "Images",
    "Video",
    "Audio",
    "Downloads",
    "Archives & installers",
    "Development projects",
    "Source code",
    "Development dependencies",
    "Build artifacts",
    "Virtual environments",
    "AI models & datasets",
    "Application caches",
    "Temporary files",
    "Virtual machines & containers",
    "Games",
    "Backups",
    "Folders without a storage rule",
    "Filesystem overhead",
    "Extensionless files",
    "Other file formats",
    "Binary formats",
    "Application data & preferences",
    "Databases",
    "SDKs & toolchains",
    "Data science notebooks & datasets",
    "Logs",
    "Package caches",
    "Spreadsheets & tables",
    "Configuration & structured text",
    "AI model caches",
];
pub const UNKNOWN: u16 = 19;
pub const OVERHEAD: u16 = 20;
pub const GDU_CATEGORIES: &[(&str, &str)] = &[
    ("build-artifact", "Build artifacts"),
    ("package-cache", "Package caches"),
    ("app-cache", "App caches"),
    ("toolchain", "SDKs & toolchains"),
    ("ml-model", "ML models"),
    ("installer", "Installers & archives"),
    ("git-ignored", "Git-ignored"),
];

#[derive(PartialEq, Eq, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub exclusions: Vec<PathBuf>,
    pub protected: Vec<PathBuf>,
    pub categories: Vec<CustomCategory>,
    pub exclusive: bool,
    pub sequential: bool,
    pub duplicate_mib_per_second: u32,
    pub duplicate_cpu_percent: u32,
    pub scan_cores: u32,
    pub retention: Retention,
    pub workspace_rules: Vec<crate::workspace::catalog::Rule>,
    pub menu_bar: MenuBarSettings,
    pub rescue: crate::rescue::Preferences,
}

#[derive(PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct MenuBarSettings {
    pub enabled: bool,
    pub keep_running: bool,
    pub indicator: MenuIndicator,
    pub warning_gib: u16,
    pub notify_low_space: bool,
    pub notify_growth: bool,
    pub growth_gib: u16,
}

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub enum MenuIndicator {
    #[default]
    Available,
    UsedPercent,
    Total,
    Bar,
    Icon,
}

impl MenuIndicator {
    pub const ALL: [Self; 5] = [
        Self::Available,
        Self::UsedPercent,
        Self::Total,
        Self::Bar,
        Self::Icon,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Available => "Available space",
            Self::UsedPercent => "Percent used",
            Self::Total => "Total capacity",
            Self::Bar => "Usage bar",
            Self::Icon => "Icon only",
        }
    }
}

impl Default for MenuBarSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            keep_running: false,
            indicator: MenuIndicator::Available,
            warning_gib: 20,
            notify_low_space: false,
            notify_growth: false,
            growth_gib: 10,
        }
    }
}

impl MenuBarSettings {
    pub fn low_space(self, available: u64) -> bool {
        available <= u64::from(self.warning_gib.clamp(1, 4096)) * GIB
    }
}

#[derive(PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Retention {
    pub remember_cleanup_queue: bool,
    pub cache_fingerprints: bool,
    pub snapshot_limit: u16,
    pub journal_entries: u16,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            remember_cleanup_queue: true,
            cache_fingerprints: true,
            snapshot_limit: 20,
            journal_entries: 1024,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCategory {
    pub prefix: PathBuf,
    pub name: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Match {
    pub path: PathBuf,
    pub category: String,
    pub confidence: String,
    pub hint: String,
}

#[derive(Default, Debug, Deserialize)]
#[serde(default)]
pub struct Attributes {
    pub name: String,
    #[serde(rename = "asize")]
    pub apparent: u64,
    #[serde(rename = "dsize")]
    pub allocated: u64,
    #[serde(rename = "shsize")]
    pub shared: u64,
    pub items: u64,
    pub mtime: Option<i64>,
    pub notreg: bool,
    pub hlnkc: bool,
    pub read_error: bool,
    #[serde(rename = "ino")]
    pub inode: u64,
    #[serde(skip)]
    pub duplicate_link: bool,
}

impl Attributes {
    /// Allocation attributed to this entry by GDU's per-root totals.
    pub fn counted_allocation(&self) -> u64 {
        if self.duplicate_link {
            0
        } else {
            self.allocated
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CategoryRule {
    Pending,
    CustomPath,
    SystemDirectory,
    ApplicationDirectory,
    DownloadsDirectory,
    DependencyDirectory,
    VirtualEnvironmentDirectory,
    CacheDirectory,
    AppDataDirectory,
    SdkDirectory,
    LogsDirectory,
    TemporaryDirectory,
    WorkspaceDirectory,
    GameDirectory,
    BackupDirectory,
    ModelDirectory,
    ModelCacheDirectory,
    VirtualizationDirectory,
    AppBundle,
    ModelCacheContext,
    InheritedCategory,
    GduBuild,
    GduPackageCache,
    GduAppCache,
    GduToolchain,
    GduModel,
    GduInstaller,
    ConfigurationName,
    Extension,
    DirectoryContext,
    UnknownDirectory,
    NoExtension,
    UnknownExtension,
}

impl CategoryRule {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "",
            Self::CustomPath => "Custom path rule",
            Self::SystemDirectory => "System directory name",
            Self::ApplicationDirectory => "Application installation directory",
            Self::DownloadsDirectory => "Downloads directory name",
            Self::DependencyDirectory => "Dependency directory name",
            Self::VirtualEnvironmentDirectory => "Virtual environment directory name",
            Self::CacheDirectory => "Cache directory name",
            Self::AppDataDirectory => "Application data directory name",
            Self::SdkDirectory => "SDK or toolchain directory name",
            Self::LogsDirectory => "Logs directory name",
            Self::TemporaryDirectory => "Temporary directory name",
            Self::WorkspaceDirectory => "Development workspace directory name",
            Self::GameDirectory => "Game library directory name",
            Self::BackupDirectory => "Backup directory name",
            Self::ModelDirectory => "Model or dataset directory name",
            Self::ModelCacheDirectory => "Known model cache directory name",
            Self::VirtualizationDirectory => "Container or virtual machine directory name",
            Self::AppBundle => "macOS application bundle extension",
            Self::ModelCacheContext => "Known model cache context",
            Self::InheritedCategory => "Inherited from containing directory",
            Self::GduBuild => "Upstream GDU build artifact match",
            Self::GduPackageCache => "Upstream GDU package cache match",
            Self::GduAppCache => "Upstream GDU application cache match",
            Self::GduToolchain => "Upstream GDU toolchain match",
            Self::GduModel => "Upstream GDU model match",
            Self::GduInstaller => "Upstream GDU installer match",
            Self::ConfigurationName => "Known configuration file name",
            Self::Extension => "Inferred from file extension",
            Self::DirectoryContext => "Inferred from containing directory",
            Self::UnknownDirectory => "No directory-context rule matched",
            Self::NoExtension => "The file name has no extension",
            Self::UnknownExtension => "No storage rule covers this extension",
        }
    }
}

pub struct Node {
    pub a: Attributes,
    pub parent: Option<Id>,
    pub end: Id,
    pub folder: bool,
    pub category: u16,
    pub rule: CategoryRule,
    pub cleanup: Option<u32>,
    pub unsafe_name: bool,
}

#[derive(Default)]
pub struct Summary {
    pub allocated: u64,
    pub apparent: u64,
    pub reported_shared: u64,
    pub category_overcount: u64,
    pub files: usize,
    pub folders: usize,
    pub errors: Vec<Id>,
    pub uncertain_entries: usize,
    pub categories: Vec<(u16, u64)>,
    pub older: u64,
    pub older_count: usize,
    pub largest: Vec<Id>,
    pub top_folders: Vec<Id>,
    pub top_files: Vec<Id>,
    pub timeline: Vec<((i32, u32), u64)>,
    pub opportunities: Vec<Id>,
    pub opportunity_bytes: u64,
    pub inspection_count: usize,
    pub leading_opportunities: [Vec<Id>; 2],
}

#[derive(Default)]
pub struct Index {
    pub nodes: Vec<Node>,
    pub roots: Vec<Id>,
    pub summary: Summary,
    pub matches: Vec<Match>,
    pub custom: Vec<CustomCategory>,
}

impl Index {
    pub fn get(&self, id: Id) -> &Node {
        &self.nodes[id as usize]
    }
    pub fn children(&self, id: Id) -> impl Iterator<Item = Id> + '_ {
        let end = self.get(id).end;
        std::iter::successors((id + 1 < end).then_some(id + 1), move |&i| {
            let next = self.get(i).end;
            (next < end).then_some(next)
        })
    }
    /// GDU directory sizes include their children. Attribute only the residual
    /// to the directory itself when summing a mixed set of indexed entries.
    pub fn direct_allocation(&self, id: Id) -> u64 {
        let node = self.get(id);
        if node.folder {
            self.children(id).fold(node.a.allocated, |left, child| {
                left.saturating_sub(self.get(child).a.counted_allocation())
            })
        } else {
            node.a.counted_allocation()
        }
    }

    /// Largest files and folders inside this subtree, ordered by counted allocation.
    pub fn ranked_descendants(
        &self,
        parent: Id,
        cancelled: &AtomicBool,
    ) -> Result<[Vec<Id>; 2], String> {
        let mut ranked = [Vec::new(), Vec::new()];
        for id in parent + 1..self.get(parent).end {
            if id.is_multiple_of(2048) && cancelled.load(Ordering::Relaxed) {
                return Err("Cancelled".into());
            }
            retain_top(
                &mut ranked[usize::from(self.get(id).folder)],
                id,
                &self.nodes,
                14,
            );
        }
        Ok(ranked)
    }

    pub fn ids(&self) -> impl Iterator<Item = Id> + '_ {
        0..self.nodes.len() as Id
    }
    pub fn ancestors(&self, id: Id) -> impl Iterator<Item = Id> + '_ {
        std::iter::successors(Some(id), |&i| self.get(i).parent)
    }
    pub fn root(&self, id: Id) -> Id {
        self.ancestors(id).last().expect("valid ID")
    }
    pub fn path(&self, id: Id) -> PathBuf {
        let mut pieces = Vec::new();
        let mut root = id;
        for i in self.ancestors(id) {
            root = i;
            if self.get(i).parent.is_some() {
                pieces.push(self.get(i).a.name.as_str());
            }
        }
        let mut path = PathBuf::from(&self.get(root).a.name);
        path.extend(pieces.into_iter().rev());
        path
    }
    pub fn label(&self, id: Id) -> &str {
        let node = self.get(id);
        if node.parent.is_none() {
            return Path::new(&node.a.name)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&node.a.name);
        }
        &node.a.name
    }
    pub fn category(&self, id: u16) -> &str {
        CATEGORIES
            .get(id as usize)
            .copied()
            .unwrap_or_else(|| &self.custom[id as usize - CATEGORIES.len()].name)
    }
    pub fn find(&self, path: &Path) -> Option<Id> {
        let root = self
            .roots
            .iter()
            .copied()
            .filter(|&id| path.starts_with(Path::new(&self.get(id).a.name)))
            .max_by_key(|&id| self.get(id).a.name.len())?;
        let rest = path.strip_prefix(Path::new(&self.get(root).a.name)).ok()?;
        let mut current = root;
        for name in rest {
            current = self
                .children(current)
                .find(|&i| self.get(i).a.name.as_str() == name)?;
        }
        Some(current)
    }

    pub fn find_alias(&self, path: &Path) -> Option<Id> {
        let direct = self.find(path);
        #[cfg(target_os = "macos")]
        let direct = direct.or_else(|| {
            let alias = crate::platform::volume_alias(path);
            if alias != path {
                self.find(alias)
            } else {
                self.find(&Path::new("/System/Volumes/Data").join(path.strip_prefix("/").ok()?))
            }
        });
        direct
    }

    pub fn ingest(&mut self, input: impl BufRead, expected: &Path) -> Result<Id> {
        self.ingest_checked(input, expected, &AtomicBool::new(false))
    }

    pub fn ingest_export(
        &mut self,
        file: File,
        expected: &Path,
        cancel: &AtomicBool,
    ) -> Result<Id> {
        const BUFFER: usize = 128 << 10;
        let mut reader = BufReader::with_capacity(BUFFER, file);
        if reader.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
            self.ingest_checked(
                BufReader::with_capacity(BUFFER, MultiGzDecoder::new(reader)),
                expected,
                cancel,
            )
        } else {
            self.ingest_checked(reader, expected, cancel)
        }
    }

    pub fn ingest_checked(
        &mut self,
        input: impl BufRead,
        expected: &Path,
        cancel: &AtomicBool,
    ) -> Result<Id> {
        let start = self.nodes.len();
        match self.ingest_tree(input, expected, cancel) {
            Ok(root) => {
                self.roots.push(root);
                Ok(root)
            }
            Err(err) => {
                self.nodes.truncate(start);
                Err(err)
            }
        }
    }

    fn ingest_tree(
        &mut self,
        mut input: impl BufRead,
        expected: &Path,
        cancel: &AtomicBool,
    ) -> Result<Id> {
        // GDU's ncdu 1.2 export alternates arrays (directories) and objects (files).
        // Keep directory state on the heap. Each object is decoded by serde.
        for byte in *b"[1,2," {
            expect(&mut input, byte)?;
        }
        let header: Header = read_object(&mut input)?;
        ensure!(
            header.progname == "gdu" && header.progver == crate::gdu::VERSION,
            "Unsupported GDU export version"
        );
        expect(&mut input, b',')?;
        expect(&mut input, b'[')?;
        let mut attrs: Attributes = read_object(&mut input)?;
        let reported = Path::new(&attrs.name);
        ensure!(
            reported == expected
                || crate::platform::canonical(reported).ok().as_deref() == Some(expected),
            "Unexpected scan root {}",
            reported.display()
        );
        attrs.name = expected
            .to_str()
            .ok_or_else(|| anyhow!("Scan root cannot be represented as UTF-8"))?
            .to_owned();
        let root = self.push_node(attrs, None, true)?;
        let mut parents = vec![root];
        let mut linked_inodes = HashSet::new();
        let mut steps = 0usize;
        while let Some(&parent) = parents.last() {
            if steps.is_multiple_of(2048) {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            }
            steps += 1;
            match next_token(&mut input)? {
                Some(b']') => {
                    input.consume(1);
                    self.nodes[parent as usize].end = self.nodes.len() as Id;
                    parents.pop();
                }
                Some(b',') => {
                    input.consume(1);
                    let folder = next_token(&mut input)? == Some(b'[');
                    if folder {
                        input.consume(1);
                    }
                    let mut attrs: Attributes = read_object(&mut input)?;
                    // GDU totals and its encoder visit children in the same order.
                    // Every linked path has hlnkc, but only the first contributes.
                    if !folder && attrs.hlnkc {
                        attrs.duplicate_link =
                            attrs.inode == 0 || !linked_inodes.insert(attrs.inode);
                    }
                    let node = self.push_node(attrs, Some(parent), folder)?;
                    if folder {
                        parents.push(node);
                    }
                }
                _ => bail!("Expected a comma or the end of a GDU directory"),
            }
        }
        expect(&mut input, b']')?;
        ensure!(
            next_token(&mut input)?.is_none(),
            "Unexpected data after GDU export"
        );
        Ok(root)
    }

    fn push_node(&mut self, mut a: Attributes, parent: Option<Id>, folder: bool) -> Result<Id> {
        let id = Id::try_from(self.nodes.len()).map_err(|_| anyhow!("Too many indexed entries"))?;
        ensure!(!a.name.is_empty() && id != Id::MAX, "Invalid GDU entry");
        a.mtime = crate::age_index::usable_date(a.mtime);
        let path = Path::new(&a.name);
        ensure!(
            parent.is_none()
                || (matches!(path.components().next(), Some(Component::Normal(_)))
                    && path.file_name() == Some(path.as_os_str())),
            "Unsafe entry name in GDU export"
        );
        let unsafe_name = a.name.contains(['�', '\0']);
        self.nodes.push(Node {
            a,
            parent,
            end: id + 1,
            folder,
            category: UNKNOWN,
            rule: CategoryRule::Pending,
            cleanup: None,
            unsafe_name,
        });
        Ok(id)
    }

    pub fn finish(&mut self, all_settings: &Settings, matches: Vec<Match>) -> Result<()> {
        self.finish_checked(all_settings, matches, &AtomicBool::new(false))
    }

    pub fn finish_checked(
        &mut self,
        all_settings: &Settings,
        matches: Vec<Match>,
        cancel: &AtomicBool,
    ) -> Result<()> {
        self.custom = all_settings.categories.iter().take(100).cloned().collect();
        self.attach_matches(matches, cancel)?;
        let now = now();
        let mut summary = Summary::default();
        let mut totals = vec![0u64; CATEGORIES.len() + self.custom.len()];
        let mut timeline = BTreeMap::new();
        let mut custom_roots = BTreeMap::new();
        for (n, c) in self.custom.iter().enumerate() {
            if let Some(id) = self.find(&c.prefix) {
                custom_roots.insert(id, CATEGORIES.len() as u16 + n as u16);
            }
        }
        let mut branches = Vec::<(Id, Option<u16>)>::new();
        let mut covered_until = 0;
        for i in 0..self.nodes.len() {
            if i.is_multiple_of(2048) {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            }
            let id = i as Id;
            let node = &mut self.nodes[i];
            let upstream = node.cleanup;
            while branches.last().is_some_and(|(end, _)| *end <= id) {
                branches.pop();
            }
            let custom = custom_roots
                .get(&id)
                .copied()
                .or_else(|| branches.last().and_then(|(_, c)| *c));
            let directory_context = if let Some(parent) = node.parent {
                let p = &self.nodes[parent as usize];
                (p.category, p.cleanup, p.unsafe_name)
            } else {
                (UNKNOWN, None, false)
            };
            let node = &mut self.nodes[i];
            let name = if node.parent.is_none() {
                Path::new(&node.a.name)
                    .file_name()
                    .and_then(|p| p.to_str())
                    .unwrap_or(&node.a.name)
            } else {
                &node.a.name
            };
            let lower = if name.bytes().any(|c| c.is_ascii_uppercase()) {
                Cow::Owned(name.to_ascii_lowercase())
            } else {
                Cow::Borrowed(name)
            };
            node.cleanup = upstream.or(directory_context.1);
            node.unsafe_name |= directory_context.2;
            let (category, rule) = classify(
                &lower,
                node.folder,
                directory_context.0,
                node.cleanup
                    .map(|id| self.matches[id as usize].category.as_str()),
            );
            node.category = custom.unwrap_or(category);
            node.rule = if custom.is_some() {
                CategoryRule::CustomPath
            } else {
                rule
            };
            summary.uncertain_entries += usize::from(node.a.read_error || node.unsafe_name);
            if node.folder {
                summary.folders += 1;
                if node.a.read_error {
                    summary.errors.push(id);
                }
                if custom_roots.contains_key(&id) {
                    branches.push((node.end, custom));
                }
                retain_top(&mut summary.top_folders, id, &self.nodes, 12);
            } else {
                summary.files += 1;
                if !node.a.duplicate_link && !node.a.notreg {
                    let bytes = node.a.allocated;
                    summary.reported_shared += node.a.shared;
                    totals[node.category as usize] += bytes;
                    if let Some(mtime) = node.a.mtime {
                        if now.saturating_sub(mtime) >= 365 * DAY {
                            summary.older += bytes;
                            summary.older_count += 1;
                        }
                        if let Ok(d) = time::OffsetDateTime::from_unix_timestamp(mtime) {
                            *timeline.entry((d.year(), d.month() as u32)).or_insert(0) += bytes;
                        }
                    }
                }
                retain_top(&mut summary.top_files, id, &self.nodes, 14);
            }
            let node = &self.nodes[i];
            if let Some(tag) = upstream
                && node.parent.is_some()
            {
                summary.inspection_count +=
                    usize::from(self.matches[tag as usize].confidence != "safe");
                if id >= covered_until {
                    summary.opportunity_bytes = summary
                        .opportunity_bytes
                        .saturating_add(node.a.counted_allocation());
                    covered_until = node.end;
                }
                summary.opportunities.push(id);
            }
        }
        for &root in &self.roots {
            let n = self.get(root);
            summary.allocated += n.a.allocated;
            summary.apparent += n.a.apparent;
            for id in self.children(root) {
                retain_top(&mut summary.largest, id, &self.nodes, 14);
            }
        }
        let classified = totals.iter().sum();
        if let Some(remainder) = summary.allocated.checked_sub(classified) {
            totals[OVERHEAD as usize] = remainder;
        } else {
            summary.category_overcount = classified - summary.allocated;
        }
        summary.categories = totals
            .into_iter()
            .enumerate()
            .filter(|&(_, n)| n > 0)
            .map(|(i, n)| (i as u16, n))
            .collect();
        summary
            .categories
            .sort_unstable_by_key(|&(_, n)| std::cmp::Reverse(n));
        summary.timeline = timeline.into_iter().collect();
        summary
            .opportunities
            .sort_unstable_by_key(|&id| std::cmp::Reverse(self.get(id).a.allocated));
        for &id in &summary.opportunities {
            let rule = &self.matches[self.get(id).cleanup.expect("matched entry") as usize];
            let bucket = &mut summary.leading_opportunities[usize::from(rule.confidence != "safe")];
            if bucket.len() < CLEANUP_PREVIEW_LIMIT {
                bucket.push(id);
            }
        }
        self.summary = summary;
        Ok(())
    }

    fn attach_matches(&mut self, matches: Vec<Match>, cancel: &AtomicBool) -> Result<()> {
        ensure!(
            matches.len() <= self.nodes.len(),
            "Too many GDU cleanup matches"
        );
        for node in &mut self.nodes {
            node.cleanup = None;
        }
        if matches.len() <= 128 {
            for (tag, entry) in matches.iter().enumerate() {
                let id = self
                    .find(&entry.path)
                    .context("GDU cleanup path is missing from the export")?;
                ensure!(
                    self.nodes[id as usize]
                        .cleanup
                        .replace(tag as u32)
                        .is_none(),
                    "Duplicate GDU cleanup path"
                );
            }
        } else {
            // Applying every match with a sibling walk is quadratic in wide directories.
            let mut pending: HashMap<_, _> = matches
                .iter()
                .enumerate()
                .map(|(i, m)| (m.path.as_path(), i as u32))
                .collect();
            ensure!(pending.len() == matches.len(), "Duplicate GDU cleanup path");
            let mut path = PathBuf::new();
            let mut ends = Vec::new();
            for (i, node) in self.nodes.iter_mut().enumerate() {
                if i.is_multiple_of(2048) {
                    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
                }
                if node.parent.is_none() {
                    path.clear();
                    ends.clear();
                }
                while ends.last().is_some_and(|end| *end <= i as Id) {
                    ends.pop();
                    path.pop();
                }
                path.push(&node.a.name);
                node.cleanup = pending.remove(path.as_path());
                if pending.is_empty() {
                    break;
                }
                if node.folder {
                    ends.push(node.end);
                } else {
                    path.pop();
                }
            }
            ensure!(
                pending.is_empty(),
                "{} GDU cleanup paths are missing from the export",
                pending.len()
            );
        }
        self.matches = matches;
        Ok(())
    }
}

fn retain_top(list: &mut Vec<Id>, id: Id, nodes: &[Node], limit: usize) {
    let allocated = |id: Id| nodes[id as usize].a.counted_allocation();
    let size = allocated(id);
    if size == 0 || (list.len() == limit && allocated(*list.last().unwrap()) >= size) {
        return;
    }
    let i = list.partition_point(|&other| allocated(other) >= size);
    list.insert(i, id);
    list.truncate(limit);
}

fn classify(name: &str, folder: bool, parent: u16, gdu: Option<&str>) -> (u16, CategoryRule) {
    use CategoryRule::*;
    let special = match name {
        "system"
        | "windows"
        | "system32"
        | "system volume information"
        | "$recycle.bin"
        | ".trash" => Some((1, SystemDirectory)),
        "applications" | "program files" | "program files (x86)" => Some((0, ApplicationDirectory)),
        "downloads" => Some((6, DownloadsDirectory)),
        "node_modules" | "vendor" | ".gradle" | ".m2" => Some((10, DependencyDirectory)),
        ".venv" | "venv" | "virtualenv" => Some((12, VirtualEnvironmentDirectory)),
        "caches" | ".cache" | "cache" => Some((14, CacheDirectory)),
        "application support" | "appdata" | "preferences" | "containers" | "group containers" => {
            Some((24, AppDataDirectory))
        }
        "sdk" | "sdks" | "toolchains" => Some((26, SdkDirectory)),
        "logs" => Some((28, LogsDirectory)),
        "tmp" | "temp" => Some((15, TemporaryDirectory)),
        "projects" | "developer" | ".git" => Some((8, WorkspaceDirectory)),
        "games" | "steamapps" => Some((17, GameDirectory)),
        "backups" | "mobilebackup" | "backups.backupdb" => Some((18, BackupDirectory)),
        "datasets" | "models" => Some((13, ModelDirectory)),
        ".ollama" | "huggingface" | "lm studio" | ".lmstudio" => Some((32, ModelCacheDirectory)),
        "docker" | "virtual machines" => Some((16, VirtualizationDirectory)),
        _ => None,
    };
    if folder {
        if let Some(rule) = special {
            return rule;
        }
        if name.ends_with(".app") {
            return (0, AppBundle);
        }
        if name.starts_with("models--") || parent == 32 {
            return (32, ModelCacheContext);
        }
    }
    if matches!(parent, 0 | 1 | 10 | 12 | 17 | 18 | 24) {
        return (parent, InheritedCategory);
    }
    match gdu {
        Some("build-artifact") => return (11, GduBuild),
        Some("package-cache") => return (29, GduPackageCache),
        Some("app-cache") => return (14, GduAppCache),
        Some("toolchain") => return (26, GduToolchain),
        Some("ml-model") => return (13, GduModel),
        Some("installer") => return (7, GduInstaller),
        _ => {}
    }
    if !folder {
        if matches!(
            name,
            ".env" | ".gitconfig" | ".npmrc" | ".zshrc" | ".bashrc"
        ) {
            return (31, ConfigurationName);
        }
        let ext = Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if let Some(kind) = crate::inspection::extension_category(ext) {
            return (kind, Extension);
        }
    }
    if parent != UNKNOWN {
        return (parent, DirectoryContext);
    }
    if folder {
        return (UNKNOWN, UnknownDirectory);
    }
    if Path::new(name).extension().is_none_or(|ext| ext.is_empty()) {
        (21, NoExtension)
    } else {
        (22, UnknownExtension)
    }
}

#[derive(Deserialize)]
struct Header {
    progname: String,
    progver: String,
}

fn next_token(input: &mut impl BufRead) -> Result<Option<u8>> {
    loop {
        let buffered = input.fill_buf()?;
        if buffered.is_empty() {
            return Ok(None);
        }
        let spaces = buffered
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        let next = buffered.get(spaces).copied();
        input.consume(spaces);
        if next.is_some() {
            return Ok(next);
        }
    }
}

fn expect(input: &mut impl BufRead, token: u8) -> Result<()> {
    ensure!(
        next_token(input)? == Some(token),
        "Expected '{}' in GDU export",
        char::from(token)
    );
    input.consume(1);
    Ok(())
}

fn read_object<T: DeserializeOwned>(input: &mut impl BufRead) -> Result<T> {
    ensure!(
        next_token(input)? == Some(b'{'),
        "Expected a GDU metadata object"
    );
    // Most records fit in the current buffer. Let serde parse that slice in
    // place and leave the following directory delimiter for the tree parser.
    let mut record = serde_json::Deserializer::from_slice(input.fill_buf()?).into_iter::<T>();
    match record.next() {
        Some(Ok(value)) => {
            let bytes = record.byte_offset();
            input.consume(bytes);
            Ok(value)
        }
        // A record spanning buffers must be reparsed without losing any bytes.
        Some(Err(error)) if error.is_eof() => Ok(T::deserialize(
            &mut serde_json::Deserializer::from_reader(input),
        )?),
        Some(Err(error)) => Err(error.into()),
        None => bail!("Missing GDU metadata object"),
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn age_days(mtime: Option<i64>) -> Option<u64> {
    mtime.map(|n| (now().saturating_sub(n).max(0) / DAY) as u64)
}

pub const CLEANUP_PREVIEW_LIMIT: usize = 80;

pub fn utc_second(timestamp: i64) -> Option<String> {
    let time = time::OffsetDateTime::from_unix_timestamp(timestamp).ok()?;
    Some(format!(
        "{} {:02}:{:02}:{:02} UTC",
        time.date(),
        time.hour(),
        time.minute(),
        time.second()
    ))
}

pub fn utc_minute(timestamp: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(timestamp).map_or_else(
        |_| "Unknown time".into(),
        |t| format!("{} {:02}:{:02} UTC", t.date(), t.hour(), t.minute()),
    )
}

pub fn date(mtime: Option<i64>) -> String {
    mtime
        .and_then(|n| time::OffsetDateTime::from_unix_timestamp(n).ok())
        .map_or_else(|| "—".into(), |d| d.date().to_string())
}

pub fn parse_date(value: &str) -> Option<time::Date> {
    time::Date::parse(
        value,
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .ok()
}

pub fn signed_size(delta: i128) -> String {
    let sign = if delta < 0 { "−" } else { "+" };
    format!(
        "{sign}{}",
        size(delta.unsigned_abs().min(u64::MAX as u128) as u64)
    )
}

/// macOS displays volume capacity in hundredths of a decimal GB.
pub fn hundredths_gb(bytes: u64) -> u64 {
    bytes / 10_000_000 + u64::from(bytes % 10_000_000 >= 5_000_000)
}

pub fn disk_gb(bytes: u64) -> String {
    let n = hundredths_gb(bytes);
    format!("{}.{:02} GB", n / 100, n % 100)
}

pub fn size(bytes: u64) -> String {
    let mut value = bytes as f64;
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    for unit in units {
        if value < 1024.0 || unit == "PiB" {
            return if unit == "B" {
                format!("{bytes} B")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1024.0;
    }
    unreachable!()
}
