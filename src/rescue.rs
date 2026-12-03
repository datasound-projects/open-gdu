//! Storage Rescue ranks observations. It never opens or modifies user files.
use crate::{
    duplicates::Report,
    gdu::Scan,
    model::{Id, Index, Settings},
    operations, platform,
    workspace::catalog::{self, Kind as Resource, Module},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const PER_CATEGORY: usize = 256;
pub const GB: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    Target,
    Quick,
    Deep,
    Ai,
    Developer,
    Archive,
    Emergency,
    Custom,
}

impl Mode {
    pub const ALL: [Self; 8] = [
        Self::Target,
        Self::Quick,
        Self::Deep,
        Self::Ai,
        Self::Developer,
        Self::Archive,
        Self::Emergency,
        Self::Custom,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Target => "Target Rescue",
            Self::Quick => "Quick Rescue",
            Self::Deep => "Deep Rescue",
            Self::Ai => "AI Workspace Rescue",
            Self::Developer => "Developer Rescue",
            Self::Archive => "Archive Rescue",
            Self::Emergency => "Emergency Rescue",
            Self::Custom => "Custom Rescue",
        }
    }

    fn includes(self, kind: Kind, workspace: bool) -> bool {
        match self {
            Self::Target | Self::Deep | Self::Custom => true,
            Self::Emergency => matches!(kind, Kind::Duplicate | Kind::Installer | Kind::Temporary),
            Self::Quick => matches!(
                kind,
                Kind::Duplicate | Kind::Temporary | Kind::Cache | Kind::Installer
            ),
            Self::Ai => workspace || matches!(kind, Kind::Model | Kind::Checkpoint),
            Self::Developer => {
                workspace || matches!(kind, Kind::Build | Kind::Managed | Kind::Cache)
            }
            Self::Archive => matches!(
                kind,
                Kind::Personal | Kind::Installer | Kind::Checkpoint | Kind::Model
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Strategy {
    #[default]
    Conservative,
    Balanced,
    Comprehensive,
}

impl Strategy {
    pub const ALL: [Self; 3] = [Self::Conservative, Self::Balanced, Self::Comprehensive];
    pub fn name(self) -> &'static str {
        match self {
            Self::Conservative => "Conservative",
            Self::Balanced => "Balanced",
            Self::Comprehensive => "Comprehensive",
        }
    }
    fn includes(self, kind: Kind, mode: Mode) -> bool {
        match self {
            Self::Conservative if mode == Mode::Archive => matches!(kind, Kind::Personal),
            Self::Conservative => matches!(
                kind,
                Kind::Duplicate | Kind::Cache | Kind::Temporary | Kind::Build
            ),
            Self::Balanced => kind != Kind::Personal || mode == Mode::Archive,
            Self::Comprehensive => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    Duplicate,
    Temporary,
    Cache,
    Build,
    Installer,
    Model,
    Checkpoint,
    Managed,
    Personal,
}

impl Kind {
    pub const ALL: [Self; 9] = [
        Self::Duplicate,
        Self::Temporary,
        Self::Cache,
        Self::Build,
        Self::Installer,
        Self::Model,
        Self::Checkpoint,
        Self::Managed,
        Self::Personal,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Duplicate => "Verified duplicates",
            Self::Temporary => "Temporary storage",
            Self::Cache => "Caches",
            Self::Build => "Build outputs",
            Self::Installer => "Installers",
            Self::Model => "Model storage",
            Self::Checkpoint => "Training and data",
            Self::Managed => "Managed apps and infrastructure",
            Self::Personal => "Archive candidates",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Self::Duplicate => {
                "A retained copy must still be present and byte-equal. Removing this path can break references even when its contents exist elsewhere."
            }
            Self::Temporary => {
                "The owning process may still use this path. Confirm it has finished and use its cleanup controls."
            }
            Self::Cache => {
                "Confirm the owner and check whether clearing the cache triggers downloads, logouts or rebuilding."
            }
            Self::Build => {
                "Verify the build tool and source first. Rebuilding can require downloads, compute time and credentials."
            }
            Self::Installer => {
                "Confirm you can redownload the exact version before removing an installer."
            }
            Self::Model => {
                "Check manifests and provider ownership. Weights and blobs can be shared or locally trained. Use the owning tool."
            }
            Self::Checkpoint => {
                "Training results and datasets may be irreplaceable. Verify a separate copy before considering archival."
            }
            Self::Managed => {
                "Use the application or runtime to review ownership and dependencies. The app does not infer unused images, volumes or leftovers."
            }
            Self::Personal => {
                "Copy to separate storage, verify the copy and keep it before considering any removal."
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snoozed {
    pub path: PathBuf,
    pub until: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub target_gb: u32,
    pub mode: Mode,
    pub strategy: Strategy,
    pub category: Option<Kind>,
    pub folder: Option<PathBuf>,
    pub snoozed: Vec<Snoozed>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            target_gb: 10,
            mode: Mode::Target,
            strategy: Strategy::Conservative,
            category: None,
            folder: None,
            snoozed: Vec::new(),
        }
    }
}

impl Preferences {
    pub const MAX_SNOOZED: usize = 256;
    pub fn valid(&self) -> bool {
        let absolute =
            |p: &Path| p.is_absolute() && !p.components().any(|c| c == Component::ParentDir);
        (1..=1_000_000).contains(&self.target_gb)
            && self.folder.as_deref().is_none_or(absolute)
            && self.snoozed.len() <= Self::MAX_SNOOZED
            && self.snoozed.iter().all(|s| absolute(&s.path))
    }
    pub fn target(&self) -> u64 {
        u64::from(self.target_gb) * GB
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub id: Id,
    pub kind: Kind,
    pub allocated: u64,
    pub logical: u64,
    pub upper: u64,
    pub cleanup: Option<u32>,
}

#[derive(Debug)]
pub struct Plan {
    pub items: Vec<Candidate>,
    pub suggested: Vec<Id>,
    pub target: u64,
    pub credited: u64,
    pub shortlisted: [u64; 9],
    pub truncated: bool,
    pub actions_allowed: bool,
}

impl Plan {
    /// Rank recoverable copies against the shortfall on this volume.
    pub fn target_available(&mut self, desired: u64, available: u64) {
        let needed = desired.saturating_sub(available);
        if self.target != needed {
            self.target = needed;
            (self.suggested, self.credited) = target_plan(&self.items, needed);
        }
    }
}

fn classify(index: &Index, id: Id, duplicate: bool) -> Option<Kind> {
    let n = index.get(id);
    if duplicate {
        return Some(Kind::Duplicate);
    }
    if let Some(m) = n.cleanup.and_then(|i| index.matches.get(i as usize)) {
        match m.category.as_str() {
            "build-artifact" => return Some(Kind::Build),
            "app-cache" | "package-cache" => return Some(Kind::Cache),
            "installer" => return Some(Kind::Installer),
            "ml-model" => return Some(Kind::Model),
            _ => (),
        }
    }
    Some(match n.category {
        14 | 29 => Kind::Cache,
        15 => Kind::Temporary,
        11 => Kind::Build,
        7 if !n.folder => Kind::Installer,
        13 | 32 => Kind::Model,
        27 | 30 if !n.folder => Kind::Checkpoint,
        0 | 10 | 12 | 16 | 17 | 24 | 26 if n.folder => Kind::Managed,
        2..=6 if !n.folder && n.a.allocated >= 64 << 20 => Kind::Personal,
        _ => return None,
    })
}

pub fn build(
    scan: &Scan,
    settings: &Settings,
    report: Option<&Report>,
    root: Id,
    config: &Preferences,
    now: i64,
    cancel: &AtomicBool,
) -> Result<Plan> {
    let index = &scan.index;
    let complete = index.summary.uncertain_entries == 0
        && index.summary.errors.is_empty()
        && scan.skipped_mounts.is_empty();
    let capacity = index
        .roots
        .iter()
        .position(|&r| r == root)
        .and_then(|pos| scan.capacity.get(pos))
        .and_then(Option::as_ref);
    let eligible = |id, path: &Path| {
        report
            .and_then(|r| r.non_keeper(id))
            .is_some_and(|(_, copy)| {
                !copy.shared
                    && !copy.protected
                    && copy.path == path
                    && capacity
                        .is_some_and(|volume| volume.device == copy.fingerprint.identity.volume)
                    && operations::restriction(scan, id, settings).is_ok()
                    && independent(path, &copy.fingerprint)
            })
    };
    let estimate: Option<&Estimator<'_>> = (complete
        && capacity.is_some()
        && !scan.no_delete
        && cfg!(target_os = "macos")
        && config.mode != Mode::Archive)
        .then_some(&eligible);
    shortlist(index, report, root, config, now, cancel, estimate)
}

/// Bounded, read-only planning for an index without live volume or identity evidence.
pub fn advisory(
    index: &Index,
    root: Id,
    config: &Preferences,
    cancel: &AtomicBool,
) -> Result<Plan> {
    shortlist(index, None, root, config, 0, cancel, None)
}

type Estimator<'a> = dyn Fn(Id, &Path) -> bool + 'a;

fn candidate_installer(index: &Index, id: Id) -> bool {
    let node = index.get(id);
    !node.folder
        && node
            .parent
            .is_some_and(|parent| index.label(parent) == "Downloads")
        && crate::analytics::installer_file(Path::new(index.label(id)))
}

fn shortlist(
    index: &Index,
    report: Option<&Report>,
    root: Id,
    config: &Preferences,
    now: i64,
    cancel: &AtomicBool,
    estimate: Option<&Estimator<'_>>,
) -> Result<Plan> {
    ensure!(
        index.roots.contains(&root) && config.valid(),
        "Invalid recovery scope or preferences"
    );
    let scope = config
        .folder
        .as_deref()
        .filter(|_| config.mode == Mode::Custom);
    let (start, end) = if let Some(folder) = scope {
        let selected = index
            .find_alias(folder)
            .filter(|&id| id >= root && id < index.get(root).end && index.get(id).folder)
            .ok_or_else(|| anyhow::anyhow!("Choose a folder inside the selected scan root"))?;
        (selected, index.get(selected).end)
    } else {
        (root, index.get(root).end)
    };
    let mut heaps: [_; 9] = std::array::from_fn(|_| BinaryHeap::<Reverse<(bool, u64, Id)>>::new());
    let mut truncated = false;
    let mut blocked_until = start;
    let provider_mode = matches!(config.mode, Mode::Ai | Mode::Developer);
    let base = if provider_mode {
        let path = index.path(start);
        let mut parent = "";
        let mut role = None;
        for label in path.iter().filter_map(|p| p.to_str()) {
            role = catalog::rescue_role(parent, label, role);
            parent = label;
        }
        role
    } else {
        None
    };
    let mut providers = Vec::new();
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    for id in (start + 1)..end {
        if id.is_multiple_of(2048) {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        }
        let node = index.get(id);
        if id < blocked_until {
            continue;
        }
        if node.unsafe_name || node.a.notreg || node.a.read_error {
            blocked_until = node.end;
            continue;
        }
        if node.a.hlnkc || node.a.duplicate_link || node.a.allocated == 0 {
            continue;
        }
        let scope = if provider_mode {
            while providers.last().is_some_and(|(end, _)| id >= *end) {
                providers.pop();
            }
            let inherited = providers.last().map_or(base, |(_, scope)| Some(*scope));
            let role = catalog::rescue_role(
                node.parent.map_or("", |p| index.label(p)),
                index.label(id),
                inherited,
            );
            if role != inherited
                && node.folder
                && let Some(role) = role
            {
                providers.push((node.end, role));
            }
            role
        } else {
            None
        };
        if scope.is_some_and(|(_, role)| role.is_some_and(Resource::private)) {
            blocked_until = node.end;
            continue;
        }
        let verified = report.is_some_and(|r| r.non_keeper(id).is_some());
        let supported = match scope {
            Some((_, Some(Resource::Cache))) => Some(Kind::Cache),
            Some((_, Some(Resource::Build))) => Some(Kind::Build),
            Some((_, Some(Resource::Partial))) => Some(Kind::Temporary),
            Some((_, Some(Resource::Weight | Resource::Blob | Resource::Revision))) => {
                Some(Kind::Model)
            }
            Some((_, Some(Resource::Dataset | Resource::Experiment))) => Some(Kind::Checkpoint),
            Some((Module::Infrastructure, Some(Resource::Managed | Resource::VirtualDisk))) => {
                Some(Kind::Managed)
            }
            _ => None,
        };
        let Some(kind) = supported.or_else(|| classify(index, id, verified)) else {
            continue;
        };
        let workspace = match config.mode {
            Mode::Ai => {
                matches!(node.category, 13 | 27 | 32)
                    || scope.is_some_and(|(module, _)| {
                        matches!(module, Module::Coding | Module::Models | Module::Data)
                    })
            }
            Mode::Developer => {
                matches!(node.category, 8..=12 | 16 | 26 | 29)
                    || scope.is_some_and(|(module, _)| {
                        matches!(module, Module::Projects | Module::Infrastructure)
                    })
            }
            _ => false,
        };
        if !config.mode.includes(kind, workspace)
            || !config.strategy.includes(kind, config.mode)
            || config
                .category
                .is_some_and(|k| config.mode == Mode::Custom && k != kind)
        {
            continue;
        }
        let heap = &mut heaps[kind as usize];
        let review = estimate.is_some() && verified && candidate_installer(index, id);
        let entry = Reverse((review, node.a.allocated, id));
        if heap.len() < PER_CATEGORY {
            heap.push(entry);
        } else {
            truncated = true;
            if heap.peek().is_some_and(|low| entry < *low) {
                *heap.peek_mut().unwrap() = entry;
            }
        }
    }
    let ignored: HashSet<&Path> = config
        .snoozed
        .iter()
        .filter(|s| s.until > now)
        .map(|s| s.path.as_path())
        .collect();
    let mut plan = Plan {
        items: Vec::new(),
        suggested: Vec::new(),
        target: config.target(),
        credited: 0,
        shortlisted: [0; 9],
        truncated,
        actions_allowed: estimate.is_some(),
    };
    for kind in Kind::ALL {
        let heap = std::mem::take(&mut heaps[kind as usize]);
        for Reverse((review, allocated, id)) in heap.into_sorted_vec() {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            let node = index.get(id);
            let usable = if review || !ignored.is_empty() {
                let path = index.path(id);
                if ignored.contains(path.as_path()) {
                    continue;
                }
                review
                    && node.a.shared == 0
                    && !path
                        .iter()
                        .any(|p| p.to_str().is_some_and(|s| s.starts_with('.')))
                    && !index
                        .ancestors(id)
                        .any(|i| matches!(index.get(i).category, 0 | 8..=17 | 24 | 26 | 27 | 32))
                    && estimate.is_some_and(|eligible| eligible(id, &path))
            } else {
                false
            };
            plan.items.push(Candidate {
                id,
                kind,
                allocated,
                logical: node.a.apparent,
                upper: if usable { allocated } else { 0 },
                cleanup: node.cleanup,
            });
        }
    }
    // Build a disjoint shortlist before calculating totals. The engine never
    // adds a directory's allocation to that of a displayed descendant.
    plan.items.sort_unstable_by_key(|c| c.id);
    let eligible: Vec<_> = plan
        .items
        .iter()
        .filter(|c| c.upper != 0)
        .map(|c| c.id)
        .collect();
    let mut covered = 0;
    plan.items.retain(|c| {
        if c.id < covered {
            return false;
        }
        let end = index.get(c.id).end;
        let next = eligible.partition_point(|&id| id <= c.id);
        if eligible.get(next).is_some_and(|&id| id < end) {
            return false;
        }
        covered = end;
        plan.shortlisted[c.kind as usize] =
            plan.shortlisted[c.kind as usize].saturating_add(c.allocated);
        true
    });
    plan.items
        .sort_unstable_by_key(|c| (c.upper == 0, c.kind, Reverse(c.allocated), c.id));
    (plan.suggested, plan.credited) = target_plan(&plan.items, plan.target);
    Ok(plan)
}

/// Separate allocation is required for a credited opportunity. The metadata
/// check opens no content and returns false where APFS clone information is unavailable.
pub fn independent(path: &Path, expected: &platform::Fingerprint) -> bool {
    #[cfg(target_os = "macos")]
    {
        expected.links == 1
            && platform::open_metadata(path).is_ok_and(|(file, meta)| {
                platform::live_fingerprint(&meta) == *expected
                    && platform::clone_references(&file).is_some_and(|count| count <= 1)
            })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, expected);
        false
    }
}

fn target_plan(items: &[Candidate], target: u64) -> (Vec<Id>, u64) {
    let mut options: Vec<_> = items.iter().filter(|i| i.upper != 0).collect();
    options.sort_unstable_by_key(|c| (Reverse(c.upper), c.id));
    let mut ids = Vec::new();
    let mut total = 0u64;
    for (i, c) in options.iter().enumerate() {
        let need = target.saturating_sub(total);
        if need == 0 {
            break;
        }
        if c.upper >= need {
            let fit = options[i..]
                .iter()
                .rev()
                .find(|c| c.upper >= need)
                .unwrap_or(c);
            ids.push(fit.id);
            total = total.saturating_add(fit.upper);
            break;
        }
        ids.push(c.id);
        total = total.saturating_add(c.upper);
    }
    (ids, total)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn item(id: Id, upper: u64) -> Candidate {
        Candidate {
            id,
            kind: Kind::Duplicate,
            allocated: upper.max(999),
            logical: upper,
            upper,
            cleanup: None,
        }
    }
    #[test]
    fn available_goal_only_selects_copies_for_the_remaining_bytes() {
        let mut plan = Plan {
            items: vec![item(1, 80), item(2, 20)],
            suggested: vec![],
            target: 0,
            credited: 0,
            shortlisted: [0; 9],
            truncated: false,
            actions_allowed: true,
        };
        plan.target_available(100, 80);
        assert_eq!(
            (plan.target, plan.credited, plan.suggested.as_slice()),
            (20, 20, [2].as_slice())
        );
        plan.target_available(100, 120);
        assert_eq!(
            (plan.target, plan.credited, plan.suggested.len()),
            (0, 0, 0)
        );
    }
    #[test]
    fn optimizer_prefers_smallest_single_fit_and_reports_shortfall() {
        let list = [
            item(1, 200),
            item(2, 0),
            item(3, 110),
            item(4, 85),
            item(5, 30),
        ];
        assert_eq!(target_plan(&list, 100), (vec![3], 110));
        assert_eq!(target_plan(&list, 225), (vec![1, 5], 230));
        assert_eq!(target_plan(&list, 500).1, 425);
    }
    #[test]
    fn modes_keep_roles_separate_and_preferences_reject_bad_paths() {
        for mode in Mode::ALL {
            assert!(!mode.name().is_empty());
        }
        assert!(!Mode::Archive.includes(Kind::Duplicate, false));
        assert!(Mode::Developer.includes(Kind::Build, false));
        assert!(Mode::Ai.includes(Kind::Checkpoint, false));
        assert!(!Mode::Quick.includes(Kind::Managed, false));
        assert!(Mode::Emergency.includes(Kind::Temporary, false));
        assert!(!Strategy::Conservative.includes(Kind::Personal, Mode::Target));
        assert!(Strategy::Comprehensive.includes(Kind::Personal, Mode::Deep));
        assert!(
            !Preferences {
                folder: Some("/safe/../private".into()),
                ..Default::default()
            }
            .valid()
        );
    }
}
