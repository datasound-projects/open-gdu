use crate::{
    duplicates::{self, Copy, Report},
    gdu::Scan,
    model::{Id, Index, Settings},
    platform::{self, Fingerprint, Identity},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    ops::Range,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(target_os = "macos")]
mod basket;
mod lifecycle;
#[cfg(target_os = "macos")]
mod local;
#[cfg(target_os = "macos")]
pub use basket::SafetyClass;
pub use lifecycle::{
    BasketBatch, BasketCounts, BasketReconciliation, BatchState, Lifecycle, RemovalTrace, State,
    reconcile_entries,
};
#[cfg(target_os = "macos")]
pub use local::LocalRemoval;

#[derive(Clone, Serialize, Deserialize)]
pub struct Target {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    pub path: PathBuf,
    pub bytes: u64,
    #[serde(default)]
    pub size_unknown: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_reasons: Vec<String>,
    #[serde(default)]
    pub verified_copy: bool,
    #[serde(default)]
    pub rescue_copy: bool,
    fingerprint: Option<Fingerprint>,
    #[serde(default)]
    parent: Option<Identity>,
    #[serde(default)]
    folder: Option<bool>,
}

impl Target {
    /// Saving a bookmark grants no permission to modify its path. Removal still
    /// requires the indexed policy, matching identity, and a fresh review.
    pub fn bookmark(path: PathBuf, bytes: u64, folder: bool, reason: String) -> Self {
        let fingerprint = finder_fingerprint(&path, folder).ok();
        let parent = path
            .parent()
            .and_then(|p| finder_fingerprint(p, true).ok())
            .map(|fp| fp.identity);
        Self {
            id: crate::history::journal_key(),
            lifecycle: Lifecycle::queued(),
            path,
            bytes,
            size_unknown: false,
            reason,
            fingerprint,
            parent,
            folder: Some(folder),
            other_reasons: Vec::new(),
            verified_copy: false,
            rescue_copy: false,
        }
    }

    pub fn verified_copy(copy: &Copy) -> Self {
        let parent = copy
            .path
            .parent()
            .and_then(|p| finder_fingerprint(p, true).ok())
            .map(|fp| fp.identity);
        Self {
            id: crate::history::journal_key(),
            lifecycle: Lifecycle::queued(),
            path: copy.path.clone(),
            bytes: copy.allocated,
            size_unknown: false,
            reason: "Verified duplicate".into(),
            other_reasons: Vec::new(),
            verified_copy: true,
            rescue_copy: false,
            fingerprint: Some(copy.fingerprint.clone()),
            parent,
            folder: Some(false),
        }
    }

    pub fn merge_evidence(&mut self, previous: &Self) {
        if self.fingerprint != previous.fingerprint {
            return;
        }
        if self.id != previous.id {
            self.id = previous.id.clone();
            self.lifecycle = previous.lifecycle.clone();
        } else if previous.lifecycle.at > self.lifecycle.at {
            self.lifecycle = previous.lifecycle.clone();
        }
        self.verified_copy |= previous.verified_copy;
        self.rescue_copy |= previous.rescue_copy;
        for reason in std::iter::once(&previous.reason).chain(&previous.other_reasons) {
            if reason != &self.reason && !self.other_reasons.contains(reason) {
                self.other_reasons.push(reason.clone());
            }
        }
    }

    pub fn reasons(&self) -> String {
        std::iter::once(&self.reason)
            .chain(&self.other_reasons)
            .map(|reason| {
                if reason == "Old installers" && !crate::analytics::installer_file(&self.path) {
                    "Saved under the previous archive rule"
                } else {
                    reason.as_str()
                }
            })
            .collect::<Vec<_>>()
            .join(" · ")
    }

    pub fn matches_review(&self, review: &FinderReview) -> bool {
        platform::volume_alias(&self.path) == platform::volume_alias(&review.path)
            && self.fingerprint.as_ref() == Some(&review.fingerprint)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    Trash,
    Permanent,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Outcome {
    pub at: i64,
    pub path: PathBuf,
    pub action: String,
    pub result: String,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finder_witness: Option<FinderWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_reviewed_at: Option<i64>,
    #[serde(skip)]
    pub journal_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<RemovalTrace>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FinderWitness {
    parent: Identity,
    item: Fingerprint,
    folder: bool,
}

impl FinderWitness {
    pub fn observe(&self, path: &Path) -> Result<bool> {
        ensure!(
            finder_fingerprint(path.parent().context("Missing parent folder")?, true)?.identity
                == self.parent,
            "The original parent folder changed identity"
        );
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error.into()),
            Ok(_) => {
                ensure!(
                    finder_fingerprint(path, self.folder)? == self.item,
                    "The original path now contains a changed item"
                );
                Ok(false)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReviewKind {
    Standard,
    Basket,
    Application,
}

#[cfg(target_os = "macos")]
pub fn safety_classification(index: &Index, id: Id) -> SafetyClass {
    basket::file_class(index, id, &index.path(id))
}

fn check_policy(path: &Path, root: &Path, settings: &Settings, kind: ReviewKind) -> Result<()> {
    ensure!(
        !path.components().any(|part| part
            .as_os_str()
            .to_string_lossy()
            .starts_with(".open-gdu-removal-")),
        "Open-GDU recovery data is protected. Review its original and staging paths in Past actions."
    );
    ensure!(
        (path != root || kind == ReviewKind::Basket) && platform::beneath(path, root),
        "Target is outside the scanned root"
    );
    #[cfg(target_os = "macos")]
    if let Some(class) = basket::path_class(path, kind == ReviewKind::Application) {
        class.check()?;
    }
    #[cfg(not(target_os = "macos"))]
    ensure!(
        !platform::protected(path) && !platform::cloud_location(path),
        "Protected location"
    );
    ensure!(
        !settings
            .protected
            .iter()
            .chain(&settings.exclusions)
            .chain(managed_workspace_roots(settings))
            .any(|p| platform::protection_contains(p, path)),
        "Target is in an excluded or protected location"
    );
    Ok(())
}

pub fn restriction(scan: &Scan, id: Id, settings: &Settings) -> Result<()> {
    ensure!(
        !scan.index.get(id).folder,
        "Folder contents require a separate removal review."
    );
    suggestion_restriction(scan, id, settings)
}

/// A candidate check. Folder contents, active use and identity still require a review.
pub fn suggestion_restriction(scan: &Scan, id: Id, settings: &Settings) -> Result<()> {
    indexed_restriction(scan, id, settings, ReviewKind::Standard)
}

fn indexed_restriction(scan: &Scan, id: Id, settings: &Settings, kind: ReviewKind) -> Result<()> {
    let n = scan.index.get(id);
    ensure!(
        !scan.no_delete,
        "Changes are disabled by GDU policy or policy could not be verified"
    );
    ensure!(
        kind == ReviewKind::Basket || n.parent.is_some(),
        "Scanned roots are protected"
    );
    ensure!(
        (kind == ReviewKind::Basket || !n.a.notreg) && !n.unsafe_name,
        "Links and ambiguous paths are protected"
    );
    ensure!(
        kind == ReviewKind::Basket || !n.a.hlnkc,
        "Hard-linked files are protected"
    );
    ensure!(
        !scan
            .index
            .ancestors(id)
            .any(|i| scan.index.get(i).a.read_error),
        "GDU reported incomplete access along this path"
    );
    let path = scan.index.path(id);
    let root = scan.index.path(scan.index.root(id));
    check_policy(&path, &root, &scan.settings, kind)?;
    check_policy(&path, &root, settings, kind)?;
    if kind != ReviewKind::Application {
        #[cfg(target_os = "macos")]
        basket::file_class(&scan.index, id, &path).check()?;
        #[cfg(not(target_os = "macos"))]
        ensure!(
            !matches!(n.category, 0 | 1 | 10 | 12 | 18 | 24 | 25 | 26),
            "Application, system, dependency, environment, or backup item"
        );
    }
    Ok(())
}

/// A reviewed item for a Finder handoff. The plan has no filesystem mutation capability.
#[derive(Debug)]
pub struct FinderReview {
    pub entries: Range<Id>,
    pub path: PathBuf,
    pub allocated: u64,
    pub folder: bool,
    pub shared: bool,
    fingerprint: Fingerprint,
    parent: Identity,
    subtree: Option<blake3::Hash>,
    scan_root: PathBuf,
    kind: ReviewKind,
    #[cfg(target_os = "macos")]
    contains_disk_image: bool,
    #[cfg(target_os = "macos")]
    application: Option<crate::inventory::review::VerifiedBundle>,
}

impl FinderReview {
    pub fn application_identifier(&self) -> Option<&str> {
        #[cfg(target_os = "macos")]
        return self.application.as_ref().map(|app| app.identifier());
        #[cfg(not(target_os = "macos"))]
        None
    }

    pub fn witness(&self) -> FinderWitness {
        FinderWitness {
            parent: self.parent.clone(),
            item: self.fingerprint.clone(),
            folder: self.folder,
        }
    }

    pub fn prepare(
        scan: &Scan,
        id: Id,
        settings: &Settings,
        retained: Option<Id>,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        Self::prepare_scoped(scan, id, settings, retained, ReviewKind::Standard, cancel)
    }

    fn prepare_scoped(
        scan: &Scan,
        id: Id,
        settings: &Settings,
        retained: Option<Id>,
        kind: ReviewKind,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        indexed_restriction(scan, id, settings, kind)?;
        let index = &scan.index;
        let node = index.get(id);
        let path = index.path(id);
        let scan_root = index.path(index.root(id));
        let entries = id..node.end;
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        ensure!(
            !retained.is_some_and(|id| entries.contains(&id)),
            "This selection contains a retained duplicate copy"
        );
        if node.folder {
            check_folder_policy(&path, settings)?;
            check_folder_policy(&path, &scan.settings)?;
        }
        #[cfg(target_os = "macos")]
        basket::check_active_locations(&path)?;
        let fingerprint = finder_fingerprint(&path, node.folder)?;
        #[cfg(target_os = "macos")]
        let cutoff = {
            let start = scan.started_at.duration_since(std::time::UNIX_EPOCH)?;
            (
                i64::try_from(start.as_secs())?,
                i64::from(start.subsec_nanos()),
            )
        };
        #[cfg(target_os = "macos")]
        ensure!(
            fingerprint.changed.is_some_and(|stamp| stamp <= cutoff),
            "The item changed after the scan began. Rescan before continuing."
        );
        let parent = path
            .parent()
            .context("The selection has no parent folder")?;
        #[cfg(target_os = "macos")]
        platform::check_finder_permissions(&path, parent)?;
        let parent = finder_fingerprint(parent, true)?.identity;
        let root_identity = finder_fingerprint(&scan_root, true)?.identity;
        #[cfg(unix)]
        ensure!(
            scan.matches_review_root(&scan_root, &root_identity),
            "The original volume and folder could not be verified. Reconnect the original location or scan that folder."
        );
        ensure!(
            root_identity.volume == fingerprint.identity.volume
                && parent.volume == fingerprint.identity.volume,
            "The selection crosses a volume boundary"
        );
        if !node.folder {
            ensure!(
                kind == ReviewKind::Basket || fingerprint.links == 1,
                "Hard-linked files are protected"
            );
            ensure!(
                matches_scan_file(index, id, &fingerprint),
                "File changed since scanning. Rescan it before reviewing deletion."
            );
        }
        #[cfg(target_os = "macos")]
        let (subtree, shared, contains_disk_image) = if node.folder {
            let (digest, shared, disk_image) = verify_folder(
                index,
                id,
                kind,
                FolderCheck {
                    volume: fingerprint.identity.volume,
                    cutoff,
                    link_changes: None,
                    relocation: None,
                    fingerprints: None,
                },
                cancel,
            )?;
            (Some(digest), shared, disk_image)
        } else {
            let (file, live) = platform::open_removal_entry(&path)?;
            basket::check_flags(&live)?;
            ensure!(
                live.is_symlink() == node.a.notreg,
                "The selected file type has changed"
            );
            ensure!(
                platform::live_fingerprint(&live) == fingerprint,
                "File changed during review"
            );
            (
                None,
                live.is_file()
                    && (fingerprint.links > 1
                        || platform::clone_references(&file).is_some_and(|count| count > 1)),
                basket::disk_image(&path),
            )
        };
        #[cfg(not(target_os = "macos"))]
        let (subtree, shared) = (None, false);
        Ok(Self {
            entries,
            path,
            allocated: node.a.allocated,
            folder: node.folder,
            shared: shared || node.a.shared != 0,
            fingerprint,
            parent,
            subtree,
            scan_root,
            kind,
            #[cfg(target_os = "macos")]
            contains_disk_image,
            #[cfg(target_os = "macos")]
            application: None,
        })
    }

    pub fn revalidate(&self, settings: &Settings) -> Result<()> {
        self.revalidate_saved_policy(settings)?;
        let parent = self.path.parent().context("Missing parent folder")?;
        #[cfg(target_os = "macos")]
        platform::check_finder_permissions(&self.path, parent)?;
        ensure!(
            finder_fingerprint(&self.path, self.folder)? == self.fingerprint,
            "The item changed during review. Rescan before continuing."
        );
        ensure!(
            finder_fingerprint(parent, true)?.identity == self.parent,
            "The parent folder moved or changed identity"
        );
        Ok(())
    }

    fn revalidate_saved_policy(&self, settings: &Settings) -> Result<()> {
        check_policy(&self.path, &self.scan_root, settings, self.kind)?;
        #[cfg(target_os = "macos")]
        basket::check_active_locations(&self.path)?;
        if self.folder {
            check_folder_policy(&self.path, settings)?;
        }
        Ok(())
    }
}

fn matches_scan_file(index: &Index, id: Id, fingerprint: &Fingerprint) -> bool {
    let inode = index.get(id).a.inode;
    fingerprint.identity.inode != 0
        && (inode == 0 || inode == fingerprint.identity.inode)
        && duplicates::matches_scan(index, id, fingerprint)
}

#[cfg(target_os = "macos")]
struct FolderCheck<'a> {
    volume: u64,
    cutoff: (i64, i64),
    link_changes: Option<&'a local::LinkChanges>,
    relocation: Option<(&'a Path, &'a Path)>,
    fingerprints: Option<&'a mut Vec<Fingerprint>>,
}

#[cfg(target_os = "macos")]
fn cargo_output(index: &Index, id: Id, path: &Path) -> bool {
    let node = index.get(id);
    let Some(tag) = node.cleanup.and_then(|m| index.matches.get(m as usize)) else {
        return false;
    };
    let regular = |id| {
        let n = index.get(id);
        !n.folder && !n.a.notreg && !n.a.read_error && !n.unsafe_name
    };
    node.a.name == "target"
        && tag.path == path
        && tag.category == "build-artifact"
        && tag.confidence == "safe"
        && node.parent.is_some_and(|p| {
            index
                .children(p)
                .any(|i| index.get(i).a.name == "Cargo.toml" && regular(i))
        })
        && index
            .children(id)
            .any(|i| index.get(i).a.name == "CACHEDIR.TAG" && regular(i))
}

#[cfg(target_os = "macos")]
fn cargo_bundle_member(path: &Path, target: &Path) -> bool {
    let Some(bundle) = path
        .ancestors()
        .find(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("app")))
    else {
        return false;
    };
    let Some(output) = bundle.parent().and_then(|p| p.strip_prefix(target).ok()) else {
        return false;
    };
    matches!(
        output.to_str(),
        Some("debug/bundle/macos" | "release/bundle/macos")
    ) && crate::inventory::review::content_allowed(path, bundle)
}

#[cfg(target_os = "macos")]
fn verify_folder(
    index: &Index,
    root: Id,
    kind: ReviewKind,
    mut check: FolderCheck<'_>,
    cancel: &AtomicBool,
) -> Result<(blake3::Hash, bool, bool)> {
    use std::os::unix::fs::MetadataExt;
    let mut digest = blake3::Hasher::new();
    let mut shared = false;
    let mut disk_image = false;
    let root_path = index.path(root);
    let explicit = kind == ReviewKind::Basket;
    let cargo = cargo_output(index, root, &root_path);
    let mut links = std::collections::HashMap::new();
    if cargo {
        let live_root = check
            .relocation
            .map_or(root_path.as_path(), |(_, staged)| staged);
        let in_use = objc2::rc::autoreleasepool(|_| {
            objc2_app_kit::NSWorkspace::sharedWorkspace()
                .runningApplications()
                .iter()
                .filter_map(|app| app.bundleURL()?.path())
                .any(|path| {
                    let path = PathBuf::from(path.to_string());
                    platform::protection_contains(&root_path, &path)
                        || (live_root != root_path
                            && platform::protection_contains(live_root, &path))
                })
        });
        ensure!(
            !in_use,
            "Quit the app running from this build folder before reviewing it."
        );
    }
    for id in root..index.get(root).end {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let node = index.get(id);
        let path = index.path(id);
        disk_image |= basket::disk_image(&path);
        if id != root {
            ensure!(
                !node.a.read_error,
                "The scanner could not read {}. Check its permissions and rescan.",
                path.display()
            );
            ensure!(
                (explicit || !node.a.notreg) && !node.unsafe_name,
                "A link or unsupported entry prevents removal of this folder: {}",
                path.display()
            );
            ensure!(
                explicit || cargo || !node.a.hlnkc,
                "This folder contains a protected hard-linked file: {}",
                path.display()
            );
            if kind == ReviewKind::Application || (cargo && cargo_bundle_member(&path, &root_path))
            {
                ensure!(
                    kind != ReviewKind::Application
                        || crate::inventory::review::content_allowed(&path, &root_path),
                    "This bundle contains a protected item: {}",
                    path.display()
                );
                if let Some(class) = basket::path_class(&path, true) {
                    class
                        .check()
                        .with_context(|| format!("Protected bundle entry {}", path.display()))?;
                }
            } else {
                basket::file_class(index, id, &path)
                    .check()
                    .with_context(|| {
                        format!(
                            "This folder contains a protected or unverified item: {}",
                            path.display()
                        )
                    })?;
            }
        }
        let relocated;
        let live = if let Some((source, destination)) = check.relocation {
            relocated = destination.join(path.strip_prefix(source)?);
            &relocated
        } else {
            &path
        };
        let (file, meta) = platform::open_removal_entry(live)?;
        ensure!(
            meta.is_symlink() == node.a.notreg,
            "The file type differs from the scan: {}",
            path.display()
        );
        basket::check_flags(&meta)?;
        platform::check_mutable_flags(&meta)?;
        let current = platform::live_fingerprint(&meta);
        let fp = match check
            .link_changes
            .and_then(|changes| changes.get(&current.identity))
        {
            Some((original, after)) => {
                ensure!(
                    &current == after,
                    "A shared file changed outside this removal: {}",
                    path.display()
                );
                original.clone()
            }
            None => current.clone(),
        };
        ensure!(
            fp.identity.volume == check.volume
                && meta.is_dir() == node.folder
                && ((id == root && check.relocation.is_some())
                    || fp.changed.is_some_and(|stamp| stamp <= check.cutoff)),
            "A descendant changed or crossed a volume boundary: {}",
            path.display()
        );
        if node.folder {
            let live = platform::folder_entry_count(&file)
                .with_context(|| format!("Checking {}", path.display()))?;
            ensure!(
                index.children(id).count() == live as usize,
                "A folder's current entries differ from the scan: {}",
                path.display()
            );
            ensure!(
                platform::live_fingerprint(&file.metadata()?) == fp,
                "Folder changed during review"
            );
        } else {
            ensure!(
                matches_scan_file(index, id, &fp),
                "A file changed since scanning: {}. Rescan before reviewing it.",
                path.display()
            );
            if explicit && fp.links > 1 {
                shared = true;
            } else if fp.links > 1 || node.a.hlnkc {
                ensure!(
                    cargo && node.a.hlnkc && fp.links > 1 && node.a.inode == fp.identity.inode,
                    "This linked file could not be verified: {}",
                    path.display()
                );
                let (total, seen, _) = links
                    .entry(fp.identity.inode)
                    .or_insert((fp.links, 0u64, id));
                ensure!(
                    *total == fp.links,
                    "A link changed during review: {}",
                    path.display()
                );
                *seen += 1;
            } else {
                ensure!(
                    fp.links == 1,
                    "A file disappeared during review: {}",
                    path.display()
                );
            }
            shared |= node.a.shared != 0
                || platform::clone_references(&file).is_some_and(|count| count > 1);
        }
        for field in [
            fp.identity.inode,
            fp.links,
            fp.len,
            meta.mtime() as u64,
            meta.mtime_nsec() as u64,
        ] {
            digest.update(&field.to_le_bytes());
        }
        // The reviewed root has its own fingerprint. Moving it changes its ctime.
        if id != root {
            let (seconds, nanos) = fp.changed.context("Missing change time")?;
            digest.update(&seconds.to_le_bytes());
            digest.update(&nanos.to_le_bytes());
        }
        if let Some(fingerprints) = &mut check.fingerprints {
            fingerprints.push(fp);
        }
    }
    if let Some((_, _, id)) = links.values().find(|(total, seen, _)| total != seen) {
        anyhow::bail!(
            "{} has a hard link outside the selection. Review the folder’s other contents separately.",
            index.path(*id).display()
        );
    }
    Ok((digest.finalize(), shared, disk_image))
}

pub const FINDER_BATCH_LIMIT: usize = 256;

#[derive(Debug)]
pub struct FinderBatch {
    operation: String,
    pub parent: PathBuf,
    pub items: Vec<FinderReview>,
    pub remaining: usize,
    pub overlapping: usize,
    pub skipped: Vec<(PathBuf, String)>,
    pub method: Method,
    pub rescue_ids: HashSet<Id>,
    verified_copies: Vec<(Id, PathBuf, Fingerprint)>,
}

impl FinderBatch {
    pub fn operation_key(&self, item: &FinderReview) -> String {
        format!("{}-{:010}", self.operation, item.entries.start)
    }

    pub fn removal_trace(&self, item: &FinderReview, finder: bool) -> RemovalTrace {
        RemovalTrace::new(self.operation.clone(), self.method, item.witness(), finder)
    }

    fn empty(parent: PathBuf, method: Method) -> Self {
        Self {
            operation: crate::history::journal_key(),
            parent,
            items: Vec::new(),
            remaining: 0,
            overlapping: 0,
            skipped: Vec::new(),
            method,
            rescue_ids: HashSet::new(),
            verified_copies: Vec::new(),
        }
    }

    #[cfg(target_os = "macos")]
    pub fn prepare_application(
        scan: &Scan,
        app: &crate::inventory::Application,
        settings: &Settings,
        retained: &[Id],
        cancel: &AtomicBool,
    ) -> Result<Self> {
        let path = app
            .location
            .as_ref()
            .context("No installed bundle was observed")?;
        let id = scan
            .index
            .find_alias(path)
            .context("Scan the folder containing this application before preparing removal")?;
        let batch = Self::prepare_scanned_application(
            scan,
            id,
            Some(&app.identifier),
            settings,
            retained,
            cancel,
        )?;
        batch.check_active(cancel)?;
        Ok(batch)
    }

    #[cfg(target_os = "macos")]
    fn prepare_scanned_application(
        scan: &Scan,
        id: Id,
        expected_identifier: Option<&str>,
        settings: &Settings,
        retained: &[Id],
        cancel: &AtomicBool,
    ) -> Result<Self> {
        indexed_restriction(scan, id, settings, ReviewKind::Application)?;
        crate::gdu::verify_review_policy(scan)?;
        let indexed = scan.index.get(id);
        ensure!(
            indexed.end.saturating_sub(id) <= 24_000 && indexed.a.apparent <= 4 << 30,
            "The bundle exceeds safe review limits"
        );
        let mut item = FinderReview::prepare_scoped(
            scan,
            id,
            settings,
            first_retained(retained, id..scan.index.get(id).end),
            ReviewKind::Application,
            cancel,
        )?;
        let authority = crate::inventory::review::inspect(scan, id, expected_identifier, cancel)?;
        item.revalidate(settings)?;
        ensure!(item.path == authority.path(), "The selected bundle changed");
        item.application = Some(authority);
        Ok(Self {
            operation: crate::history::journal_key(),
            parent: item
                .path
                .parent()
                .context("The bundle has no parent")?
                .to_owned(),
            items: vec![item],
            remaining: 0,
            overlapping: 0,
            skipped: Vec::new(),
            method: Method::Trash,
            rescue_ids: HashSet::new(),
            verified_copies: Vec::new(),
        })
    }

    pub fn application_identifier(&self) -> Option<&str> {
        self.items
            .iter()
            .find_map(FinderReview::application_identifier)
    }

    pub fn application_team(&self) -> Option<&str> {
        #[cfg(target_os = "macos")]
        return self
            .items
            .iter()
            .find_map(|item| item.application.as_ref())
            .and_then(|app| app.team());
        #[cfg(not(target_os = "macos"))]
        None
    }

    pub fn prepare(
        scan: &Scan,
        ids: &[Id],
        anchor: Id,
        settings: &Settings,
        retained: &[Id],
        method: Method,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        let index = &scan.index;
        ensure!(!ids.is_empty(), "Select files or folders first");
        ensure!(
            ids.windows(2).all(|pair| pair[0] < pair[1]),
            "Selection is ambiguous"
        );
        ensure!(
            ids.last()
                .is_some_and(|&id| (id as usize) < index.nodes.len()),
            "Selection no longer refers to the scanned index"
        );
        ensure!(
            ids.binary_search(&anchor).is_ok(),
            "Choose an item from the selection"
        );
        #[cfg(target_os = "macos")]
        if ids.len() == 1
            && index.get(anchor).folder
            && crate::inventory::review::standalone_location(
                &index.path(anchor),
                dirs::home_dir().as_deref(),
            )
        {
            ensure!(
                method == Method::Trash,
                "Application bundles are reviewed for Trash"
            );
            let batch =
                Self::prepare_scanned_application(scan, anchor, None, settings, retained, cancel)?;
            batch.check_active(cancel)?;
            return Ok(batch);
        }
        let position = ids.partition_point(|&id| id <= anchor);
        let anchor = ids[..position]
            .iter()
            .copied()
            .find(|&id| index.get(id).end > anchor)
            .context("The selected folder group is no longer available")?;
        let parent = index
            .get(anchor)
            .parent
            .context("Scan roots are protected. Choose an item inside the scanned root.")?;
        let mut batch = Self::empty(index.path(parent), method);
        let mut covered = 0;
        for &id in ids {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            if id < covered {
                batch.overlapping += 1;
                continue;
            }
            let node = index.get(id);
            covered = node.end;
            if node.parent != Some(parent) || batch.items.len() >= FINDER_BATCH_LIMIT {
                batch.remaining += 1;
                continue;
            }
            let keeper = first_retained(retained, id..node.end);
            let review = FinderReview::prepare(scan, id, settings, keeper, cancel)
                .with_context(|| format!("Reviewing {}", index.path(id).display()))?;
            batch.items.push(review);
        }
        ensure!(
            !batch.items.is_empty(),
            "No selected items belong to this folder group"
        );
        #[cfg(target_os = "macos")]
        batch.check_active(cancel)?;
        Ok(batch)
    }

    pub fn prepare_basket(
        scan: &Scan,
        bookmarks: &std::collections::BTreeMap<Id, Target>,
        settings: &Settings,
        retained: &[Id],
        method: Method,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        let mut batch = Self::empty(PathBuf::new(), method);
        let mut covered = 0;
        for (&id, bookmark) in bookmarks {
            ensure!(!cancel.load(Ordering::Relaxed), "Review cancelled");
            ensure!((id as usize) < scan.index.nodes.len(), "The scan changed");
            let path = scan.index.path(id);
            if bookmark.verified_copy || bookmark.rescue_copy {
                let stamp = bookmark
                    .fingerprint
                    .as_ref()
                    .context("Verify this copy again")?;
                batch
                    .verified_copies
                    .push((id, path.clone(), stamp.clone()));
            }
            if id < covered {
                ensure!(
                    !bookmark.rescue_copy,
                    "Review this installer separately from its enclosing folder"
                );
                let fingerprint = finder_fingerprint(&path, scan.index.get(id).folder)?;
                ensure!(
                    platform::volume_alias(&bookmark.path) == platform::volume_alias(&path)
                        && bookmark.fingerprint.as_ref() == Some(&fingerprint),
                    "A nested item changed. Inspect it and add it again."
                );
                batch.overlapping += 1;
                continue;
            }
            let end = scan.index.get(id).end;
            let keeper = first_retained(retained, id..end);
            #[cfg(target_os = "macos")]
            let kind = ReviewKind::Basket;
            #[cfg(not(target_os = "macos"))]
            let kind = ReviewKind::Standard;
            let prepare_item = || -> Result<FinderReview> {
                #[cfg(target_os = "macos")]
                if scan.index.get(id).folder
                    && crate::inventory::review::standalone_location(
                        &path,
                        dirs::home_dir().as_deref(),
                    )
                {
                    ensure!(
                        method == Method::Trash,
                        "Application bundles are reviewed for Trash"
                    );
                    let mut reviewed = Self::prepare_scanned_application(
                        scan, id, None, settings, retained, cancel,
                    )?;
                    return reviewed
                        .items
                        .pop()
                        .context("Application review did not return a bundle");
                }
                FinderReview::prepare_scoped(scan, id, settings, keeper, kind, cancel)
            };
            let item = prepare_item().with_context(|| format!("Reviewing {}", path.display()))?;
            ensure!(
                bookmark.matches_review(&item),
                "A queued file changed. Inspect {} and add it again if appropriate.",
                bookmark.path.display()
            );
            if bookmark.rescue_copy {
                batch.rescue_ids.insert(id);
            }
            if batch.items.is_empty() {
                batch.parent = path
                    .parent()
                    .context("The selection has no parent")?
                    .to_owned();
            }
            covered = end;
            batch.items.push(item);
        }
        ensure!(
            !batch.items.is_empty(),
            "Select at least one item for review"
        );
        Ok(batch)
    }

    /// Partition explicit selections into disjoint trees. A failed descendant
    /// blocks its selected parent as well, so a skipped path cannot be removed
    /// indirectly by approving the rest of the batch.
    pub fn review_checked_basket(
        scan: &Scan,
        selected: Vec<Target>,
        settings: &Settings,
        retained: &[Id],
        method: Method,
        cancel: &AtomicBool,
        check: impl Fn(Id, &Target) -> Result<()>,
    ) -> Result<Self> {
        Self::review_checked_basket_reporting(
            scan,
            selected,
            settings,
            retained,
            method,
            cancel,
            check,
            |_, _| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn review_checked_basket_reporting(
        scan: &Scan,
        selected: Vec<Target>,
        settings: &Settings,
        retained: &[Id],
        method: Method,
        cancel: &AtomicBool,
        check: impl Fn(Id, &Target) -> Result<()>,
        mut rejected: impl FnMut(&Target, &str),
    ) -> Result<Self> {
        crate::gdu::verify_review_policy(scan)?;
        let saved = crate::history::read_settings()?;
        let mut indexed = std::collections::BTreeMap::new();
        let mut skipped = Vec::new();
        let mut missing_ancestors = HashSet::new();
        for entry in selected {
            ensure!(!cancel.load(Ordering::Relaxed), "Review cancelled");
            if let Some(id) = scan.index.find_alias(&entry.path) {
                ensure!(
                    indexed.insert(id, entry).is_none(),
                    "Two selected paths refer to the same item. Choose one spelling."
                );
            } else {
                rejected(
                    &entry,
                    "Outside the saved scan. Open or scan the original location.",
                );
                missing_ancestors.extend(
                    platform::volume_alias(&entry.path)
                        .ancestors()
                        .map(Path::to_owned),
                );
                skipped.push((entry.path, "Outside the saved scan".to_owned()));
            }
        }

        #[cfg(target_os = "macos")]
        let active = (!indexed.is_empty())
            .then(|| basket::ActiveFiles::capture(cancel))
            .transpose()?;
        let mut accepted: Option<Self> = None;
        while let Some((id, entry)) = indexed.pop_first() {
            ensure!(!cancel.load(Ordering::Relaxed), "Review cancelled");
            let mut group = std::collections::BTreeMap::from([(id, entry)]);
            while indexed
                .first_key_value()
                .is_some_and(|(&child, _)| child < scan.index.get(id).end)
            {
                let (child, entry) = indexed.pop_first().expect("checked child");
                group.insert(child, entry);
            }
            let checked = (|| -> Result<Self> {
                for (&id, entry) in &group {
                    ensure!(
                        !missing_ancestors.contains(platform::volume_alias(&entry.path)),
                        "A selected descendant is missing from this scan"
                    );
                    check(id, entry)?;
                }
                let batch = Self::prepare_basket(scan, &group, settings, retained, method, cancel)?;
                for item in &batch.items {
                    item.revalidate_saved_policy(&saved)?;
                    #[cfg(target_os = "macos")]
                    if let Some(active) = &active {
                        active.check(&item.path, &item.fingerprint)?;
                    }
                }
                Ok(batch)
            })();
            match checked {
                Ok(mut next) => {
                    if let Some(batch) = &mut accepted {
                        batch.items.append(&mut next.items);
                        batch.verified_copies.append(&mut next.verified_copies);
                        batch.rescue_ids.extend(next.rescue_ids);
                        batch.overlapping += next.overlapping;
                    } else {
                        accepted = Some(next);
                    }
                }
                Err(error) => {
                    // The parent cannot proceed. Its explicitly checked children may still qualify separately.
                    let (_, parent) = group.pop_first().expect("selected parent");
                    let reason = format!("{error:#}");
                    rejected(&parent, &reason);
                    skipped.push((parent.path, reason));
                    indexed.append(&mut group);
                }
            }
        }
        ensure!(!cancel.load(Ordering::Relaxed), "Review cancelled");
        let mut batch = accepted.with_context(|| {
            skipped.first().map_or_else(
                || "Select at least one item for review.".into(),
                |(path, why)| {
                    format!(
                        "None of the {} selected paths can be removed. {} — {why}",
                        skipped.len(),
                        path.display()
                    )
                },
            )
        })?;
        batch.skipped = skipped;
        Ok(batch)
    }

    #[cfg(target_os = "macos")]
    fn check_active(&self, cancel: &AtomicBool) -> Result<()> {
        let active = basket::ActiveFiles::capture(cancel)?;
        for item in &self.items {
            active.check(&item.path, &item.fingerprint)?;
        }
        Ok(())
    }

    pub fn finder_compatible(&self) -> bool {
        self.items.len() <= FINDER_BATCH_LIMIT
            && self
                .items
                .iter()
                .all(|item| item.path.parent() == Some(self.parent.as_path()))
    }

    pub fn revalidate(
        &self,
        scan: &Scan,
        settings: &Settings,
        retained: &[Id],
        cancel: &AtomicBool,
    ) -> Result<()> {
        crate::gdu::verify_review_policy(scan)?;
        let saved = crate::history::read_settings()?;
        for item in &self.items {
            Self::revalidate_item(item, scan, settings, &saved, retained, cancel, self.method)?;
        }
        Ok(())
    }

    fn revalidate_item(
        item: &FinderReview,
        scan: &Scan,
        settings: &Settings,
        saved: &Settings,
        retained: &[Id],
        cancel: &AtomicBool,
        method: Method,
    ) -> Result<()> {
        #[cfg(not(target_os = "macos"))]
        let _ = method;
        item.revalidate_saved_policy(saved)?;
        item.revalidate(settings)?;
        let current = FinderReview::prepare_scoped(
            scan,
            item.entries.start,
            settings,
            first_retained(retained, item.entries.clone()),
            item.kind,
            cancel,
        )?;
        ensure!(
            current.path == item.path
                && current.fingerprint == item.fingerprint
                && current.parent == item.parent
                && current.subtree == item.subtree
                && current.shared == item.shared,
            "Item or descendants changed during review: {}",
            item.path.display()
        );
        #[cfg(target_os = "macos")]
        if let Some(application) = &item.application {
            ensure!(
                method == Method::Trash && application.path() == item.path,
                "A reviewed bundle can only be moved to Trash at its verified path"
            );
            let signed = crate::inventory::review::inspect(
                scan,
                item.entries.start,
                Some(application.identifier()),
                cancel,
            )?;
            ensure!(
                &signed == application,
                "Application signing information changed"
            );
            item.revalidate(settings)?;
        }
        Ok(())
    }

    pub fn revalidate_rescue(&self, report: &Report) -> Result<()> {
        ensure!(
            self.method == Method::Trash
                || !self.rescue_ids.is_empty()
                    && self.items.iter().all(|i| i.kind == ReviewKind::Basket),
            "Direct Storage Rescue requires Trash"
        );
        for item in self.items.iter().filter(|item| {
            self.rescue_ids.is_empty() || self.rescue_ids.contains(&item.entries.start)
        }) {
            Self::revalidate_rescue_item(item, report)?;
        }
        Ok(())
    }

    fn revalidate_rescue_item(item: &FinderReview, report: &Report) -> Result<()> {
        ensure!(
            item.entries.len() == 1 && !item.folder && !item.shared,
            "Storage Rescue requires individually allocated regular files"
        );
        let id = item.entries.start;
        let (_, copy) = report
            .non_keeper(id)
            .context("Duplicate evidence is unavailable")?;
        ensure!(
            copy.path == item.path
                && !copy.shared
                && !copy.protected
                && crate::rescue::independent(&item.path, &copy.fingerprint),
            "A Rescue copy changed or its allocation is no longer verified"
        );
        Ok(())
    }

    pub fn require_selected_duplicate_evidence(&mut self, report: &Report) {
        for item in &self.items {
            let id = item.entries.start;
            if report.membership.contains_key(&id) {
                self.verified_copies
                    .push((id, item.path.clone(), item.fingerprint.clone()));
            }
        }
    }

    pub fn confirm_duplicate_copies<'a>(
        &self,
        report: impl Into<Option<&'a Report>>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Copy>> {
        Self::confirm_duplicates(
            &self.items,
            self.verified_copies.iter(),
            report.into(),
            cancel,
        )
    }

    fn confirm_duplicates<'a>(
        items: &[FinderReview],
        evidence: impl IntoIterator<Item = &'a (Id, PathBuf, Fingerprint)>,
        report: Option<&Report>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Copy>> {
        for (id, path, stamp) in evidence {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            ensure!(
                report
                    .and_then(|r| r.non_keeper(*id))
                    .is_some_and(|(_, copy)| !copy.protected
                        && copy.path == *path
                        && copy.fingerprint == *stamp),
                "Verify duplicates and review the keeper again for {}",
                path.display()
            );
        }
        let Some(report) = report else {
            return Ok(Vec::new());
        };
        let mut checked = HashSet::new();
        let mut keepers = Vec::new();
        for item in items {
            for id in item.entries.clone() {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
                if report.membership.contains_key(&id) {
                    let (group_index, selected) = report.non_keeper(id).context(
                        "The selection contains a retained copy or outdated duplicate evidence",
                    )?;
                    let group = &report.groups[group_index];
                    duplicates::confirm(
                        &selected.path,
                        &selected.fingerprint,
                        &group.files[0],
                        cancel,
                    )
                    .with_context(|| format!("Rechecking duplicate {}", selected.path.display()))?;
                    if checked.insert(group_index) {
                        keepers.push(group.files[0].clone());
                    }
                }
            }
        }
        Ok(keepers)
    }

    pub fn revalidate_duplicate_keepers(keepers: &[Copy]) -> Result<()> {
        for keeper in keepers {
            ensure!(
                duplicates::retained_copy_is_current(keeper),
                "The retained duplicate changed before Finder handoff: {}",
                keeper.path.display()
            );
        }
        Ok(())
    }

    /// Check the identities again at handoff, following any long verification work.
    pub fn revalidate_paths(&self, settings: &Settings) -> Result<()> {
        let saved = crate::history::read_settings()?;
        for item in &self.items {
            item.revalidate_saved_policy(&saved)?;
            item.revalidate(settings)?;
        }
        Ok(())
    }

    pub fn revalidate_finder_handoff(
        &self,
        settings: &Settings,
        cancel: &AtomicBool,
    ) -> Result<()> {
        #[cfg(target_os = "macos")]
        self.check_active(cancel)?;
        #[cfg(not(target_os = "macos"))]
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        self.revalidate_paths(settings)
    }

    pub fn original_path_absent(item: &FinderReview) -> Result<bool> {
        item.witness().observe(&item.path)
    }
}

fn first_retained(retained: &[Id], range: Range<Id>) -> Option<Id> {
    retained
        .get(retained.partition_point(|&id| id < range.start))
        .copied()
        .filter(|&id| range.contains(&id))
}

fn managed_workspace_roots(settings: &Settings) -> impl Iterator<Item = &PathBuf> {
    use crate::workspace::catalog::Module;
    settings
        .workspace_rules
        .iter()
        .filter(|rule| matches!(rule.module, Module::Models | Module::Infrastructure))
        .map(|rule| &rule.root)
}

fn check_folder_policy(path: &Path, settings: &Settings) -> Result<()> {
    ensure!(
        !settings
            .exclusions
            .iter()
            .chain(&settings.protected)
            .chain(managed_workspace_roots(settings))
            .any(|other| {
                platform::protection_contains(path, other)
                    || platform::canonical(other)
                        .is_ok_and(|resolved| platform::protection_contains(path, &resolved))
            }),
        "This folder contains excluded or protected locations"
    );
    Ok(())
}

fn finder_fingerprint(path: &Path, folder: bool) -> Result<Fingerprint> {
    if folder {
        #[cfg(unix)]
        return platform::capture_directory(path);
        #[cfg(not(unix))]
        anyhow::bail!("Folder review is available in the macOS preview");
    }
    #[cfg(target_os = "macos")]
    {
        let (_, meta) = platform::open_removal_entry(path)?;
        ensure!(!meta.is_dir(), "A queued file became a directory");
        Ok(platform::live_fingerprint(&meta))
    }
    #[cfg(not(target_os = "macos"))]
    platform::capture(path)
}

pub fn target(
    scan: &Scan,
    id: Id,
    settings: &Settings,
    duplicates: Option<&Report>,
    reason: String,
) -> Result<Target> {
    restriction(scan, id, settings)?;
    let index = &scan.index;
    let node = index.get(id);
    let path = index.path(id);
    let fingerprint = platform::capture(&path)?;
    ensure!(fingerprint.links == 1, "Hard-linked files are protected");
    ensure!(
        duplicates::matches_scan(index, id, &fingerprint),
        "File changed since scanning. Rescan it before making changes."
    );
    if let Some((_, i)) = duplicates.and_then(|r| r.membership.get(&id).copied()) {
        ensure!(i != 0, "This copy is marked for retention in Duplicates");
    }
    let mut target = Target::bookmark(path, node.a.allocated, false, reason);
    target.fingerprint = Some(fingerprint);
    target.verified_copy = duplicates.is_some_and(|r| r.membership.contains_key(&id));
    Ok(target)
}
