use super::*;
use objc2::rc::autoreleasepool;
use objc2_foundation::{NSFileManager, NSString, NSURL};
use std::{
    ffi::{CStr, CString},
    fs::{File, Metadata},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
};

pub struct LocalRemoval {
    pub outcomes: Vec<Outcome>,
    pub changed: bool,
}

struct VerifiedStage {
    root: Fingerprint,
    members: Vec<Fingerprint>,
}

// Two names in different checked folders can refer to the same inode. Only
// changes observed on the still-open handle from our own rename/unlink qualify.
pub(super) type LinkChanges = std::collections::HashMap<Identity, (Fingerprint, Fingerprint)>;

#[derive(Default)]
struct RemovalProgress {
    removed: usize,
    links: LinkChanges,
}

impl RemovalProgress {
    fn record_link(&mut self, before: &Fingerprint, handle: &File, unlinked: bool) -> Result<()> {
        let after = platform::live_fingerprint(&handle.metadata()?);
        let mut expected = before.clone();
        expected.links -= u64::from(unlinked);
        expected.changed = after.changed;
        ensure!(after == expected, "A shared file changed during removal");
        self.links
            .entry(before.identity.clone())
            .and_modify(|pair| pair.1 = after.clone())
            .or_insert_with(|| (before.clone(), after));
        Ok(())
    }
}

impl FinderBatch {
    pub fn can_remove_here(&self) -> bool {
        !cfg!(debug_assertions)
            && (self.method == Method::Trash || self.application_identifier().is_none())
    }

    /// Consume the exact review approved in the modal. Nothing is resumed from the journal.
    pub fn remove_here(
        self,
        scan: &Scan,
        settings: &Settings,
        retained: &[Id],
        duplicates: Option<&Report>,
        cancel: &AtomicBool,
        confirmation: &str,
    ) -> Result<LocalRemoval> {
        self.remove_here_reporting(
            scan,
            settings,
            retained,
            duplicates,
            cancel,
            confirmation,
            &[],
            |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remove_here_reporting(
        mut self,
        scan: &Scan,
        settings: &Settings,
        retained: &[Id],
        duplicates: Option<&Report>,
        cancel: &AtomicBool,
        confirmation: &str,
        authorization: &[Target],
        mut notify: impl FnMut(&Outcome),
    ) -> Result<LocalRemoval> {
        ensure!(self.can_remove_here(), "Use Finder for this selection");
        ensure!(
            self.method != Method::Permanent || confirmation == "DELETE",
            "Permanent deletion requires the typed confirmation"
        );
        let _removal_lock = crate::history::lock_removal()?;
        crate::history::validate_removal_journal()?;
        let basket_review = !authorization.is_empty();
        let direct_keepers = if basket_review {
            crate::gdu::verify_review_policy(scan)?;
            Vec::new()
        } else {
            self.revalidate(scan, settings, retained, cancel)?;
            let keepers = self.confirm_duplicate_copies(duplicates, cancel)?;
            if !self.rescue_ids.is_empty() {
                self.revalidate_rescue(duplicates.context("Verify the installer copies again")?)?;
            }
            self.revalidate_paths(settings)?;
            Self::revalidate_duplicate_keepers(&keepers)?;
            keepers
        };
        let saved = crate::history::read_settings()?;
        let mut copy_evidence = self.verified_copies;
        copy_evidence.sort_unstable_by_key(|(id, _, _)| *id);
        let mut active = basket::ActiveFiles::capture(cancel)?;
        let mut checked_at = std::time::Instant::now();
        let mut results = LocalRemoval {
            outcomes: Vec::with_capacity(self.items.len()),
            changed: false,
        };
        crate::history::start_basket_operations(
            authorization,
            settings.retention.remember_cleanup_queue,
        )?;
        let mut progress = RemovalProgress::default();
        let operation_id = self.operation.clone();
        for item in &mut self.items {
            progress.removed = 0;
            let rescue_copy = self.rescue_ids.contains(&item.entries.start);
            let action = match self.method {
                Method::Trash if item.application.is_some() => "Application bundle · Move to Trash",
                Method::Trash if rescue_copy => "Free-space target · Move to Trash",
                Method::Trash => "Move to Trash",
                Method::Permanent => "Delete permanently",
            };
            let key = format!("{operation_id}-{:010}", item.entries.start);
            let mut outcome = Outcome {
                at: crate::model::now(),
                path: item.path.clone(),
                action: action.into(),
                result: String::new(),
                verified: false,
                finder_witness: None,
                recovery_reviewed_at: None,
                journal_key: Some(key.clone()),
                removal: Some(RemovalTrace::new(
                    operation_id.clone(),
                    self.method,
                    item.witness(),
                    false,
                )),
            };
            let mut link_warning = None;
            let mut preflight_complete = false;
            let mut attempted = false;
            let mut uncertain = false;
            let mut operation = || -> Result<PathBuf> {
                ensure!(
                    !cancel.load(Ordering::Relaxed),
                    "Cancelled before moving this item"
                );
                let reviewed_keepers;
                let keepers = if basket_review {
                    Self::revalidate_item(
                        item,
                        scan,
                        settings,
                        &saved,
                        retained,
                        cancel,
                        self.method,
                    )?;
                    let first =
                        copy_evidence.partition_point(|(id, _, _)| *id < item.entries.start);
                    let end = copy_evidence.partition_point(|(id, _, _)| *id < item.entries.end);
                    reviewed_keepers = Self::confirm_duplicates(
                        std::slice::from_ref(item),
                        &copy_evidence[first..end],
                        duplicates,
                        cancel,
                    )?;
                    if rescue_copy {
                        Self::revalidate_rescue_item(
                            item,
                            duplicates.context("Verify the installer copies again")?,
                        )?;
                    }
                    &reviewed_keepers
                } else {
                    &direct_keepers
                };
                Self::revalidate_duplicate_keepers(keepers)?;

                if checked_at.elapsed() >= std::time::Duration::from_secs(2) {
                    active = basket::ActiveFiles::capture(cancel)?;
                    checked_at = std::time::Instant::now();
                }
                if let Some((original, current)) = progress.links.get(&item.fingerprint.identity) {
                    ensure!(
                        &item.fingerprint == original,
                        "The selected link no longer matches the review"
                    );
                    item.fingerprint = current.clone();
                }
                item.revalidate(settings)?;
                active.check(&item.path, &item.fingerprint)?;
                let mut staged = Staging::new(item)?;
                outcome.removal.as_mut().expect("removal trace").staged =
                    Some(staged.payload.clone());
                outcome.result = format!(
                    "Approved. If interrupted, check the original path, Trash and {}.",
                    staged.payload.display()
                );
                crate::history::record(&key, &outcome)
                    .context("Could not write the removal journal")?;
                notify(&outcome);
                item.revalidate_saved_policy(&crate::history::read_settings()?)?;
                item.revalidate(settings)?;
                ensure!(
                    !cancel.load(Ordering::Relaxed),
                    "Cancelled before moving this item"
                );
                if rescue_copy {
                    ensure!(
                        crate::rescue::independent(&item.path, &item.fingerprint),
                        "Installer allocation changed during review"
                    );
                }
                let linked = if !item.folder && item.fingerprint.links > 1 {
                    let (file, meta) = platform::open_removal_entry(&item.path)?;
                    ensure!(
                        platform::live_fingerprint(&meta) == item.fingerprint,
                        "Shared file changed before staging"
                    );
                    Some(file)
                } else {
                    None
                };
                preflight_complete = true;
                staged.take(item)?;
                attempted = true;
                results.changed = true;
                let moved = staged
                    .check(item, scan, self.method, cancel, &progress.links)
                    .and_then(|checked| {
                        item.revalidate_saved_policy(&crate::history::read_settings()?)?;
                        Self::revalidate_duplicate_keepers(keepers)?;
                        if item.contains_disk_image
                            || checked_at.elapsed() >= std::time::Duration::from_secs(2)
                        {
                            active = basket::ActiveFiles::capture(cancel)?;
                            checked_at = std::time::Instant::now();
                            active.check(&item.path, &item.fingerprint)?;
                            active.check(&staged.payload, &item.fingerprint)?;
                        }
                        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled before removal");
                        staged.finish(item, scan, self.method, checked, cancel, &mut progress)
                    });
                match moved {
                    Ok(destination) => {
                        if let Some(handle) = linked
                            && let Err(error) = progress.record_link(&item.fingerprint, &handle, self.method == Method::Permanent)
                        {
                            link_warning = Some(format!(" Further linked entries need a fresh review. {error:#}"));
                        }
                        Ok(destination)
                    },
                    Err(error) => match staged.restore() {
                        Ok(()) if progress.removed != 0 => Err(error.context(format!(
                            "Removal stopped after deleting {} reviewed entries. Remaining contents were restored", progress.removed
                        ))),
                        Ok(()) => Err(error.context("Removal stopped. The item was restored")),
                        Err(restore) => {
                            uncertain = true;
                            Err(error.context(format!(
                                "Removal stopped. Check Trash, {} and the original path. Restore returned: {restore:#}",
                                staged.payload.display()
                            )))
                        },
                    },
                }
            };
            let mut verification = None;
            match (operation)() {
                Ok(destination) => {
                    let trace = outcome.removal.as_mut().expect("removal trace");
                    trace.checked_mutation = true;
                    if self.method == Method::Trash {
                        trace.destination = Some(destination.clone());
                    }
                    let detail = match self.method {
                        Method::Trash => format!("Moved to Trash at {}.", destination.display()),
                        Method::Permanent => "Permanently deleted the reviewed item.".into(),
                    };
                    outcome.transition(State::Verifying, &detail)?;
                    verification = Some(outcome.clone());
                    let verified = crate::history::record(&key, &outcome).and_then(|()| {
                        notify(&outcome);
                        outcome.verify(&detail)
                    });
                    if let Err(error) = verified {
                        outcome.transition(
                            State::Reconciling,
                            format!("{detail} Verification needs review. {error:#}"),
                        )?;
                    }
                    if let Some(warning) = link_warning {
                        outcome.result.push_str(&warning);
                    }
                }
                Err(error) => {
                    let observed = outcome
                        .removal
                        .as_ref()
                        .expect("removal trace")
                        .witness
                        .observe(&item.path);
                    let state = if uncertain {
                        State::Reconciling
                    } else if attempted {
                        if item.path.symlink_metadata().is_ok() {
                            State::Failed
                        } else {
                            State::Reconciling
                        }
                    } else {
                        match observed {
                            Ok(true) => State::Missing,
                            Ok(false) if cancel.load(Ordering::Relaxed) => State::Cancelled,
                            Ok(false) if !preflight_complete => State::Blocked,
                            Ok(false) => State::Failed,
                            Err(_) if item.path.symlink_metadata().is_ok() => State::Stale,
                            Err(_) => State::Reconciling,
                        }
                    };
                    outcome.transition(state, format!("Removal needs review. {error:#}"))?;
                }
            }
            if let Err(error) = crate::history::record(&key, &outcome) {
                let detail = format!("{} Journal write failed. {error:#}", outcome.result);
                if outcome.state().completed() {
                    outcome = verification.expect("verified operation has a preceding receipt");
                    outcome.transition(State::Reconciling, detail)?;
                } else {
                    outcome.result = detail;
                }
            }
            notify(&outcome);
            results.outcomes.push(outcome);
        }
        Ok(results)
    }
}

// Reserve an exclusive, private name beside the original so the item never crosses a mount.
// Verify the captured object before any irreversible operation. A replacement is restored
// without overwriting, or retained at a known recovery path if the original name is occupied.
struct Staging {
    parent: File,
    directory: File,
    wrapper: PathBuf,
    payload: PathBuf,
    leaf: CString,
}

impl Staging {
    fn new(item: &FinderReview) -> Result<Self> {
        let path = item.path.parent().context("Missing parent folder")?;
        let (parent, meta) = platform::open_metadata(path)?;
        ensure!(
            meta.is_dir() && platform::live_fingerprint(&meta).identity == item.parent,
            "The original parent changed"
        );
        let stats = platform::filesystem(&parent).context("The volume could not be verified")?;
        let kind = unsafe { CStr::from_ptr(stats.f_fstypename.as_ptr()) };
        ensure!(
            (kind == c"apfs" || kind == c"hfs")
                && stats.f_flags & libc::MNT_LOCAL as u32 != 0
                && stats.f_flags & libc::MNT_RDONLY as u32 == 0,
            "In-app removal requires a writable local APFS or Mac OS Extended volume. Use Finder for this item."
        );
        let name = item.path.file_name().context("Missing item name")?;
        let leaf = CString::new(name.as_bytes())?;
        let wrapper = tempfile::Builder::new()
            .prefix(".open-gdu-removal-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(path)?
            .keep();
        let (directory, live) = platform::open_metadata(&wrapper)?;
        ensure!(
            live.is_dir()
                && live.mode() & 0o777 == 0o700
                && live.uid() == unsafe { libc::geteuid() }
                && live.dev() == meta.dev(),
            "The private removal directory could not be verified"
        );
        let (current_parent, _) = platform::open_metadata(path)?;
        ensure!(
            platform::live_fingerprint(&current_parent.metadata()?).identity == item.parent,
            "The original parent moved"
        );
        Ok(Self {
            parent,
            directory,
            payload: wrapper.join(name),
            wrapper,
            leaf,
        })
    }

    fn rename(&self, from: &File, to: &File) -> Result<()> {
        // Both directories are held open. An unexpected destination is never overwritten.
        let rc = unsafe {
            libc::renameatx_np(
                from.as_raw_fd(),
                self.leaf.as_ptr(),
                to.as_raw_fd(),
                self.leaf.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn take(&self, item: &FinderReview) -> Result<()> {
        platform::check_finder_permissions(
            &item.path,
            item.path.parent().context("Missing parent folder")?,
        )?;
        self.rename(&self.parent, &self.directory)
            .context("Could not reserve the reviewed item")
    }

    fn payload_metadata(&self, item: &FinderReview) -> Result<Metadata> {
        let wrapper = platform::open_metadata(&self.wrapper)?.1;
        let held = self.directory.metadata()?;
        ensure!(
            (wrapper.dev(), wrapper.ino()) == (held.dev(), held.ino()),
            "The private removal directory moved"
        );
        let live = platform::open_removal_entry(&self.payload)?.1;
        basket::check_flags(&live)?;
        platform::check_mutable_flags(&live)?;
        let mut fingerprint = platform::live_fingerprint(&live);
        fingerprint.changed = item.fingerprint.changed; // A rename updates ctime.
        ensure!(
            fingerprint == item.fingerprint && live.is_dir() == item.folder,
            "The item at the approved path changed during removal"
        );
        Ok(live)
    }

    fn check(
        &self,
        item: &FinderReview,
        scan: &Scan,
        method: Method,
        cancel: &AtomicBool,
        links: &LinkChanges,
    ) -> Result<VerifiedStage> {
        let root = platform::live_fingerprint(&self.payload_metadata(item)?);
        let mut members = Vec::new();
        if method == Method::Permanent && item.folder {
            members
                .try_reserve_exact(item.entries.len())
                .context("Insufficient memory to review every selected entry")?;
        }
        if let Some(expected) = item.subtree {
            let start = scan.started_at.duration_since(std::time::UNIX_EPOCH)?;
            let (digest, _, _) = verify_folder(
                &scan.index,
                item.entries.start,
                item.kind,
                FolderCheck {
                    volume: item.fingerprint.identity.volume,
                    cutoff: (
                        i64::try_from(start.as_secs())?,
                        i64::from(start.subsec_nanos()),
                    ),
                    link_changes: Some(links),
                    relocation: Some((&item.path, &self.payload)),
                    fingerprints: (method == Method::Permanent).then_some(&mut members),
                },
                cancel,
            )?;
            ensure!(
                digest == expected,
                "The folder contents changed during removal"
            );
        }
        Ok(VerifiedStage { root, members })
    }

    fn finish(
        &self,
        item: &FinderReview,
        scan: &Scan,
        method: Method,
        checked: VerifiedStage,
        cancel: &AtomicBool,
        progress: &mut RemovalProgress,
    ) -> Result<PathBuf> {
        ensure!(
            platform::live_fingerprint(&self.payload_metadata(item)?) == checked.root,
            "The staged item changed before removal"
        );
        match method {
            Method::Trash => {
                let path = self
                    .payload
                    .to_str()
                    .context("The file has an unsupported path")?;
                let destination = autoreleasepool(|_| -> Result<PathBuf> {
                    let url =
                        NSURL::fileURLWithPath_isDirectory(&NSString::from_str(path), item.folder);
                    let mut destination = None;
                    NSFileManager::defaultManager()
                        .trashItemAtURL_resultingItemURL_error(&url, Some(&mut destination))
                        .map_err(|e| {
                            anyhow::anyhow!("macOS Trash: {}", e.localizedDescription())
                        })?;
                    Ok(PathBuf::from(
                        destination
                            .and_then(|url| url.path())
                            .context("macOS did not provide a Trash destination")?
                            .to_string(),
                    ))
                })?;
                let identity =
                    platform::live_fingerprint(&platform::open_removal_entry(&destination)?.1)
                        .identity;
                ensure!(
                    identity == item.fingerprint.identity,
                    "The Trash destination could not be verified: {}",
                    destination.display()
                );
                Ok(destination)
            }
            Method::Permanent => {
                if item.folder {
                    self.remove_entries(item, &scan.index, &checked.members, cancel, progress)?;
                } else {
                    remove_entry(&self.directory, &self.leaf, false, &checked.root.identity)?;
                    progress.removed += 1;
                }
                Ok(PathBuf::new())
            }
        }
    }

    fn restore(&mut self) -> Result<()> {
        self.rename(&self.directory, &self.parent)
    }

    fn remove_entries(
        &self,
        item: &FinderReview,
        index: &Index,
        members: &[Fingerprint],
        cancel: &AtomicBool,
        progress: &mut RemovalProgress,
    ) -> Result<()> {
        ensure!(
            members.len() == item.entries.len(),
            "The reviewed folder is incomplete"
        );
        let first = item.entries.start;
        // Unlinking one reviewed name changes the inode's ctime and link count
        // for its remaining names. Keep the exact post-unlink fingerprint.
        for id in item.entries.clone().rev() {
            ensure!(
                !cancel.load(Ordering::Relaxed),
                "Cancelled before removing the next entry"
            );
            let path = self.payload.join(index.path(id).strip_prefix(&item.path)?);
            let directory = index.get(id).folder;
            let (handle, meta) = platform::open_removal_entry(&path)?;
            let current = platform::live_fingerprint(&meta);
            let expected = &members[(id - first) as usize];
            let expected = progress
                .links
                .get(&expected.identity)
                .map_or(expected, |pair| &pair.1);
            basket::check_flags(&meta)?;
            platform::check_mutable_flags(&meta)?;
            ensure!(
                meta.is_dir() == directory
                    && current.identity == expected.identity
                    && (directory || &current == expected),
                "A reviewed entry changed before deletion: {}",
                path.display()
            );
            if id == first {
                remove_entry(&self.directory, &self.leaf, true, &current.identity)?;
            } else {
                let parent_id = index
                    .get(id)
                    .parent
                    .filter(|parent| (first..id).contains(parent))
                    .context("A reviewed entry has no parent")?;
                let parent_index = (parent_id - first) as usize;
                let parent_expected = members
                    .get(parent_index)
                    .context("The reviewed parent is missing")?;
                let (parent, meta) =
                    platform::open_metadata(path.parent().context("Missing parent")?)?;
                ensure!(
                    platform::live_fingerprint(&meta).identity == parent_expected.identity
                        && platform::live_fingerprint(&handle.metadata()?) == current,
                    "A reviewed path or its parent changed before deletion"
                );
                let name =
                    CString::new(path.file_name().context("Missing entry name")?.as_bytes())?;
                remove_entry(&parent, &name, directory, &current.identity)?;
            }
            progress.removed += 1;
            if !directory && current.links > 1 {
                progress.record_link(&current, &handle, true)?;
            }
        }
        Ok(())
    }
}

fn remove_entry(parent: &File, leaf: &CStr, folder: bool, expected: &Identity) -> Result<()> {
    let mut entry = std::mem::MaybeUninit::<libc::stat>::uninit();
    let rc = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            entry.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .context("The reviewed directory entry is no longer available");
    }
    let entry = unsafe { entry.assume_init() };
    ensure!(
        entry.st_dev as u64 == expected.volume && entry.st_ino == expected.inode,
        "The reviewed directory entry changed before removal"
    );
    // AT_REMOVEDIR removes only empty directories. Entries absent from the reviewed
    // GDU interval are never traversed or removed here.
    let flags = if folder { libc::AT_REMOVEDIR } else { 0 };
    let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

impl Drop for Staging {
    fn drop(&mut self) {
        if let (Ok(current), Ok(held)) = (
            fs::symlink_metadata(&self.wrapper),
            self.directory.metadata(),
        ) && current.is_dir()
            && (current.dev(), current.ino()) == (held.dev(), held.ino())
        {
            // Only remove the empty wrapper. Recovery contents must survive every error.
            let _ = fs::remove_dir(&self.wrapper);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanned(root: &Path, name: &str) -> (Scan, Id) {
        let scan = crate::gdu::scan(
            vec![root.to_owned()],
            Settings::default(),
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let id = scan.index.find(&root.join(name)).unwrap();
        (scan, id)
    }

    fn cargo_build_fixture(root: &Path) -> PathBuf {
        let target = root.join("target");
        let binary = target.join("debug/bundle/macos/Sample.app/Contents/MacOS/sample");
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(root.join("Cargo.toml"), b"[workspace]\n").unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        fs::write(&binary, b"synthetic build output").unwrap();
        fs::hard_link(&binary, target.join("debug/sample")).unwrap();
        fs::hard_link(&binary, target.join("debug/sample-copy")).unwrap();
        target
    }

    #[test]
    fn cleanup_basket_reviews_and_removes_a_cargo_build_with_internal_links() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let target = cargo_build_fixture(&root);
        let (scan, id) = scanned(&root, "target");
        let cancel = AtomicBool::new(false);
        let basket = std::collections::BTreeMap::from([(
            id,
            Target::bookmark(
                target.clone(),
                scan.index.get(id).a.allocated,
                true,
                "Cleanup suggestion".into(),
            ),
        )]);
        for method in [Method::Trash, Method::Permanent] {
            let plan =
                FinderBatch::prepare_basket(&scan, &basket, &scan.settings, &[], method, &cancel)
                    .unwrap();
            plan.revalidate(&scan, &scan.settings, &[], &cancel)
                .unwrap();
            if method == Method::Permanent && !cfg!(debug_assertions) {
                let result = plan
                    .remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
                    .unwrap();
                assert!(result.outcomes[0].verified, "{}", result.outcomes[0].result);
                assert!(!target.exists());
            }
        }
        assert!(root.join("Cargo.toml").is_file());
    }

    #[test]
    fn cargo_cleanup_rejects_external_links_user_protection_and_unrelated_bundles() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let target = cargo_build_fixture(&root);
        let cancel = AtomicBool::new(false);
        let blocked = |settings: &Settings| {
            let (scan, id) = scanned(&root, "target");
            FinderReview::prepare(&scan, id, settings, None, &cancel)
                .unwrap_err()
                .to_string()
        };
        let settings = Settings::default();
        fs::hard_link(target.join("debug/sample"), root.join("keep")).unwrap();
        assert!(blocked(&settings).contains("outside the selection"));
        assert_eq!(
            fs::read(root.join("keep")).unwrap(),
            b"synthetic build output"
        );
        fs::remove_file(root.join("keep")).unwrap();
        assert!(
            blocked(&Settings {
                protected: vec![target.join("debug/sample")],
                ..Settings::default()
            })
            .contains("protected")
        );
        std::os::unix::fs::symlink(root.join("Cargo.toml"), target.join("link")).unwrap();
        assert!(blocked(&settings).contains("link"));
        fs::remove_file(target.join("link")).unwrap();
        fs::create_dir(target.join("Unrelated.app")).unwrap();
        assert!(blocked(&settings).contains("Unrelated.app"));
    }

    #[test]
    fn staged_replacement_is_restored_without_removing_either_file() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("approved.txt");
        fs::write(&path, b"original").unwrap();
        let (scan, id) = scanned(&root, "approved.txt");
        let cancel = AtomicBool::new(false);
        let review = FinderReview::prepare(&scan, id, &scan.settings, None, &cancel).unwrap();
        let mut staged = Staging::new(&review).unwrap();
        let old = root.join("old.txt");
        fs::rename(&path, &old).unwrap();
        fs::write(&path, b"replacement").unwrap();
        staged.take(&review).unwrap();
        assert!(
            staged
                .check(&review, &scan, Method::Trash, &cancel, &LinkChanges::new())
                .is_err()
        );
        staged.restore().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"replacement");
        assert_eq!(fs::read(old).unwrap(), b"original");
    }

    #[test]
    fn protection_applies_to_alias_and_interrupted_observation_is_read_only() {
        use std::os::unix::fs::symlink;
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("approved");
        fs::create_dir(&folder).unwrap();
        let path = folder.join("item.txt");
        fs::write(&path, b"fixture").unwrap();
        let alias = root.join("alias");
        symlink(&folder, &alias).unwrap();
        let (scan, id) = scanned(&root, "approved/item.txt");
        let cancel = AtomicBool::new(false);
        let settings = Settings {
            protected: vec![alias],
            ..Settings::default()
        };
        assert!(platform::protected(Path::new(
            "/SYSTEM/Volumes/Data/Library/fixture"
        )));
        assert!(platform::protected(Path::new("/aPpLiCaTiOnS/fixture.app")));
        assert!(FinderReview::prepare(&scan, id, &settings, None, &cancel).is_err());
        let item = FinderReview::prepare(&scan, id, &scan.settings, None, &cancel).unwrap();
        let witness = item.witness();
        assert!(!witness.observe(&path).unwrap());
        let moved = folder.join("moved.txt");
        fs::rename(&path, &moved).unwrap();
        assert!(witness.observe(&path).unwrap());
        fs::write(&path, b"fixture").unwrap();
        assert!(witness.observe(&path).is_err());
        assert_eq!(fs::read(moved).unwrap(), b"fixture");
        assert_eq!(fs::read(path).unwrap(), b"fixture");
    }

    #[test]
    fn same_size_replacement_and_replaced_scan_root_require_rescan() {
        let fixture = tempfile::tempdir().unwrap();
        let fixture = fixture.path().canonicalize().unwrap();
        let root = fixture.join("scanned");
        fs::create_dir(&root).unwrap();
        let path = root.join("item.txt");
        fs::write(&path, b"original").unwrap();
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();
        let (scan, id) = scanned(&root, "item.txt");
        let cancel = AtomicBool::new(false);
        crate::gdu::last_scan::save(&scan, &cancel).unwrap();
        let restored = crate::gdu::last_scan::restore(&cancel).unwrap();
        let identity = platform::capture_directory(&root).unwrap().identity;
        assert!(restored.matches_review_root(&root, &identity));
        fs::rename(&path, root.join("saved.txt")).unwrap();
        fs::write(&path, b"replaced").unwrap();
        File::open(&path).unwrap().set_modified(mtime).unwrap();
        assert!(FinderReview::prepare(&scan, id, &scan.settings, None, &cancel).is_err());
        fs::rename(&root, fixture.join("saved-root")).unwrap();
        fs::create_dir(&root).unwrap();
        assert!(
            !restored
                .matches_review_root(&root, &platform::capture_directory(&root).unwrap().identity)
        );
        assert_ne!(
            scan.root_identity(&root),
            Some(&platform::capture_directory(&root).unwrap().identity)
        );
    }

    #[test]
    fn basket_finishes_independently_when_another_approved_path_changes() {
        if cfg!(debug_assertions) {
            return;
        }
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        for name in ["one.txt", "two.txt"] {
            fs::write(root.join(name), b"reviewed").unwrap();
        }
        let (scan, _) = scanned(&root, "one.txt");
        let mut settings = scan.settings.clone();
        settings.retention.remember_cleanup_queue = false;
        let cancel = AtomicBool::new(false);
        let selected = ["one.txt", "two.txt"]
            .map(|name| Target::bookmark(root.join(name), 4096, false, "fixture".into()))
            .to_vec();
        let mut lifecycle = BasketBatch::validate(&selected).unwrap();
        for item in &selected {
            lifecycle.finish_review(&item.id, Ok(()), false);
        }
        let plan = FinderBatch::review_checked_basket(
            &scan,
            selected.clone(),
            &settings,
            &[],
            Method::Permanent,
            &cancel,
            |_, _| Ok(()),
        )
        .unwrap();
        let first = plan.items[0].path.clone();
        let second = plan.items[1].path.clone();
        let authorization = lifecycle.authorize(&plan, &scan).unwrap();
        let mut visited = Vec::new();
        let result = plan
            .remove_here_reporting(
                &scan,
                &settings,
                &[],
                None,
                &cancel,
                "DELETE",
                &authorization,
                |outcome| {
                    visited.push((outcome.path.clone(), outcome.state()));
                    lifecycle.observe(outcome);
                    if outcome.path == first && outcome.state() == State::PermanentlyDeleted {
                        fs::write(
                            &second,
                            b"replacement changed while the first operation completed",
                        )
                        .unwrap();
                    }
                },
            )
            .unwrap();
        assert_eq!(result.outcomes[0].state(), State::PermanentlyDeleted);
        assert!(visited.contains(&(first.clone(), State::Verifying)));
        assert_eq!(result.outcomes[1].state(), State::Stale);
        assert!(!first.exists());
        assert_eq!(
            fs::read(&second).unwrap(),
            b"replacement changed while the first operation completed"
        );
        let checked = BasketReconciliation::run(selected, &authorization, &result.outcomes, true);
        lifecycle.finish(&checked, &result.outcomes);
        assert_eq!(checked.removed.len(), 1);
        assert_eq!(checked.entries[0].path, second);
        let counts = BasketCounts::of(lifecycle.members().map(|item| item.lifecycle.state));
        assert_eq!(counts.batch_state(), BatchState::PartiallyCompleted);
        assert_eq!((counts.completed, counts.unresolved), (1, 1));
    }

    #[test]
    fn typed_journal_reconciles_two_process_crash_boundaries() {
        use std::{
            io::{BufRead, BufReader, Write},
            process::{Command, Stdio},
        };
        if cfg!(debug_assertions) {
            return;
        }
        const MODE: &str = "OPEN_GDU_TEST_BASKET_CRASH_MODE";
        const FIXTURE: &str = "OPEN_GDU_TEST_BASKET_CRASH_FIXTURE";
        if let Some(mode) = std::env::var_os(MODE) {
            let root = PathBuf::from(std::env::var_os(FIXTURE).expect("fixture root"));
            let (scan, id) = scanned(&root, "item.txt");
            let cancel = AtomicBool::new(false);
            let plan = FinderBatch::prepare(
                &scan,
                &[id],
                id,
                &scan.settings,
                &[],
                Method::Permanent,
                &cancel,
            )
            .unwrap();
            let wait_for_exit = || -> ! {
                println!("BASKET_CRASH_BOUNDARY");
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            };
            if mode == "staged" {
                let item = &plan.items[0];
                let stage = Staging::new(item).unwrap();
                let mut trace = plan.removal_trace(item, false);
                trace.staged = Some(stage.payload.clone());
                let key = plan.operation_key(item);
                let outcome = Outcome {
                    at: crate::model::now(),
                    path: item.path.clone(),
                    action: "Delete permanently".into(),
                    result: "Staging authorization".into(),
                    verified: false,
                    finder_witness: None,
                    recovery_reviewed_at: None,
                    journal_key: Some(key.clone()),
                    removal: Some(trace),
                };
                let _lock = crate::history::lock_removal().unwrap();
                crate::history::record(&key, &outcome).unwrap();
                stage.take(item).unwrap();
                wait_for_exit();
            }
            plan.remove_here_reporting(
                &scan,
                &scan.settings,
                &[],
                None,
                &cancel,
                "DELETE",
                &[],
                |outcome| {
                    if outcome.state() == State::Verifying {
                        wait_for_exit();
                    }
                },
            )
            .unwrap();
            panic!("expected to stop at the verification boundary");
        }
        for (mode, expected) in [
            ("staged", State::Reconciling),
            ("verifying", State::PermanentlyDeleted),
        ] {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().canonicalize().unwrap();
            let data = root.join("profile");
            let location = root.join("scan");
            fs::create_dir(&location).unwrap();
            let path = location.join("item.txt");
            fs::write(&path, b"disposable crash evidence").unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "operations::local::tests::typed_journal_reconciles_two_process_crash_boundaries", "--nocapture"])
                .env(MODE, mode).env(FIXTURE, &location).env("OPEN_GDU_DATA", &data)
                .stdout(Stdio::piped()).spawn().unwrap();
            let output = BufReader::new(child.stdout.take().unwrap());
            let reached_boundary = output
                .lines()
                .map_while(Result::ok)
                .any(|line| line == "BASKET_CRASH_BOUNDARY");
            let _ = child.kill();
            let status = child.wait().unwrap();
            assert!(
                reached_boundary && !status.success(),
                "crash boundary {mode}"
            );
            assert!(!path.exists());
            crate::history::reconcile_finder_handoffs_at(&data).unwrap();
            let pending = fs::read_to_string(data.join("operation-journal.jsonl")).unwrap();
            let record: serde_json::Value =
                serde_json::from_str(pending.lines().last().unwrap()).unwrap();
            assert_eq!(
                record["outcome"]["removal"]["phase"]["state"],
                serde_json::to_value(expected).unwrap()
            );
            assert_eq!(record["outcome"]["verified"], expected.completed());
            let staged = PathBuf::from(record["outcome"]["removal"]["staged"].as_str().unwrap());
            if mode == "staged" {
                assert_eq!(fs::read(staged).unwrap(), b"disposable crash evidence");
            } else {
                assert!(!staged.exists());
            }
        }
    }

    #[test]
    fn permanent_removal_requires_exact_confirmation_and_current_identity() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("approved.txt");
        fs::write(&path, b"disposable").unwrap();
        let (scan, id) = scanned(&root, "approved.txt");
        let cancel = AtomicBool::new(false);
        let prepare = || {
            FinderBatch::prepare(
                &scan,
                &[id],
                id,
                &scan.settings,
                &[],
                Method::Permanent,
                &cancel,
            )
            .unwrap()
        };
        assert!(
            prepare()
                .remove_here(&scan, &scan.settings, &[], None, &cancel, "delete")
                .is_err()
        );
        assert!(path.exists());
        let plan = prepare();
        if cfg!(debug_assertions) {
            assert!(
                plan.remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
                    .is_err()
            );
            assert!(path.exists());
        } else {
            let result = plan
                .remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
                .unwrap();
            assert!(result.changed);
            assert!(result.outcomes[0].verified, "{}", result.outcomes[0].result);
            assert!(!path.exists());
        }
    }

    #[test]
    fn folder_change_after_staging_blocks_removal_and_restores_children() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let folder = root.join("approved");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("original.txt"), b"disposable").unwrap();
        let (scan, id) = scanned(&root, "approved");
        let cancel = AtomicBool::new(false);
        let review = FinderReview::prepare(&scan, id, &scan.settings, None, &cancel).unwrap();
        let mut staged = Staging::new(&review).unwrap();
        staged.take(&review).unwrap();
        staged
            .check(&review, &scan, Method::Trash, &cancel, &LinkChanges::new())
            .unwrap();
        fs::write(staged.payload.join("unexpected.txt"), b"preserve").unwrap();
        assert!(
            staged
                .check(&review, &scan, Method::Trash, &cancel, &LinkChanges::new())
                .is_err()
        );
        staged.restore().unwrap();
        assert_eq!(
            fs::read(folder.join("unexpected.txt")).unwrap(),
            b"preserve"
        );
    }

    #[test]
    fn permanent_folder_removes_only_reviewed_descendants() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("approved/nested")).unwrap();
        fs::write(root.join("approved/nested/item.txt"), b"disposable").unwrap();
        fs::write(root.join("sibling.txt"), b"preserve").unwrap();
        let (scan, id) = scanned(&root, "approved");
        let cancel = AtomicBool::new(false);
        let plan = FinderBatch::prepare(
            &scan,
            &[id],
            id,
            &scan.settings,
            &[],
            Method::Permanent,
            &cancel,
        )
        .unwrap();
        if !cfg!(debug_assertions) {
            let outcome = plan
                .remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
                .unwrap();
            assert!(
                outcome.outcomes[0].verified,
                "{}",
                outcome.outcomes[0].result
            );
            assert!(!root.join("approved").exists());
        }
        assert_eq!(fs::read(root.join("sibling.txt")).unwrap(), b"preserve");
    }

    #[test]
    #[ignore = "creates and deletes 24,002 disposable files"]
    fn checked_basket_can_remove_a_large_scanned_folder() {
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().canonicalize().unwrap();
        let photos = parent.join("Photos");
        fs::create_dir(&photos).unwrap();
        fs::write(parent.join("keep.txt"), b"keep").unwrap();
        for n in 0..24_002 {
            File::create(photos.join(n.to_string())).unwrap();
        }
        let (scan, id) = scanned(&photos, "");
        let bookmark = Target::bookmark(
            photos.clone(),
            scan.index.get(id).a.allocated,
            true,
            "Selected in Explore".into(),
        );
        let cancel = AtomicBool::new(false);
        let batch = FinderBatch::review_checked_basket(
            &scan,
            vec![bookmark],
            &scan.settings,
            &[],
            Method::Permanent,
            &cancel,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(batch.items[0].entries.len(), 24_003);
        if !cfg!(debug_assertions) {
            let result = batch
                .remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
                .unwrap();
            assert!(result.outcomes[0].verified, "{}", result.outcomes[0].result);
            assert!(!photos.exists());
        }
        assert_eq!(fs::read(parent.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn checked_model_store_from_a_saved_scan() {
        // Start a child with its own HOME so the real Ollama store is never touched.
        let fixture = if let Some(volume) = std::env::var_os("OPEN_GDU_TRASH_TEST_VOLUME") {
            let volume = PathBuf::from(volume);
            assert_eq!(
                fs::read(volume.join(".open-gdu-test-volume")).unwrap(),
                b"disposable APFS fixture\n"
            );
            assert_ne!(
                fs::metadata(&volume).unwrap().dev(),
                fs::metadata("/").unwrap().dev()
            );
            tempfile::tempdir_in(volume).unwrap()
        } else {
            tempfile::tempdir().unwrap()
        };
        let dir = fixture.path().canonicalize().unwrap();
        let home = dir.join("fixture-home");
        fs::create_dir(&home).unwrap();
        let state = dir.join("app-data");
        fs::create_dir(&state).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "operations::local::tests::model_store_fixture_child",
                "--nocapture",
            ])
            .env("HOME", &home)
            .env("OPEN_GDU_DATA", &state)
            .env("OPEN_GDU_MODEL_TEST_HOME", &home)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn model_store_fixture_child() {
        let Some(home) = std::env::var_os("OPEN_GDU_MODEL_TEST_HOME").map(PathBuf::from) else {
            return;
        };
        assert_eq!(home.file_name().unwrap(), "fixture-home");
        assert_eq!(dirs::home_dir().as_deref(), Some(home.as_path()));
        let store = home.join(".ollama");
        fs::create_dir(&store).unwrap();
        let folder = store.join("models/blobs");
        fs::create_dir_all(&folder).unwrap();
        let inside = folder.join("sha256-123");
        let file = store.join("models/selected.gguf");
        let keep = store.join("models/keep.gguf");
        let key = store.join("id_ed25519");
        for path in [&inside, &file, &keep, &key] {
            fs::write(path, b"synthetic data").unwrap();
        }
        let package = home.join("project/node_modules/package");
        fs::create_dir_all(package.join(".ssh")).unwrap();
        let package_file = package.join("data.txt");
        fs::write(&package_file, b"fixture dependency").unwrap();
        fs::write(package.join(".ssh/keep"), b"protected fixture").unwrap();
        let app = home.join("Applications/Paint.app");
        let assets = app.join("Contents/Frameworks/Paint.framework/Versions/A");
        fs::create_dir_all(&assets).unwrap();
        fs::write(assets.join("Paint"), b"synthetic unsigned bundle").unwrap();
        std::os::unix::fs::symlink("A", assets.parent().unwrap().join("Current")).unwrap();
        let data = home.join("Library/Application Support/Editor/workspace");
        fs::create_dir_all(data.join(".git")).unwrap();
        let protected_photo = data.join("image.jpg");
        fs::write(&protected_photo, b"protected application data").unwrap();
        let pictures = home.join("Pictures");
        fs::create_dir(&pictures).unwrap();
        let photo = pictures.join("image.jpg");
        fs::write(&photo, b"synthetic image").unwrap();
        let alias = home.join("other-image.jpg");
        fs::hard_link(&photo, &alias).unwrap();
        let outside = home.join("keep-image.jpg");
        fs::hard_link(&photo, &outside).unwrap();
        let shortcut = home.join("shortcut");
        std::os::unix::fs::symlink(&outside, &shortcut).unwrap();
        std::os::unix::fs::symlink(&outside, data.join("linked-image")).unwrap();
        std::os::unix::fs::symlink("missing-file", data.join("dangling")).unwrap();
        let disk_image = home.join("Downloads/sample.dmg");
        fs::create_dir(disk_image.parent().unwrap()).unwrap();
        fs::write(&disk_image, b"synthetic disk image").unwrap();
        let synced = home.join("Library/CloudStorage/Fixture/note.txt");
        fs::create_dir_all(synced.parent().unwrap()).unwrap();
        fs::write(&synced, b"synthetic local file").unwrap();
        let cancel = AtomicBool::new(false);
        let (live, _) = scanned(&home, ".ollama/models/blobs");
        crate::gdu::last_scan::save(&live, &cancel).unwrap();
        let scan = crate::gdu::last_scan::restore(&cancel).unwrap();
        let method = if std::env::var_os("OPEN_GDU_TRASH_TEST_VOLUME").is_some()
            && std::env::var_os("OPEN_GDU_FIXTURE_PERMANENT").is_none()
        {
            Method::Trash
        } else {
            Method::Permanent
        };
        let review_path = |path: &Path| {
            FinderReview::prepare(
                &scan,
                scan.index.find(path).unwrap(),
                &scan.settings,
                None,
                &cancel,
            )
        };
        assert!(review_path(&package_file).is_err());
        assert!(review_path(&package).is_err());
        let selected = [&file, &shortcut, &alias, &disk_image];
        let blocked = [
            &folder,
            &app,
            &data,
            &synced,
            &key,
            &package_file,
            &protected_photo,
        ];
        let bookmarks: Vec<_> = selected
            .iter()
            .copied()
            .chain(blocked)
            .map(|p| {
                let node = scan.index.get(scan.index.find(p).unwrap());
                Target::bookmark(
                    p.clone(),
                    node.a.allocated,
                    node.folder,
                    "Selected in Developer & AI".into(),
                )
            })
            .collect();
        let prepare = |settings: &Settings| {
            FinderBatch::review_checked_basket(
                &scan,
                bookmarks.to_vec(),
                settings,
                &[],
                method,
                &cancel,
                |_, _| Ok(()),
            )
            .unwrap()
        };
        let baseline = scan.settings.clone();
        let mut settings = baseline.clone();
        settings.protected.push(file.clone());
        let with_protection = prepare(&settings);
        assert_eq!(
            with_protection.items.len(),
            selected.len() - 1,
            "{:?}",
            with_protection.skipped
        );
        let plan = prepare(&baseline);
        assert_eq!(plan.items.len(), selected.len(), "{:?}", plan.skipped);
        assert_eq!(plan.skipped.len(), blocked.len());
        assert!(
            blocked
                .iter()
                .all(|path| plan.skipped.iter().any(|(skipped, _)| skipped == *path))
        );
        if !cfg!(debug_assertions) {
            let result = plan
                .remove_here(&scan, &baseline, &[], None, &cancel, "DELETE")
                .unwrap();
            assert!(
                result.outcomes.iter().all(|o| o.verified),
                "{:?}",
                result
                    .outcomes
                    .iter()
                    .map(|o| &o.result)
                    .collect::<Vec<_>>()
            );
            assert!(selected.iter().all(|p| p.symlink_metadata().is_err()));
            assert_eq!(fs::read(&outside).unwrap(), b"synthetic image");
        }
        assert!(keep.is_file() && blocked.iter().all(|path| path.exists()));
        assert_eq!(fs::read(&inside).unwrap(), b"synthetic data");
    }

    #[test]
    fn a_file_opened_after_review_is_retained_and_the_rest_of_the_batch_continues() {
        use std::{
            io::Read,
            process::{Command, Stdio},
        };
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let held = root.join("held.txt");
        let other = root.join("other.txt");
        fs::write(&held, b"held data").unwrap();
        fs::write(&other, b"reviewed data").unwrap();
        let (scan, _) = scanned(&root, "held.txt");
        let cancel = AtomicBool::new(false);
        let bookmark = |path: &PathBuf| Target::bookmark(path.clone(), 0, false, "Fixture".into());
        let review = FinderBatch::review_checked_basket(
            &scan,
            vec![bookmark(&held), bookmark(&other)],
            &scan.settings,
            &[],
            Method::Permanent,
            &cancel,
            |_, _| Ok(()),
        )
        .unwrap();
        let mut reader = Command::new("/bin/sh")
            .args([
                "-c",
                "exec 3<\"$1\"; printf x; exec /bin/sleep 15",
                "fixture",
            ])
            .arg(&held)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        reader
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        let result = if cfg!(debug_assertions) {
            review.check_active(&cancel).map(|_| None)
        } else {
            review
                .remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
                .map(Some)
        };
        let _ = reader.kill();
        let _ = reader.wait();
        if cfg!(debug_assertions) {
            assert!(
                result
                    .err()
                    .expect("active file blocked")
                    .to_string()
                    .contains("in use")
            );
            return;
        }
        let outcomes = result.unwrap().unwrap().outcomes;
        assert!(outcomes.iter().any(|outcome| outcome.path == held
            && !outcome.verified
            && outcome.result.contains("in use")));
        assert!(
            outcomes
                .iter()
                .any(|outcome| outcome.path == other && outcome.verified)
        );
        assert_eq!(fs::read(held).unwrap(), b"held data");
        assert!(!other.exists());
    }

    #[test]
    #[ignore = "requires a separate disposable APFS volume and a write-restricted sandbox"]
    fn native_trash_moves_a_reviewed_disposable_folder() {
        let volume = PathBuf::from(std::env::var_os("OPEN_GDU_TRASH_TEST_VOLUME").unwrap());
        assert_eq!(
            volume.file_name().and_then(|p| p.to_str()),
            Some("native-trash-volume")
        );
        assert_eq!(
            fs::read(volume.join(".open-gdu-test-volume")).unwrap(),
            b"disposable APFS fixture\n"
        );
        assert_ne!(
            fs::metadata(&volume).unwrap().dev(),
            fs::metadata("/").unwrap().dev()
        );
        let root = tempfile::tempdir_in(&volume).unwrap();
        let root = root.path().canonicalize().unwrap();
        let target = cargo_build_fixture(&root);
        let (scan, id) = scanned(&root, "target");
        let cancel = AtomicBool::new(false);
        crate::gdu::last_scan::save(&scan, &cancel).unwrap();
        let scan = crate::gdu::last_scan::restore(&cancel).unwrap();
        assert!(scan.restored && !scan.no_delete);
        let plan = FinderBatch::prepare(
            &scan,
            &[id],
            id,
            &scan.settings,
            &[],
            Method::Trash,
            &cancel,
        )
        .unwrap();
        let outcome = plan
            .remove_here(&scan, &scan.settings, &[], None, &cancel, "")
            .unwrap();
        if std::env::var_os("OPEN_GDU_EXPECT_TRASH_DENIED").is_some() {
            assert!(!outcome.outcomes[0].verified);
            assert!(outcome.outcomes[0].result.contains("restored"));
            assert_eq!(
                fs::read(target.join("debug/sample")).unwrap(),
                b"synthetic build output"
            );
            return;
        }
        assert!(
            outcome.outcomes[0].verified,
            "{}",
            outcome.outcomes[0].result
        );
        assert!(!target.exists());
        assert!(root.join("Cargo.toml").exists());
    }
}
