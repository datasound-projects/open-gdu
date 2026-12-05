//! Classification and live macOS boundaries shared by every removal route.
use super::*;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    os::{macos::fs::MetadataExt, unix::ffi::OsStrExt},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SafetyClass {
    Regenerable,
    UserManaged,
    DependencySensitive,
    ApplicationCritical,
    SystemCritical,
    Unknown,
}

impl SafetyClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Regenerable => "Regenerable",
            Self::UserManaged => "User-managed",
            Self::DependencySensitive => "Dependency-sensitive",
            Self::ApplicationCritical => "Application-critical",
            Self::SystemCritical => "System-critical",
            Self::Unknown => "Unknown",
        }
    }

    pub(crate) fn check(self) -> Result<()> {
        match self {
            Self::Regenerable | Self::UserManaged => Ok(()),
            Self::DependencySensitive => anyhow::bail!(
                "Dependencies or shared runtime data could not be verified for removal. Use the owning application or package manager."
            ),
            Self::ApplicationCritical => anyhow::bail!(
                "Protected application data, credentials, configuration, backup or synced location"
            ),
            Self::SystemCritical => anyhow::bail!("Protected macOS system or recovery location"),
            Self::Unknown => anyhow::bail!(
                "The purpose or ownership of this item could not be verified for removal"
            ),
        }
    }
}

pub(super) fn check_flags(meta: &fs::Metadata) -> Result<()> {
    // Darwin sys/stat.h. These system flags apply to the entry being removed.
    const SYSTEM_PROTECTED: u32 = 0x0008_0000 | 0x0010_0000;
    ensure!(
        meta.st_flags() & SYSTEM_PROTECTED == 0,
        "macOS protects this filesystem entry"
    );
    Ok(())
}

fn normalized(path: &Path) -> PathBuf {
    PathBuf::from(
        platform::volume_alias(path)
            .to_string_lossy()
            .to_ascii_lowercase(),
    )
}

pub(super) fn system_location(path: &Path) -> bool {
    let normalized = normalized(path);
    let path = normalized.as_path();
    if let Ok(relative) = path.strip_prefix("/volumes") {
        let mut parts = relative.components();
        if parts.next().is_none_or(|name| {
            matches!(
                name.as_os_str().to_str(),
                Some("preboot" | "recovery" | "update")
            )
        }) || parts.as_path().as_os_str().is_empty()
        {
            return true;
        }
        // External startup disks have system directories at their own root.
        return protected_root_relative(parts.as_path());
    }
    if path == Path::new("/") {
        return true;
    }
    protected_root_relative(path.strip_prefix("/").unwrap_or(path))
}

fn protected_library_member(path: &Path) -> bool {
    !["caches", "logs", "developer/xcode/deriveddata"]
        .iter()
        .any(|cache| path.starts_with(cache))
}

fn protected_user_library(path: &Path) -> bool {
    if !path.iter().any(|name| name == "library") {
        return false;
    }
    let root = path
        .strip_prefix("/volumes")
        .ok()
        .and_then(|volume| {
            let mut parts = volume.components();
            parts.next()?;
            Some(parts.as_path())
        })
        .unwrap_or_else(|| path.strip_prefix("/").unwrap_or(path));
    if let Ok(users) = root.strip_prefix("users") {
        let mut parts = users.components();
        if parts.next().is_some()
            && let Ok(member) = parts.as_path().strip_prefix("library")
        {
            return protected_library_member(member);
        }
    }
    dirs::home_dir().is_some_and(|home| {
        path.strip_prefix(normalized(&home).join("library"))
            .is_ok_and(protected_library_member)
    })
}

/// Hard boundaries are independent of scan labels, user rules and the page that queued a path.
pub(super) fn path_class(path: &Path, bundle_member: bool) -> Option<SafetyClass> {
    use SafetyClass::*;
    if system_location(path) {
        return Some(SystemCritical);
    }
    let normalized = normalized(path);
    let parts = || normalized.iter().filter_map(|part| part.to_str());
    if platform::cloud_location(path)
        || protected_user_library(&normalized)
        || parts().any(|name| {
            matches!(
                name,
                ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".azure"
                    | ".config"
                    | ".git"
                    | ".svn"
                    | ".codex"
                    | ".claude"
                    | ".gitconfig"
                    | ".gitmodules"
                    | ".netrc"
                    | ".npmrc"
                    | ".pypirc"
                    | ".bashrc"
                    | ".bash_profile"
                    | ".zshrc"
                    | ".zprofile"
                    | ".zshenv"
                    | ".env"
                    | "credentials"
                    | "secrets"
                    | "id_rsa"
                    | "id_dsa"
                    | "id_ecdsa"
                    | "id_ed25519"
                    | "keychains"
                    | "application support"
                    | "preferences"
                    | "containers"
                    | "group containers"
                    | "saved application state"
                    | "launchagents"
                    | "launchdaemons"
                    | "privilegedhelpertools"
                    | "backups.backupdb"
                    | "mobilebackup"
            ) || name.starts_with(".env.")
                || Path::new(name)
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        matches!(
                            ext,
                            "pem"
                                | "key"
                                | "cer"
                                | "crt"
                                | "der"
                                | "p12"
                                | "pfx"
                                | "jks"
                                | "kdbx"
                                | "keychain"
                                | "keychain-db"
                                | "mobileprovision"
                                | "db"
                                | "sqlite"
                                | "sqlite3"
                                | "db-wal"
                                | "db-shm"
                                | "sqlite-wal"
                                | "sqlite-shm"
                                | "sqlite3-wal"
                                | "sqlite3-shm"
                        )
                    })
                || (!bundle_member && name.ends_with(".app"))
        })
    {
        return Some(ApplicationCritical);
    }
    let managed_models =
        parts().any(|name| matches!(name, ".ollama" | ".lmstudio" | ".cache-lm-studio"));
    let model_file = managed_models && platform::selected_data_kind(path) == Some("Model data");
    if parts().any(|name| {
        matches!(
            name,
            "node_modules"
                | "vendor"
                | ".venv"
                | "venv"
                | "virtualenv"
                | "site-packages"
                | ".m2"
                | ".gradle"
                | ".rustup"
                | ".nvm"
                | ".sdkman"
                | ".conda"
                | "conda-meta"
                | "homebrew"
                | ".docker"
                | ".podman"
                | ".colima"
                | ".orbstack"
                | ".lima"
                | ".minikube"
                | ".kind"
                | ".kube"
                | "docker"
                | "virtual machines"
                | "toolchains"
                | "sdks"
                | "huggingface"
                | "modelscope"
        ) || (!bundle_member && name == "frameworks")
            || (managed_models && matches!(name, "blobs" | "manifests"))
            || Path::new(name)
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    matches!(
                        ext,
                        "sparsebundle"
                            | "sparseimage"
                            | "qcow2"
                            | "vmdk"
                            | "vhd"
                            | "vhdx"
                            | "vmwarevm"
                    )
                })
    }) || (managed_models && !model_file)
        || normalized.starts_with("/usr/local")
        || normalized.starts_with("/opt")
    {
        return Some(DependencySensitive);
    }
    None
}

pub(super) fn file_class(index: &Index, id: Id, path: &Path) -> SafetyClass {
    use SafetyClass::*;
    let node = index.get(id);
    if let Some(class) = path_class(path, false) {
        return class;
    }
    if node.category == 1 {
        return SystemCritical;
    }
    if matches!(node.category, 0 | 18 | 24 | 25) {
        return ApplicationCritical;
    }
    if matches!(node.category, 10 | 12 | 16 | 26) {
        return DependencySensitive;
    }
    if node.unsafe_name || node.a.read_error || path.to_str().is_none() {
        return Unknown;
    }
    let matched = node.cleanup.and_then(|m| index.matches.get(m as usize));
    if matched.is_some_and(|m| {
        m.confidence == "safe"
            && matches!(
                m.category.as_str(),
                "build-artifact" | "package-cache" | "app-cache"
            )
    }) {
        return Regenerable;
    }
    let path = normalized(path);
    // Unknown file types can still be attributed to an explicit user collection.
    // Directory eligibility is provisional until every live descendant is checked.
    if node.folder
        || matches!(node.category, 2..=9 | 13 | 27 | 30)
        || path.starts_with("/private/tmp")
        || path.starts_with("/tmp")
        || path.iter().any(|part| {
            matches!(
                part.to_str(),
                Some(
                    "downloads"
                        | "desktop"
                        | "documents"
                        | "pictures"
                        | "movies"
                        | "music"
                        | "datasets"
                        | "models"
                )
            )
        })
        || path.starts_with("/private/var/folders")
    {
        return UserManaged;
    }
    Unknown
}

pub(super) fn disk_image(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        ["dmg", "iso", "img", "cdr"]
            .iter()
            .any(|name| ext.eq_ignore_ascii_case(name))
    })
}

pub(super) struct ActiveFiles {
    paths: BTreeSet<PathBuf>,
    identities: HashSet<(u64, u64)>,
    managed_mounts: Vec<PathBuf>,
}

impl ActiveFiles {
    /// A bounded, local snapshot. Caller-owned regular files and application data
    /// are checked without elevating privileges or reading process arguments.
    pub(super) fn capture(cancel: &AtomicBool) -> Result<Self> {
        let account = unsafe { libc::geteuid() }.to_string();
        // The account-wide snapshot can outlast the small read-only security probes
        // during heavy filesystem activity. Incomplete results still block removal.
        let output = crate::security::macos::run_with_timeout(
            "/usr/sbin/lsof",
            &["-nP", "-a", "-u", &account, "-F0pDin"],
            cancel,
            std::time::Duration::from_secs(12),
        )
        .context("Could not check whether these paths are open. Close files or disk-intensive apps, then validate again")?;
        ensure!(
            output.status.success() && output.stderr.is_empty(),
            "macOS did not provide a complete open-file check"
        );
        let (paths, identities) = open_files(&output.stdout, std::process::id());
        let mut active = Self {
            paths,
            identities,
            managed_mounts: Vec::new(),
        };
        let output = crate::security::macos::run("/usr/bin/hdiutil", &["info", "-plist"], cancel)
            .context("Could not verify which disk images are mounted")?;
        ensure!(
            output.status.success() && output.stderr.is_empty(),
            "macOS could not verify mounted disk images"
        );
        let plist = plist::Value::from_reader(std::io::Cursor::new(output.stdout))?;
        active.add_mounted_images(&plist)?;
        Ok(active)
    }

    fn add_mounted_images(&mut self, plist: &plist::Value) -> Result<()> {
        let images = plist
            .as_dictionary()
            .and_then(|d| d.get("images"))
            .and_then(plist::Value::as_array)
            .context("Missing mounted disk image information")?;
        for image in images {
            let image = image
                .as_dictionary()
                .context("Invalid mounted disk image information")?;
            let path = image
                .get("image-path")
                .and_then(plist::Value::as_string)
                .context("A mounted disk image has no verified path")?;
            let path = Path::new(path);
            if !path.is_absolute() {
                continue; // RAM and network images do not have a local backing file.
            }
            self.paths.insert(normalized(path));
            if let Ok((_, meta)) = platform::open_metadata(path) {
                let id = platform::live_fingerprint(&meta).identity;
                self.identities.insert((id.volume, id.inode));
            }
            if path
                .parent()
                .and_then(|parent| path_class(parent, false))
                .is_some()
            {
                let entities = image
                    .get("system-entities")
                    .and_then(plist::Value::as_array)
                    .context("Could not verify the mount of an application data image")?;
                for entity in entities {
                    if let Some(mount) = entity
                        .as_dictionary()
                        .and_then(|d| d.get("mount-point"))
                        .and_then(plist::Value::as_string)
                    {
                        self.managed_mounts.push(normalized(Path::new(mount)));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn check(&self, path: &Path, fingerprint: &Fingerprint) -> Result<()> {
        let name = normalized(path);
        let id = &fingerprint.identity;
        ensure!(
            !self
                .managed_mounts
                .iter()
                .any(|mount| name.starts_with(mount) || mount.starts_with(&name)),
            "This path overlaps a mounted application data volume. Use the owning application to manage it."
        );
        ensure!(
            !self.identities.contains(&(id.volume, id.inode))
                && !self
                    .paths
                    .range(name.clone()..)
                    .next()
                    .is_some_and(|active| active.starts_with(&name)),
            "The selected path or one of its contents is in use. Close the file, quit the owning app or eject the disk image, then review it again."
        );
        Ok(())
    }
}

fn open_files(output: &[u8], our_pid: u32) -> (BTreeSet<PathBuf>, HashSet<(u64, u64)>) {
    let mut paths = BTreeSet::new();
    let mut identities = HashSet::new();
    let mut ours = false;
    for record in output.split_inclusive(|&byte| byte == b'\n') {
        let mut device = None;
        let mut inode = None;
        for field in record.split(|&byte| byte == 0) {
            match field.split_first() {
                Some((b'p', pid)) => {
                    ours =
                        std::str::from_utf8(pid).ok().and_then(|p| p.parse().ok()) == Some(our_pid)
                }
                Some((b'D', device_id)) if !ours => {
                    device = device_id
                        .strip_prefix(b"0x")
                        .and_then(|d| std::str::from_utf8(d).ok())
                        .and_then(|hex| u64::from_str_radix(hex, 16).ok());
                }
                Some((b'i', number)) if !ours => {
                    inode = std::str::from_utf8(number)
                        .ok()
                        .and_then(|i| i.parse().ok())
                }
                Some((b'n', path)) if !ours && path.starts_with(b"/") => {
                    paths.insert(normalized(Path::new(OsStr::from_bytes(path))));
                }
                _ => {}
            }
        }
        if let (Some(device), Some(inode)) = (device, inode) {
            identities.insert((device, inode));
        }
    }
    (paths, identities)
}

fn protected_root_relative(path: &Path) -> bool {
    let exact = [
        "users",
        "applications",
        "volumes",
        "private",
        "private/tmp",
        "opt",
        "usr/local",
    ];
    if exact.iter().any(|entry| path == Path::new(entry)) {
        return true;
    }
    if path.starts_with("private/var") {
        // macOS places disposable per-user temporary directories under this tree.
        let user_temp = path
            .strip_prefix("private/var/folders")
            .ok()
            .is_some_and(|p| {
                let mut parts = p.iter();
                parts.nth(2).is_some_and(|p| p == "t") && parts.next().is_some()
            });
        if !user_temp {
            return true;
        }
    }
    if path.starts_with("usr") && !path.starts_with("usr/local") {
        return true;
    }
    if [
        "system",
        "library",
        "bin",
        "sbin",
        "dev",
        "cores",
        "private/etc",
        "private/boot",
        "private/tftpboot",
        "etc",
        "var",
        ".vol",
        ".spotlight-v100",
        ".fseventsd",
        ".documentrevisions-v100",
        ".timemachine",
        "boot",
        "network",
        "applications/safari.app",
    ]
    .iter()
    .any(|p| path.starts_with(p))
    {
        return true;
    }
    if path.starts_with("users") && path.components().count() == 2 {
        return true;
    }
    path.iter().any(|name| {
        name == ".trashes"
            || name == ".trash"
            || name == "backups.backupdb"
            || Path::new(name).extension().is_some_and(|ext| {
                matches!(ext.to_str(), Some("kext" | "dext" | "systemextension"))
            })
    })
}

pub(super) fn check_active_locations(path: &Path) -> Result<()> {
    let data = crate::history::data_dir()?;
    let overlaps = |location: &Path| {
        if path.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            platform::location_contains(location, path)
        } else {
            platform::protection_contains(path, location)
                || platform::protection_contains(location, path)
        }
    };
    ensure!(
        !overlaps(&data),
        "This selection overlaps Open-GDU’s active data folder"
    );
    if let Some(home) = dirs::home_dir() {
        ensure!(
            !platform::location_contains(path, &home),
            "The home folder itself is protected"
        );
        for name in ["Keychains", "LaunchAgents"] {
            ensure!(
                !overlaps(&home.join("Library").join(name)),
                "This selection overlaps a macOS keychain or login service"
            );
        }
    }
    let in_use = objc2::rc::autoreleasepool(|_| {
        objc2_app_kit::NSWorkspace::sharedWorkspace()
            .runningApplications()
            .iter()
            .filter_map(|app| app.bundleURL()?.path())
            .any(|bundle| platform::roots_overlap(path, Path::new(&bundle.to_string())))
    });
    ensure!(
        !in_use,
        "Quit the application using this bundle before removing it"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn macos_cleanup_boundaries_apply_to_paths_and_data_volume_aliases() {
        for path in [
            "/",
            "/Library",
            "/Applications",
            "/System/Library/a.png",
            "/dev/disk1",
            "/System/Volumes/Data/private/var/db/fixture",
            "/Volumes/Mac/System/Library/A",
            "/Volumes/backup/Backups.backupdb/example",
            "/Volumes/Work",
            "/Users/someone",
            "/Users/someone/project/X.dext/Contents/X",
            "/Users/someone/.Trash/already-removed",
        ] {
            assert!(system_location(Path::new(path)), "{path}");
        }
        for path in [
            "/Applications/Example.app/Contents/MacOS/Example",
            "/Users/someone/Downloads/Backups/work.zip",
            "/Users/someone/Library/Application Support/Test",
            "/Users/someone/src/.git/HEAD",
            "/Volumes/Work/Photos/image.heic",
            "/opt/homebrew/some-user-file",
            "/System/Volumes/Data/Users/someone/project/vendor/data",
            "/private/tmp/qa/project",
        ] {
            assert!(!system_location(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn hard_boundaries_override_user_folders_and_bundle_scope() {
        use SafetyClass::*;
        for path in [
            "/Users/example/Downloads/identity.P12",
            "/Users/example/Downloads/credentials/data.txt",
            "/Users/example/Documents/.env.production",
            "/Users/example/Project/.git/HEAD",
            "/Users/example/Library/Application Support/Editor/state.json",
            "/Users/example/Library/CloudStorage/Notes/note.txt",
            "/Users/example/Library/Trial/Treatments/fixture/model.mlmodel",
            "/System/Volumes/Data/Users/example/Library/Trial/model.mlmodel",
            "/Volumes/External/Users/example/Library/Trial/model.mlmodel",
            "/Users/example/Library/Developer/CoreSimulator/device.plist",
            "/Users/example/Library",
            "/Volumes/Work/Downloads/editor.sqlite3-wal",
        ] {
            assert_eq!(
                path_class(Path::new(path), false),
                Some(ApplicationCritical),
                "{path}"
            );
        }
        for path in [
            "/Users/example/Library/Caches/Example/file",
            "/Users/example/Library/Logs/Example/file.log",
            "/Users/example/Library/Developer/Xcode/DerivedData/Example/object.o",
            "/Users/example/Documents/Library/ReadingList/book.pdf",
        ] {
            assert_eq!(path_class(Path::new(path), false), None, "{path}");
        }
        for path in [
            "/Users/example/Downloads/node_modules/module.js",
            "/Users/example/Downloads/local.vmdk",
            "/Users/example/.ollama/models/blobs/sha256-example",
            "/Users/example/Downloads/Frameworks/shared.dylib",
        ] {
            assert_eq!(
                path_class(Path::new(path), false),
                Some(DependencySensitive),
                "{path}"
            );
        }
        assert_eq!(
            path_class(
                Path::new("/Applications/Example.app/Contents/Frameworks/Example"),
                false
            ),
            Some(ApplicationCritical)
        );
        assert_eq!(
            path_class(
                Path::new("/Applications/Example.app/Contents/Frameworks/Example"),
                true
            ),
            None
        );
        assert_eq!(
            path_class(
                Path::new("/Applications/Example.app/Contents/Resources/key.pem"),
                true
            ),
            Some(ApplicationCritical)
        );
    }

    #[test]
    fn open_handles_match_identity_and_nested_entries_but_not_siblings() {
        let output = b"p111\0\nf13\0D0x12\0i22\0n/private/tmp/fixture-other/child\0\nf14\0D0x12\0i23\0n/private/tmp/fixture/child\0\np222\0\nf7\0D0x12\0i99\0n/private/tmp/our-only-handle\0\n";
        let (paths, ids) = open_files(output, 222);
        let active = ActiveFiles {
            paths,
            identities: ids,
            managed_mounts: Vec::new(),
        };
        let fp = |inode| Fingerprint {
            identity: Identity {
                volume: 0x12,
                inode,
            },
            len: 0,
            links: 1,
            modified: None,
            changed: None,
        };
        assert!(
            active
                .check(Path::new("/private/tmp/fixture"), &fp(44))
                .is_err()
        );
        assert!(
            active
                .check(Path::new("/private/tmp/hard-link-alias"), &fp(23))
                .is_err()
        );
        assert!(
            active
                .check(Path::new("/private/tmp/our-only-handle"), &fp(99))
                .is_ok()
        );
        assert!(
            active
                .check(Path::new("/private/tmp/fixture-o"), &fp(45))
                .is_ok()
        );
    }

    #[test]
    fn mounted_image_blocks_its_backing_file_and_managed_volumes() {
        let listing = plist::Value::from_reader_xml(std::io::Cursor::new(br#"<plist version="1.0"><dict>
            <key>images</key><array><dict>
            <key>image-path</key><string>/Users/example/Library/Application Support/VM/guest.dmg</string>
            <key>system-entities</key><array><dict><key>mount-point</key><string>/Volumes/Guest</string></dict></array>
            </dict></array></dict></plist>"#)).unwrap();
        let mut active = ActiveFiles {
            paths: Default::default(),
            identities: Default::default(),
            managed_mounts: Vec::new(),
        };
        active.add_mounted_images(&listing).unwrap();
        let fp = Fingerprint {
            identity: Identity {
                volume: 1,
                inode: 1,
            },
            len: 0,
            links: 1,
            modified: None,
            changed: None,
        };
        assert!(
            active
                .check(Path::new("/Volumes/Guest/project/file.txt"), &fp)
                .is_err()
        );
        assert!(
            active
                .check(
                    Path::new("/Users/example/Library/Application Support/VM/guest.dmg"),
                    &fp
                )
                .is_err()
        );
        assert!(
            active
                .check(Path::new("/Volumes/Guest-copy/project/file.txt"), &fp)
                .is_ok()
        );
    }
}
