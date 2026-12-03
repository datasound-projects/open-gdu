use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    path::{Path, PathBuf},
    time::SystemTime,
};

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Identity {
    pub volume: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Fingerprint {
    pub identity: Identity,
    pub links: u64,
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub changed: Option<(i64, i64)>,
}

#[cfg(unix)]
fn fingerprint(meta: &Metadata) -> Fingerprint {
    use std::os::unix::fs::MetadataExt;
    Fingerprint {
        identity: Identity {
            volume: meta.dev(),
            inode: meta.ino(),
        },
        links: meta.nlink(),
        len: meta.len(),
        modified: meta.modified().ok(),
        changed: Some((meta.ctime(), meta.ctime_nsec())),
    }
}

#[cfg(windows)]
fn fingerprint(file: &File, meta: &Metadata) -> Result<Fingerprint> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let inode = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    ensure!(inode != 0, "Stable file identity is unavailable");
    Ok(Fingerprint {
        identity: Identity {
            volume: info.dwVolumeSerialNumber.into(),
            inode,
        },
        links: info.nNumberOfLinks.into(),
        len: meta.len(),
        modified: meta.modified().ok(),
        changed: None,
    })
}

#[cfg(windows)]
pub fn normalize_path(path: PathBuf) -> PathBuf {
    // Normalize Win32's verbatim drive prefix for comparison with GDU.
    if let Some(s) = path.to_str() {
        if let Some(s) = s.strip_prefix(r"\\?\") {
            if s.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(s);
            }
        }
    }
    path
}

#[cfg(not(windows))]
pub fn normalize_path(path: PathBuf) -> PathBuf {
    path
}

pub fn canonical(path: &Path) -> Result<PathBuf> {
    Ok(normalize_path(fs::canonicalize(path)?))
}

pub fn reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Reparse point, offline, recall on open, or recall on data access.
        meta.file_attributes() & (0x400 | 0x1000 | 0x40000 | 0x400000) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn beneath(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut path = path.components();
        prefix.components().all(|part| {
            path.next().is_some_and(|p| {
                p.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&part.as_os_str().to_string_lossy())
            })
        })
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

pub fn check_chain(path: &Path) -> Result<Metadata> {
    ensure!(path.is_absolute(), "Expected an absolute path");
    let mut components = PathBuf::new();
    for part in path.components() {
        use std::path::Component;
        match part {
            Component::Prefix(_) | Component::RootDir => {
                components.push(part);
            }
            Component::Normal(_) => {
                components.push(part);
                let meta = fs::symlink_metadata(&components)
                    .with_context(|| format!("Checking {}", components.display()))?;
                ensure!(
                    !reparse(&meta),
                    "Link, reparse point or offline path: {}",
                    components.display()
                );
                #[cfg(target_os = "macos")]
                {
                    use std::os::macos::fs::MetadataExt;
                    ensure!(
                        meta.st_flags() & 0x4000_0000 == 0,
                        "Dataless cloud item: {}",
                        components.display()
                    );
                }
            }
            _ => anyhow::bail!("Relative path segment is unsupported"),
        }
    }
    ensure!(canonical(path)? == path, "The resolved path has changed");
    Ok(fs::symlink_metadata(path)?)
}

pub fn capture(path: &Path) -> Result<Fingerprint> {
    let meta = check_chain(path)?;
    ensure!(
        meta.is_file(),
        "Only regular files can be changed or inspected"
    );
    #[cfg(unix)]
    {
        Ok(fingerprint(&meta))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .access_mode(0)
            .custom_flags(0x0020_0000)
            .open(path)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file() && !reparse(&meta), "File changed");
        fingerprint(&file, &meta)
    }
}

#[cfg(unix)]
pub fn capture_directory(path: &Path) -> Result<Fingerprint> {
    let meta = check_chain(path)?;
    ensure!(meta.is_dir(), "The selected path is no longer a folder");
    Ok(fingerprint(&meta))
}

pub fn current(file: &File) -> Result<Fingerprint> {
    let meta = file.metadata()?;
    ensure!(meta.is_file() && !reparse(&meta), "File changed");
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        ensure!(
            meta.st_flags() & 0x4000_0000 == 0,
            "File became a dataless cloud item"
        );
    }
    #[cfg(unix)]
    {
        Ok(fingerprint(&meta))
    }
    #[cfg(windows)]
    {
        fingerprint(file, &meta)
    }
}

pub fn open_checked(path: &Path, expected: &Fingerprint) -> Result<File> {
    ensure!(
        &capture(path)? == expected,
        "File changed since verification"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        let no_follow = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        let no_follow = libc::O_NOFOLLOW;
        options.custom_flags(no_follow | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    ensure!(&current(&file)? == expected, "File changed while opening");
    Ok(file)
}

pub fn cloud_location(path: &Path) -> bool {
    path.iter().any(|part| {
        let part = part.to_string_lossy().to_ascii_lowercase();
        matches!(
            part.as_str(),
            "cloudstorage" | "mobile documents" | "dropbox"
        ) || part.starts_with("onedrive")
            || part.ends_with(".icloud")
    })
}

/// Query the filesystem holding the opened object, even if its path has since changed.
#[cfg(target_os = "macos")]
pub(crate) fn filesystem(file: &File) -> std::io::Result<libc::statfs> {
    use std::{mem::MaybeUninit, os::fd::AsRawFd};
    let mut stat = MaybeUninit::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(target_os = "macos")]
pub fn open_metadata(path: &Path) -> Result<(File, Metadata)> {
    use std::os::{macos::fs::MetadataExt, unix::fs::OpenOptionsExt};
    ensure!(path.is_absolute(), "Expected an absolute path");
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_EVTONLY | libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Checking {}", path.display()))?;
    let meta = handle.metadata()?;
    ensure!(
        meta.is_file() || meta.is_dir(),
        "Unsupported filesystem item"
    );
    ensure!(
        meta.st_flags() & 0x4000_0000 == 0,
        "Dataless cloud item: {}",
        path.display()
    );
    Ok((handle, meta))
}

/// Open a cleanup entry without following a symbolic link, including a dangling one.
/// Every ancestor is opened by the existing no-follow metadata path.
#[cfg(target_os = "macos")]
pub(crate) fn open_removal_entry(path: &Path) -> Result<(File, Metadata)> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };
    match open_metadata(path) {
        Ok(entry) => Ok(entry),
        Err(error) => {
            if !fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
                return Err(error);
            }
            let (parent, _) = open_metadata(path.parent().context("Missing link parent")?)?;
            let name = CString::new(path.file_name().context("Missing link name")?.as_bytes())?;
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    // Darwin opens the link itself with O_SYMLINK. O_NOFOLLOW
                    // would reject it even with O_SYMLINK set.
                    libc::O_SYMLINK | libc::O_EVTONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let handle = unsafe { File::from_raw_fd(fd) };
            let meta = handle.metadata()?;
            ensure!(meta.is_symlink(), "The symbolic link changed during review");
            Ok((handle, meta))
        }
    }
}

pub fn inspected_dates(
    path: &Path,
    folder: bool,
    len: u64,
    modified: Option<i64>,
) -> Option<(Option<i64>, Option<i64>)> {
    #[cfg(target_os = "macos")]
    let (_, meta) = open_metadata(path).ok()?;
    #[cfg(not(target_os = "macos"))]
    let meta = check_chain(path).ok()?;
    if meta.is_dir() != folder
        || (!folder
            && (!meta.is_file()
                || meta.len() != len
                || unix_seconds(meta.modified().ok()) != modified))
    {
        return None;
    }
    Some((
        unix_seconds(meta.created().ok()),
        unix_seconds(meta.accessed().ok()),
    ))
}

#[cfg(target_os = "macos")]
pub fn folder_entry_count(file: &File) -> Result<u32> {
    use std::os::fd::AsRawFd;
    const DIR_ENTRYCOUNT: u32 = 2;
    let mut attrs = libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr: 0x8000_0000, // ATTR_CMN_RETURNED_ATTRS
        volattr: 0,
        dirattr: DIR_ENTRYCOUNT,
        fileattr: 0,
        forkattr: 0,
    };
    let mut output = [0u32; 7];
    let status = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            std::ptr::from_mut(&mut attrs).cast(),
            output.as_mut_ptr().cast(),
            std::mem::size_of_val(&output),
            0,
        )
    };
    ensure!(
        status == 0 && output[0] >= 28 && output[3] & DIR_ENTRYCOUNT != 0,
        "The filesystem cannot verify the complete directory entry count"
    );
    Ok(output[6])
}

#[cfg(target_os = "macos")]
pub fn live_fingerprint(meta: &Metadata) -> Fingerprint {
    fingerprint(meta)
}

#[cfg(target_os = "macos")]
pub fn check_mutable_flags(meta: &Metadata) -> Result<()> {
    use std::os::macos::fs::MetadataExt;
    const IMMUTABLE_OR_APPEND_ONLY: u32 = 0x0006_0006;
    ensure!(
        meta.st_flags() & IMMUTABLE_OR_APPEND_ONLY == 0,
        "An item is locked or append-only"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn check_finder_permissions(path: &Path, parent: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    check_mutable_flags(&open_removal_entry(path)?.1)?;
    check_mutable_flags(&open_metadata(parent)?.1)?;
    let parent = CString::new(parent.as_os_str().as_bytes())?;
    const REQUIRED: libc::c_int = libc::W_OK | libc::X_OK;
    let ok =
        unsafe { libc::faccessat(libc::AT_FDCWD, parent.as_ptr(), REQUIRED, libc::AT_EACCESS) }
            == 0;
    ensure!(
        ok,
        "The parent folder does not allow removal with current permissions"
    );
    Ok(())
}

pub fn clone_references(file: &File) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        const RETURNED: u32 = 0x8000_0000;
        const CLONE_REFCNT: u32 = 0x1000;
        const EXTENDED: u32 = 0x20;
        let mut attrs = libc::attrlist {
            bitmapcount: 5,
            reserved: 0,
            commonattr: RETURNED,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: CLONE_REFCNT,
        };
        // Length, five returned attribute bitmaps, then the 32-bit clone count.
        let mut output = [0u32; 7];
        let status = unsafe {
            libc::fgetattrlist(
                file.as_raw_fd(),
                std::ptr::from_mut(&mut attrs).cast(),
                output.as_mut_ptr().cast(),
                std::mem::size_of_val(&output),
                EXTENDED,
            )
        };
        (status == 0 && output[0] >= 28 && output[5] & CLONE_REFCNT != 0).then_some(output[6])
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = file;
        None
    }
}

pub fn unix_seconds(value: Option<SystemTime>) -> Option<i64> {
    value.map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64) - i64::from(e.duration().subsec_nanos() != 0),
    })
}

pub fn volume_alias(path: &Path) -> &Path {
    #[cfg(target_os = "macos")]
    if let Ok(relative) = path.strip_prefix("/System/Volumes/Data")
        && relative.to_str().is_some_and(|s| !s.is_empty())
    {
        // The root has a distinct filesystem. Descendants have a second path through the firmlinks.
        let p = path.to_str().expect("relative UTF-8");
        return Path::new(&p["/System/Volumes/Data".len()..]);
    }
    path
}

pub fn roots_overlap(a: &Path, b: &Path) -> bool {
    if beneath(a, b)
        || beneath(b, a)
        || beneath(volume_alias(a), volume_alias(b))
        || beneath(volume_alias(b), volume_alias(a))
    {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let data = Path::new("/System/Volumes/Data");
        // The whole Data volume also covers paths reached through firmlinks,
        // including entries whose logical spelling starts with /Users.
        if a == data || b == data {
            return match (fs::metadata(a), fs::metadata(b)) {
                (Ok(a), Ok(b)) => a.dev() == b.dev(),
                _ => true,
            };
        }
    }
    false
}

pub fn location_contains(root: &Path, path: &Path) -> bool {
    if beneath(path, root) || beneath(volume_alias(path), volume_alias(root)) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if root == Path::new("/System/Volumes/Data") {
        return roots_overlap(root, path);
    }
    false
}

/// Rules also apply to alternate spellings of an existing file or directory,
/// including symlinks used in a preference and case-insensitive volume paths.
pub fn protection_contains(root: &Path, path: &Path) -> bool {
    if location_contains(root, path) {
        return true;
    }
    if let Ok(resolved) = canonical(root)
        && location_contains(&resolved, path)
    {
        return true;
    }
    #[cfg(unix)]
    if let Ok(metadata) = fs::metadata(root) {
        let identity = fingerprint(&metadata).identity;
        return path
            .ancestors()
            .any(|p| fs::metadata(p).is_ok_and(|m| fingerprint(&m).identity == identity));
    }
    false
}

/// Managed data that a user can explicitly review inside their home folder.
/// Ordinary suggestions, duplicate discovery and assistant access keep the stricter policy.
pub fn selected_data_kind(path: &Path) -> Option<&'static str> {
    let home = dirs::home_dir()?;
    let relative = volume_alias(path).strip_prefix(volume_alias(&home)).ok()?;
    if relative
        .components()
        .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return None;
    }
    for store in [
        ".ollama/models",
        ".lmstudio/models",
        ".cache-lm-studio/models",
        ".cache/huggingface/hub",
        ".cache/modelscope/hub",
        "Library/Caches/huggingface/hub",
    ] {
        if let Ok(member) = relative.strip_prefix(store) {
            return (!protected(member) && !cloud_location(path)).then_some("Model data");
        }
    }
    // A project dependency directory may be selected in its own right. An
    // enclosing protected location or a protected descendant still takes precedence.
    for folder in relative.ancestors() {
        if matches!(
            folder.file_name().and_then(|n| n.to_str()),
            Some("node_modules" | "vendor" | ".venv" | "venv")
        ) && !protected(&home.join(folder.parent()?))
            && !protected(relative.strip_prefix(folder).ok()?)
            && !cloud_location(path)
        {
            return Some("Project dependencies");
        }
    }
    None
}

pub fn protected(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    let normalized = PathBuf::from(path.to_string_lossy().to_ascii_lowercase());
    #[cfg(target_os = "macos")]
    let data_path = normalized
        .strip_prefix("/system/volumes/data")
        .ok()
        .map(|relative| Path::new("/").join(relative));
    #[cfg(target_os = "macos")]
    let path = data_path.as_deref().unwrap_or(&normalized);
    #[cfg(target_os = "macos")]
    let prefixes = &[
        "/system",
        "/library",
        "/applications",
        "/private/etc",
        "/private/var/db",
        "/usr",
        "/bin",
        "/sbin",
        "/opt",
        "/dev",
        "/volumes/recovery",
    ][..];
    #[cfg(target_os = "linux")]
    let prefixes = &[
        "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin",
        "/sys", "/usr", "/var", "/opt", "/nix",
    ][..];
    #[cfg(windows)]
    let prefixes: &[&str] = &[];
    if prefixes.iter().any(|p| beneath(path, Path::new(p))) {
        return true;
    }
    #[cfg(windows)]
    if [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "OneDrive",
        "OneDriveCommercial",
        "OneDriveConsumer",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .any(|p| beneath(path, Path::new(&p)))
    {
        return true;
    }
    if path.iter().zip(path.iter().skip(1)).any(|(parent, child)| {
        (parent.eq_ignore_ascii_case(".cache") || parent.eq_ignore_ascii_case("Caches"))
            && (child.eq_ignore_ascii_case("huggingface")
                || child.eq_ignore_ascii_case("modelscope"))
    }) {
        return true;
    }
    path.iter().any(|part| {
        let part = part.to_string_lossy().to_ascii_lowercase();
        matches!(
            part.as_str(),
            ".git"
                | ".svn"
                | ".ssh"
                | ".gnupg"
                | ".trash"
                | ".trashes"
                | "trash"
                | "$recycle.bin"
                | "program files"
                | "program files (x86)"
                | "programdata"
                | "windows"
                | "system volume information"
                | "node_modules"
                | "vendor"
                | ".venv"
                | "venv"
                | "site-packages"
                | ".m2"
                | ".gradle"
                | ".ollama"
                | ".lmstudio"
                | ".cache-lm-studio"
                | ".docker"
                | ".podman"
                | ".colima"
                | ".orbstack"
                | ".rd"
                | ".lima"
                | ".minikube"
                | ".kind"
                | ".kube"
                | "backups"
                | "backups.backupdb"
                | "mobilebackup"
                | "cloudstorage"
                | "mobile documents"
                | "application support"
                | "preferences"
                | "keychains"
                | "containers"
                | "group containers"
        ) || part.ends_with(".app")
            || part.starts_with("onedrive")
    })
}

pub fn select_in_finder(path: &Path, folder: bool) -> Result<()> {
    select_batch_in_finder([(path, folder)])
}

pub fn select_batch_in_finder<'a>(items: impl IntoIterator<Item = (&'a Path, bool)>) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::NSWorkspace;
        use objc2_foundation::{NSArray, NSURL};

        let urls = items
            .into_iter()
            .map(|(path, folder)| {
                if folder {
                    NSURL::from_directory_path(path)
                } else {
                    NSURL::from_file_path(path)
                }
                .context("Finder could not represent the path")
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(!urls.is_empty(), "Nothing to reveal in Finder");
        NSWorkspace::sharedWorkspace()
            .activateFileViewerSelectingURLs(&NSArray::from_retained_slice(&urls));
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = items;
        anyhow::bail!("Finder is available on macOS")
    }
}

pub fn reveal(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        select_in_finder(path, false)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut argument = std::ffi::OsString::from("/select,\"");
        argument.push(path);
        argument.push("\"");
        let system = std::env::var_os("SystemRoot").context("Windows directory is unavailable")?;
        std::process::Command::new(PathBuf::from(system).join("explorer.exe"))
            .raw_arg(argument)
            .spawn()?;
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        open::that(path.parent().unwrap_or(path))?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn open_full_disk_access() -> std::io::Result<()> {
    open::that("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        .or_else(|_| open::that("/System/Applications/System Settings.app"))
}

#[cfg(windows)]
pub fn windows_drives() -> Vec<crate::gdu::Drive> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    };
    let bits = unsafe { GetLogicalDrives() };
    (0..26u32)
        .filter_map(|index| {
            if bits & (1 << index) == 0 {
                return None;
            }
            let mount = format!("{}:\\", char::from(b'A' + index as u8));
            let wide: Vec<_> = mount.encode_utf16().chain(Some(0)).collect();
            if !matches!(unsafe { GetDriveTypeW(wide.as_ptr()) }, 2 | 3 | 5 | 6) {
                return None;
            }
            let mut total = 0;
            let mut free = 0;
            if unsafe {
                GetDiskFreeSpaceExW(wide.as_ptr(), std::ptr::null_mut(), &mut total, &mut free)
            } == 0
            {
                return None;
            }
            Some(crate::gdu::Drive {
                mount: mount.into(),
                total,
                used: total.saturating_sub(free),
                free,
            })
        })
        .collect()
}
