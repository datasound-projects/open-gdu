//! Location boundaries for a user's explicit cleanup selection. Discovery and
//! duplicate suggestions still use their conservative classification rules.
use super::*;
use std::os::macos::fs::MetadataExt;

pub(super) fn check_flags(meta: &fs::Metadata) -> Result<()> {
    // Darwin sys/stat.h. These system flags apply to the entry being removed.
    const SYSTEM_PROTECTED: u32 = 0x0008_0000 | 0x0010_0000;
    ensure!(
        meta.st_flags() & SYSTEM_PROTECTED == 0,
        "macOS protects this filesystem entry"
    );
    Ok(())
}

pub fn protected_location(path: &Path) -> bool {
    let path = platform::volume_alias(path);
    let normalized = PathBuf::from(path.to_string_lossy().to_ascii_lowercase());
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
            assert!(protected_location(Path::new(path)), "{path}");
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
            assert!(!protected_location(Path::new(path)), "{path}");
        }
    }
}
