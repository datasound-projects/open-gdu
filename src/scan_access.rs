//! Read-only probes of locations macOS protects without interactive prompts.
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io,
    os::{
        macos::fs::MetadataExt as _,
        unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    },
    path::Path,
    sync::atomic::AtomicBool,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Verified,
    Restricted,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    pub app: Access,
    pub helper: Access,
}

impl Report {
    pub fn status(self) -> Access {
        match (self.app, self.helper) {
            (Access::Restricted, _) | (_, Access::Restricted) => Access::Restricted,
            (Access::Verified, Access::Verified) => Access::Verified,
            _ => Access::Unknown,
        }
    }
}

pub fn check(cancel: &AtomicBool) -> Report {
    // Use the same inherited home as the GDU process.
    let app = std::env::var_os("HOME")
        .as_deref()
        .map(Path::new)
        .filter(|home| home.is_absolute())
        .map_or(Access::Unknown, probe_home);
    let helper = crate::gdu::check_access(cancel).unwrap_or_default();
    Report { app, helper }
}

fn probe_home(home: &Path) -> Access {
    let mut readable = 0;
    for (kind, path) in include_str!("../engine/access-probes.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
    {
        match probe(&home.join(path), kind == "dir") {
            Access::Verified => readable += 1,
            Access::Restricted => return Access::Restricted,
            Access::Unknown => (),
        }
    }
    if readable >= 2 {
        Access::Verified
    } else {
        Access::Unknown
    }
}

fn probe(path: &Path, dir: bool) -> Access {
    match open_probe(path, dir) {
        Ok(true) => Access::Verified,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Access::Restricted,
        _ => Access::Unknown,
    }
}

fn open_probe(path: &Path, dir: bool) -> io::Result<bool> {
    const SAFE_OPEN: i32 = libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK;
    let item = OpenOptions::new()
        .read(true)
        .custom_flags(SAFE_OPEN | libc::O_EVTONLY)
        .open(path)?;
    let before = item.metadata()?;
    if (if dir {
        !before.is_dir()
    } else {
        !before.is_file()
    }) || before.st_flags() & 0x4000_0000 != 0
    // SF_DATALESS
    {
        return Ok(false);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(SAFE_OPEN | if dir { libc::O_DIRECTORY } else { 0 })
        .open(path)?;
    let after = file.metadata()?;
    Ok(before.dev() == after.dev() && before.ino() == after.ino())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_requires_both_processes_and_any_denial_restricts_access() {
        for (app, helper, expected) in [
            (Access::Verified, Access::Verified, Access::Verified),
            (Access::Verified, Access::Unknown, Access::Unknown),
            (Access::Unknown, Access::Verified, Access::Unknown),
            (Access::Verified, Access::Restricted, Access::Restricted),
            (Access::Restricted, Access::Unknown, Access::Restricted),
        ] {
            assert_eq!(Report { app, helper }.status(), expected);
        }
    }

    #[test]
    fn probes_require_independent_readable_locations_and_ignore_symlinks() {
        let fixture = tempfile::tempdir().unwrap();
        let home = fixture.path().canonicalize().unwrap();
        assert_eq!(probe_home(&home), Access::Unknown);
        for folder in ["Library/Safari", "Library/Messages"] {
            std::fs::create_dir_all(home.join(folder)).unwrap();
        }
        let history = home.join("Library/Safari/History.db");
        std::fs::write(&history, b"synthetic").unwrap();
        assert_eq!(probe_home(&home), Access::Unknown);
        let messages = home.join("Library/Messages/chat.db");
        std::os::unix::fs::symlink(&history, &messages).unwrap();
        assert_eq!(probe_home(&home), Access::Unknown);
        std::fs::create_dir(home.join("Library/Mail")).unwrap();
        assert_eq!(probe_home(&home), Access::Verified);
        assert_eq!(std::fs::read(history).unwrap(), b"synthetic");
    }
}
