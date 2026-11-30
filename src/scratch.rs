//! Private, leased storage for app-generated scan exports and preview copies.
use anyhow::Result;
#[cfg(unix)]
use std::fs::File;
use std::path::Path;
use tempfile::TempDir;

pub(crate) struct Scratch {
    directory: TempDir,
    #[cfg(unix)]
    _lease: File,
}

impl Scratch {
    pub(crate) fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            let pool = unix::pool()?;
            let _lock = unix::pool_lock(&pool)?;
            unix::reclaim(&pool);
            let directory = tempfile::Builder::new().prefix("work-").tempdir_in(&pool)?;
            let lease = crate::history::open_state_file(&directory.path().join("lease"), true)?;
            lease.lock()?;
            Ok(Self {
                directory,
                _lease: lease,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                directory: tempfile::tempdir()?,
            })
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.directory.path()
    }
}

/// Ignore unavailable temporary storage at startup. A scan reports it if needed.
pub fn reclaim() -> Result<()> {
    #[cfg(unix)]
    {
        let pool = unix::pool()?;
        let _lock = unix::pool_lock(&pool)?;
        unix::reclaim(&pool);
    }
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use anyhow::ensure;
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::{DirBuilderExt, MetadataExt},
        path::PathBuf,
    };

    pub(super) fn pool() -> Result<PathBuf> {
        let home = std::env::temp_dir().canonicalize()?;
        let uid = unsafe { libc::geteuid() };
        let pool = home.join(format!("open-gdu-work-v1-{uid}"));
        match DirBuilder::new().mode(0o700).create(&pool) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            result => result?,
        }
        let meta = fs::symlink_metadata(&pool)?;
        ensure!(
            meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0,
            "Temporary work folder is not private"
        );
        Ok(pool)
    }

    pub(super) fn pool_lock(pool: &Path) -> Result<File> {
        let file = crate::history::open_state_file(&pool.join("pool.lock"), true)?;
        file.lock()?;
        Ok(file)
    }

    pub(super) fn reclaim(pool: &Path) {
        let Ok(entries) = fs::read_dir(pool) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix("work-")) else {
                continue;
            };
            if suffix.len() != 6
                || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                || !entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                continue;
            }
            let dir = entry.path();
            let Ok(lease) = crate::history::open_state_file(&dir.join("lease"), false) else {
                // A crash before the lease could only leave an empty directory.
                let _ = fs::remove_dir(&dir);
                continue;
            };
            if lease.try_lock().is_ok() {
                reclaim_files(&dir);
            }
        }
    }

    fn reclaim_files(dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut files = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else { return };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { return };
            let generated = name == "lease"
                || name.strip_prefix("Preview.").is_some_and(|ext| {
                    !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                })
                || name.split_once('.').is_some_and(|(root, kind)| {
                    root.parse::<usize>().is_ok() && matches!(kind, "json.gz" | "matches.jsonl.gz")
                });
            if !generated || crate::history::open_state_file(&entry.path(), false).is_err() {
                return;
            }
            files.push(entry.path());
        }
        // Keep the lease marker until the generated data has been reclaimed.
        let lease = dir.join("lease");
        for file in files.iter().filter(|file| *file != &lease) {
            if fs::remove_file(file).is_err() {
                return;
            }
        }
        let _ = fs::remove_file(lease);
        let _ = fs::remove_dir(dir);
    }

    #[cfg(test)]
    #[test]
    fn reclaims_only_abandoned_work_and_keeps_unknown_contents() {
        let fixture = tempfile::tempdir().unwrap();
        let pool = fixture.path().canonicalize().unwrap();
        let make = |name: &str| {
            let dir = pool.join(name);
            fs::create_dir(&dir).unwrap();
            let lease = crate::history::open_state_file(&dir.join("lease"), true).unwrap();
            fs::write(dir.join("0.json.gz"), b"generated fixture").unwrap();
            (dir, lease)
        };
        let (abandoned, dead) = make("work-000001");
        drop(dead);
        let (active, live) = make("work-000002");
        live.lock().unwrap();
        let (unknown, file) = make("work-000003");
        drop(file);
        fs::write(unknown.join("notes.txt"), b"preserve").unwrap();
        reclaim(&pool);
        assert!(!abandoned.exists());
        assert!(active.join("0.json.gz").exists());
        assert!(unknown.join("notes.txt").exists());
    }
}
