#![cfg(target_os = "macos")]

use open_gdu::scan_access::{self, Access};
use std::{fs, os::unix::fs::PermissionsExt, process::Command, sync::atomic::AtomicBool};

#[test]
fn access_probe_child() {
    let Some(expected) = std::env::var_os("OPEN_GDU_TEST_ACCESS_EXPECTED") else {
        return;
    };
    let expected = match expected.to_str().unwrap() {
        "Verified" => Access::Verified,
        "Restricted" => Access::Restricted,
        "Unknown" => Access::Unknown,
        other => panic!("Unexpected fixture status {other}"),
    };
    let report = scan_access::check(&AtomicBool::new(false));
    assert_eq!(report.app, expected);
    assert_eq!(report.helper, expected);
    assert_eq!(report.status(), expected);
}

#[test]
fn app_and_bundled_engine_recheck_access_after_restarts() {
    let fixture = tempfile::tempdir().unwrap();
    let home = fixture.path().canonicalize().unwrap();
    let probe = |expected| {
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "access_probe_child"])
            .env("HOME", &home)
            .env("OPEN_GDU_TEST_ACCESS_EXPECTED", expected)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    };

    probe("Unknown");
    fs::create_dir_all(home.join("Library/Safari")).unwrap();
    fs::create_dir(home.join("Library/Mail")).unwrap();
    let history = home.join("Library/Safari/History.db");
    fs::write(&history, b"synthetic").unwrap();
    probe("Verified");
    if unsafe { libc::geteuid() } != 0 {
        fs::set_permissions(&history, fs::Permissions::from_mode(0o000)).unwrap();
        probe("Restricted");
        fs::set_permissions(&history, fs::Permissions::from_mode(0o600)).unwrap();
        probe("Verified");
    }
    fs::remove_file(history).unwrap();
    probe("Unknown");
}

#[test]
fn verified_probes_do_not_hide_an_unreadable_scan_root() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // Give the app and its scanner the same disposable protected-location probes.
    if std::env::var_os("OPEN_GDU_TEST_PARTIAL_SCAN").is_none() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join("Library/Safari")).unwrap();
        fs::create_dir_all(home.path().join("Library/Mail")).unwrap();
        fs::write(home.path().join("Library/Safari/History.db"), b"fixture").unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "verified_probes_do_not_hide_an_unreadable_scan_root",
            ])
            .env("HOME", home.path().canonicalize().unwrap())
            .env("OPEN_GDU_TEST_PARTIAL_SCAN", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    use open_gdu::{gdu, model::Settings};
    let cancel = AtomicBool::new(false);
    assert_eq!(scan_access::check(&cancel).status(), Access::Verified);
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let ok = base.join("accessible");
    let denied = base.join("restricted");
    fs::create_dir(&ok).unwrap();
    fs::write(ok.join("document"), b"fixture").unwrap();
    fs::create_dir(&denied).unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();
    let result = gdu::scan(
        vec![denied.clone(), ok.clone()],
        Settings::default(),
        &cancel,
        |_| {},
    );
    let single = gdu::scan(vec![denied.clone()], Settings::default(), &cancel, |_| {});
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).unwrap();
    let scan = result.unwrap();
    assert_eq!(scan.roots.as_slice(), std::slice::from_ref(&ok));
    assert!(scan.skipped_mounts.contains(&denied));
    assert!(scan.index.find(&ok.join("document")).is_some());
    assert!(
        single
            .err()
            .unwrap()
            .to_string()
            .contains("GDU could not read")
    );
}
