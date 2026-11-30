#![cfg(target_os = "macos")]

use open_gdu::{
    gdu,
    model::{self, Settings},
    security::{self, Budget, Confidence, FileWarnings, Finding, Indexed, Mode, Rule, Severity},
};
use std::{fs, os::unix::fs::PermissionsExt, process::Command, sync::atomic::AtomicBool};

#[test]
fn native_scan_reuses_gdu_and_keeps_findings_bounded_and_read_only() {
    let sandbox = tempfile::tempdir().unwrap();
    let root = sandbox.path().canonicalize().unwrap();
    let home = root.join("home");
    let files = root.join("scan");
    let agents = home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents).unwrap();
    fs::create_dir(&files).unwrap();
    let test = files.join("Scanner fixture.txt");
    let marker: Vec<_> = [
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$".as_slice(),
        b"EICAR-STANDARD-ANTIVIRUS-",
        b"TEST-FILE!$H+H*",
    ]
    .concat();
    fs::write(&test, &marker).unwrap();
    let benign = files.join("alternate.txt");
    fs::write(&benign, [b'x'; 68]).unwrap();
    let target = files.join("local fixture.sh");
    let program = b"#!/bin/sh\nexit 0\n";
    fs::write(&target, program).unwrap();
    let property = agents.join("org.opengdu.qa.inert.plist");
    let config = &mut plist::Dictionary::new();
    config.insert(
        "Label".into(),
        plist::Value::String("Fixture startup item".into()),
    );
    config.insert(
        "Program".into(),
        plist::Value::String(target.display().to_string()),
    );
    plist::Value::Dictionary(config.clone())
        .to_file_binary(&property)
        .unwrap();
    std::os::unix::fs::symlink(&test, files.join("alias.com")).unwrap();

    let zip = files.join("scanner.zip");
    let result = Command::new("/usr/bin/zip")
        .args(["-0", "-q", "-j"])
        .arg(&zip)
        .arg(&test)
        .status()
        .unwrap();
    assert!(result.success());
    let encrypted = files.join("locked.zip");
    let result = Command::new("/usr/bin/zip")
        .args(["-0", "-q", "-j", "-P", "synthetic-fixture"])
        .arg(&encrypted)
        .arg(&test)
        .status()
        .unwrap();
    assert!(result.success());

    let cancel = AtomicBool::new(false);
    let indexed = gdu::scan(vec![files.clone()], Settings::default(), &cancel, |_| {}).unwrap();
    let source = Indexed {
        index: indexed.index.clone(),
        scanned: model::now(),
        partial: false,
        exclusions: vec![],
    };
    let quick_limits = Budget {
        max_files: 16,
        max_bytes: 8 << 20,
        max_file_bytes: 2 << 20,
    };
    let mut report = security::scan(
        Mode::Quick,
        Some(source.clone()),
        Some(home.clone()),
        quick_limits,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(
        report
            .processes
            .iter()
            .any(|proc| proc.pid == std::process::id())
    );
    assert_eq!(report.index_time, Some(source.scanned));
    assert!(
        report
            .startup
            .iter()
            .any(|item| item.path == property && item.program.as_ref() == Some(&target))
    );
    assert!(report.bytes_read <= quick_limits.max_bytes);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == Rule::TestFile && f.path.as_ref() == Some(&test))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == Rule::TestFile && f.path.as_ref() == Some(&zip))
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.path.as_ref() != Some(&benign))
    );
    assert!(report.files.iter().all(|f| !f.path.ends_with("alias.com")));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == Rule::TemporaryLaunchTarget && f.severity == Severity::Review)
    );
    let locked = report.files.iter().find(|f| f.path == encrypted).unwrap();
    assert!(
        locked
            .archive
            .as_deref()
            .is_some_and(|s| s.contains("1 skipped"))
    );
    assert!(
        !report
            .disclosure()
            .to_string()
            .contains(&root.display().to_string())
    );
    assert_eq!(fs::read(&test).unwrap(), marker);
    assert_eq!(fs::read(&target).unwrap(), program);

    let destination = root.join("report.json");
    security::export(&report, &destination).unwrap();
    let exported = fs::read(&destination).unwrap();
    assert_eq!(
        fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(security::export(&report, &destination).is_err());
    assert_eq!(fs::read(&destination).unwrap(), exported);
    let redirected = root.join("folder-link");
    std::os::unix::fs::symlink(&files, &redirected).unwrap();
    assert!(security::export(&report, &redirected.join("other.json")).is_err());
    assert!(!files.join("other.json").exists());

    let deep = security::scan(
        Mode::Deep,
        Some(source),
        Some(home),
        Budget::for_mode(Mode::Deep),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(deep.findings.iter().any(|f| f.rule == Rule::TestFile));
    assert!(deep.files.len() >= report.files.len().saturating_sub(2));
    let mut warnings = FileWarnings::default();
    warnings.observe(&report);
    assert!(
        !warnings.blocks(&test),
        "The EICAR test marker is informational"
    );
    // Use an inert observation to test the shared warning gate without malware.
    report.findings.push(Finding {
        rule: Rule::InvalidSignature,
        severity: Severity::Review,
        confidence: Confidence::High,
        title: "Synthetic signature finding",
        evidence: String::new(),
        observed: model::now(),
        path: Some(test.clone()),
        pid: None,
        source: None,
    });
    warnings.observe(&report);
    warnings.observe(&deep);
    let alias = files.join("created-after-scan.txt");
    fs::hard_link(&test, &alias).unwrap();
    assert!(warnings.blocks(&test) && warnings.blocks(&alias));
    assert!(!warnings.blocks(&benign));
    println!(
        "Security sweep completed. Quick {} ms ({} bytes), deep {} ms ({} bytes).",
        report.elapsed_ms, report.bytes_read, deep.elapsed_ms, deep.bytes_read
    );
}

#[test]
fn cancelled_scan_does_not_start_collectors() {
    let cancel = AtomicBool::new(true);
    let result = security::scan(
        Mode::Quick,
        None,
        None,
        Budget::for_mode(Mode::Quick),
        &cancel,
        |_| {},
    );
    assert!(result.unwrap_err().to_string().contains("cancelled"));
}

#[test]
#[ignore = "requires a separate synthetic loopback socket supplied by the test driver"]
fn native_loopback_listener_is_observed() {
    let port: u16 = std::env::var("OPEN_GDU_TEST_SOCKET_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let cancel = AtomicBool::new(false);
    let pid: u32 = std::env::var("OPEN_GDU_TEST_SOCKET_PID")
        .unwrap()
        .parse()
        .unwrap();
    let report = security::scan(
        Mode::Monitoring,
        None,
        None,
        Budget::for_mode(Mode::Monitoring),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(report.sockets.iter().any(|s| s.local.port == Some(port)
        && s.local.loopback()
        && s.listening()
        && s.pid == pid
        && s.owner_verified));
    assert!(!report.findings.iter().any(
        |f| f.rule == Rule::PublicListener && f.evidence.contains(&format!("127.0.0.1:{port}"))
    ));
    assert!(report.files.is_empty());
    println!(
        "Native process and socket snapshot: {} ms",
        report.elapsed_ms
    );
}
