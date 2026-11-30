#![cfg(target_os = "macos")]

use open_gdu::{
    duplicates, gdu,
    model::Settings,
    operations::{FinderBatch, Method},
    platform,
    rescue::{self, Kind, Mode, Preferences, Strategy},
};
use std::{fs, path::Path, sync::atomic::AtomicBool};

fn write(root: &Path, relative: &str, content: &[u8]) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

#[test]
fn rescue_uses_verified_duplicates_and_fails_closed_after_changes() {
    let fixture = tempfile::Builder::new()
        .prefix("rescue-fixture-")
        .tempdir()
        .unwrap();
    let root = platform::canonical(fixture.path()).unwrap();
    let payload = vec![b'a'; 64 * 1024];
    write(&root, "Downloads/installer.dmg", &payload);
    write(&root, "retained/installer.dmg", &payload);
    write(&root, "Downloads/design.pdf", &payload);
    write(&root, "project/Cargo.toml", b"[workspace]\nmembers = []");
    write(&root, "project/target/fixture.o", &[b'b'; 8192]);
    write(&root, "models/fixture.gguf", &[b'c'; 8192]);
    write(&root, ".codex/cache/index.bin", &[b'd'; 4096]);
    write(&root, ".codex/sessions/cache/fixture.log", &[b'e'; 4096]);
    fs::hard_link(
        root.join("project/target/fixture.o"),
        root.join("hard-link.o"),
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("retained/installer.dmg"), root.join("link.dmg")).unwrap();

    let settings = Settings::default();
    let cancel = AtomicBool::new(false);
    let mut scan = gdu::scan(vec![root.clone()], settings.clone(), &cancel, |_| {}).unwrap();
    let report = duplicates::find(&scan.index, &settings, &cancel, |_| {}).unwrap();
    let root_id = scan.index.roots[0];
    let id = scan
        .index
        .find(&root.join("Downloads/installer.dmg"))
        .unwrap();
    let build = |scan: &gdu::Scan, rules: &Settings, config: &Preferences, token: &AtomicBool| {
        rescue::build(scan, rules, Some(&report), root_id, config, 100, token)
    };
    let target = Preferences::default();
    let shortlist = build(&scan, &settings, &target, &cancel).unwrap();
    assert!(shortlist.actions_allowed);
    assert_eq!(shortlist.suggested, [id]);
    assert_eq!(shortlist.credited, scan.index.get(id).a.allocated);
    assert!(shortlist.target > shortlist.credited);
    for mode in Mode::ALL {
        let plan = build(
            &scan,
            &settings,
            &Preferences {
                mode,
                strategy: Strategy::Comprehensive,
                ..target.clone()
            },
            &cancel,
        )
        .unwrap();
        assert!(
            (mode != Mode::Archive && mode != Mode::Ai && mode != Mode::Developer)
                || plan.credited == 0
        );
        if mode == Mode::Ai {
            assert!(plan.items.iter().any(|item| item.kind == Kind::Model));
            assert!(
                plan.items
                    .iter()
                    .any(|item| scan.index.path(item.id).ends_with(".codex/cache"))
            );
            assert!(!plan.items.iter().any(|item| {
                scan.index
                    .path(item.id)
                    .starts_with(root.join(".codex/sessions"))
            }));
        }
    }

    let valid =
        FinderBatch::prepare(&scan, &[id], id, &settings, &[], Method::Trash, &cancel).unwrap();
    valid.revalidate_rescue(&report).unwrap();
    let mut invalid = valid;
    invalid.method = Method::Permanent;
    assert!(invalid.revalidate_rescue(&report).is_err());

    let mut config = target.clone();
    config.snoozed.push(rescue::Snoozed {
        path: root.join("Downloads/installer.dmg"),
        until: 101,
    });
    assert_eq!(
        build(&scan, &settings, &config, &cancel).unwrap().credited,
        0
    );
    let restricted = Settings {
        protected: vec![root.join("Downloads")],
        ..settings.clone()
    };
    assert_eq!(
        build(&scan, &restricted, &target, &cancel)
            .unwrap()
            .credited,
        0
    );
    let custom = Preferences {
        mode: Mode::Custom,
        folder: Some(root.join("project")),
        category: Some(Kind::Build),
        ..target.clone()
    };
    assert_eq!(
        build(&scan, &settings, &custom, &cancel).unwrap().credited,
        0
    );
    assert!(build(&scan, &settings, &target, &AtomicBool::new(true)).is_err());
    scan.skipped_mounts.push(root.join("not-scanned"));
    assert!(
        !build(&scan, &settings, &target, &cancel)
            .unwrap()
            .actions_allowed
    );
    scan.skipped_mounts.clear();
    write(
        &root,
        "Downloads/installer.dmg",
        b"changed after verification",
    );
    assert_eq!(
        build(&scan, &settings, &target, &cancel).unwrap().credited,
        0
    );
    invalid.method = Method::Trash;
    assert!(invalid.revalidate_rescue(&report).is_err());
}

#[test]
fn apfs_clone_never_counts_toward_rescue() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let fixture = tempfile::Builder::new()
        .prefix("rescue-clone-")
        .tempdir()
        .unwrap();
    let root = platform::canonical(fixture.path()).unwrap();
    let base = root.join("retained.dmg");
    let clone = root.join("Downloads/clone.dmg");
    write(&root, "retained.dmg", &[b'a'; 8192]);
    fs::create_dir(clone.parent().unwrap()).unwrap();
    let base_c = CString::new(base.as_os_str().as_bytes()).unwrap();
    let clone_c = CString::new(clone.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::clonefile(base_c.as_ptr(), clone_c.as_ptr(), 0) },
        0
    );
    let settings = Settings::default();
    let cancel = AtomicBool::new(false);
    let scan = gdu::scan(vec![root], settings.clone(), &cancel, |_| {}).unwrap();
    let report = duplicates::find(&scan.index, &settings, &cancel, |_| {}).unwrap();
    assert!(!report.groups.is_empty());
    assert!(!rescue::independent(
        &clone,
        &platform::capture(&clone).unwrap()
    ));
    let plan = rescue::build(
        &scan,
        &settings,
        Some(&report),
        scan.index.roots[0],
        &Preferences::default(),
        100,
        &cancel,
    )
    .unwrap();
    assert_eq!(plan.credited, 0);
}
