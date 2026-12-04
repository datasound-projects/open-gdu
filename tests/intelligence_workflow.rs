#![cfg(target_os = "macos")]

use open_gdu::{
    gdu, growth,
    history::{self, EventKind},
    inventory::{self, Application, ComponentKind},
    model::Settings,
    operations::{FinderBatch, FinderReview, Method},
    platform,
    workspace::{self, Ecosystem, Role},
};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

fn run(root: &Path) -> gdu::Scan {
    gdu::scan(
        vec![root.to_owned()],
        Settings::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap()
}

fn put(root: &Path, name: &str, bytes: &[u8]) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

#[test]
fn application_measurement_and_rank_use_known_sizes_and_dates() {
    let fixture = tempfile::tempdir().unwrap();
    let root = platform::canonical(fixture.path()).unwrap();
    let orbit = root.join("Orbit.app");
    let atlas = root.join("Atlas.app");
    let missing = root.join("Missing.app");
    put(&root, "Orbit.app/Contents/Resource", &[3; 12_288]);
    put(&root, "Atlas.app/Contents/Resource", &[2; 4096]);
    let apps = [
        Application {
            name: "Atlas".into(),
            location: Some(atlas.clone()),
            installed: "20240831".into(),
            created: Some(1_700_000_000),
            ..Default::default()
        },
        Application {
            name: "Missing".into(),
            location: Some(missing.clone()),
            ..Default::default()
        },
        Application {
            name: "Orbit".into(),
            location: Some(orbit.clone()),
            created: Some(1_600_000_000),
            ..Default::default()
        },
    ];
    let measurements = inventory::bundle_sizes(
        vec![root.join("unavailable"), root.clone()],
        vec![atlas, missing, orbit.clone()],
        Settings::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(measurements.unavailable, [root.join("unavailable")]);
    assert_eq!(measurements.sizes.len(), 2);
    assert_eq!(
        Some(measurements.sizes[&orbit]),
        inventory::indexed_bundle_size(&run(&root).index, &orbit)
    );
    assert_eq!(apps[0].recorded_date().unwrap().1, "Installed");
    assert_eq!(apps[2].recorded_date().unwrap().1, "Created");
    let mut rows = apps
        .iter()
        .enumerate()
        .map(|(i, app)| {
            (
                i,
                measurements
                    .sizes
                    .get(app.location.as_ref().unwrap())
                    .copied(),
            )
        })
        .collect::<Vec<_>>();
    for (sort, descending, expected) in [
        (inventory::SortBy::Size, true, [2, 0, 1]),
        (inventory::SortBy::Size, false, [0, 2, 1]),
        (inventory::SortBy::Date, false, [2, 0, 1]),
        (inventory::SortBy::Date, true, [0, 2, 1]),
    ] {
        inventory::sort_rows(&mut rows, &apps, sort, descending);
        assert_eq!(rows.iter().map(|row| row.0).collect::<Vec<_>>(), expected);
    }
}

#[test]
fn native_growth_matches_gdu_and_distinguishes_observed_moves() {
    let isolated = tempfile::tempdir().unwrap();
    let root = platform::canonical(isolated.path()).unwrap();
    put(&root, "before/model.gguf", &vec![23; 17 << 20]);
    put(&root, "changing.txt", b"small");
    let a = run(&root);
    assert!(
        a.capacity[0].is_some(),
        "APFS volume identity was not recorded"
    );
    let before = history::save(&a).unwrap();
    fs::create_dir(root.join("after")).unwrap();
    fs::rename(
        root.join("before/model.gguf"),
        root.join("after/model.gguf"),
    )
    .unwrap();
    put(&root, "new.txt", b"added");
    put(&root, "changing.txt", &[b'b'; 8192]);
    let b = run(&root);
    let after = history::save(&b).unwrap();
    let cancel = AtomicBool::new(false);
    let changes = history::compare_saved(&before, &after, &cancel).unwrap();
    assert!(changes.verified_scope && changes.historical_target);
    assert_eq!(before.same_scope(&after), Some(true));
    assert_eq!(
        changes.allocation,
        i128::from(b.index.summary.allocated) - i128::from(a.index.summary.allocated)
    );
    assert_eq!(changes.counts, [1, 0, 1, 1]);
    assert!(
        changes
            .events
            .iter()
            .any(|item| item.kind == EventKind::Relocated
                && item.path == root.join("after/model.gguf")
                && item.delta == 0)
    );
    assert!(
        changes
            .files
            .iter()
            .all(|(path, _)| !path.ends_with("model.gguf"))
    );
    let direct = history::compare_checked(&b, &before, &cancel).unwrap();
    assert_eq!(direct.counts, changes.counts);
    let mut invalid = after.clone();
    invalid.capacity[0].as_mut().unwrap().uuid[0] ^= 1;
    assert!(history::compare_saved(&before, &invalid, &cancel).is_err());
    invalid = after;
    invalid.complete = false;
    assert!(history::compare_saved(&before, &invalid, &cancel).is_err());
    assert!(history::compare_checked(&b, &before, &AtomicBool::new(true)).is_err());
}

#[test]
fn workspace_measures_managed_resources_once_and_keeps_checkpoints_as_data() {
    let isolated = tempfile::tempdir().unwrap();
    let root = platform::canonical(isolated.path()).unwrap();
    for path in [
        "project/Cargo.toml",
        "project/target/build/debug.o",
        "project/.venv/pyvenv.cfg",
        "project/.venv/lib/site-packages/test.bin",
        "project/node_modules/dependency/data.bin",
        ".conda/envs/fixture/bin/data.bin",
        ".cache/go-build/build.o",
        ".cache/huggingface/hub/sample.gguf",
        ".ollama/models/blobs/weight.bin",
        "models/hub/encoder.gguf",
        "models/checkpoints/epoch-4.safetensors",
        "Library/Containers/com.docker.docker/Data/vms/Docker.raw",
        "Library/Developer/Xcode/DerivedData/Cache/data.bin",
        "machines/guest.qcow2",
    ] {
        put(&root, path, &[9; 4096]);
    }
    let scan = run(&root);
    let report = workspace::analyse(&scan.index, &AtomicBool::new(false)).unwrap();
    assert_eq!(report.projects.len(), 1);
    let group = |key| report.groups.iter().find(|g| g.ecosystem == key).unwrap();
    assert_eq!(group(Ecosystem::Python).count, 2);
    assert_eq!(group(Ecosystem::Models).count, 3);
    assert_eq!(group(Ecosystem::Go).resources[0].role, Role::Cache);
    assert_eq!(group(Ecosystem::Node).resources[0].role, Role::Dependency);
    assert_eq!(group(Ecosystem::Xcode).resources[0].role, Role::Build);
    assert_eq!(group(Ecosystem::Experiments).resources[0].role, Role::Data);
    assert_eq!(group(Ecosystem::Containers).count, 1);
    assert_eq!(
        group(Ecosystem::VirtualMachines).resources[0].role,
        Role::Managed
    );
    assert_eq!(
        group(Ecosystem::Rust).resources[0].project,
        report.projects.first().copied()
    );
    assert!(report.groups.iter().map(|g| g.allocated).sum::<u64>() <= scan.index.summary.allocated);
    assert!(workspace::analyse(&scan.index, &AtomicBool::new(true)).is_err());
}

#[test]
fn application_associations_use_identifier_context_and_keep_shared_data_separate() {
    let isolated = tempfile::tempdir().unwrap();
    let home = platform::canonical(isolated.path()).unwrap();
    put(&home, "Applications/Fixture.app/Contents/file", b"example");
    put(&home, "Library/Caches/org.opengdu.fixture/item", &[1; 4096]);
    put(
        &home,
        "Library/Application Support/Fixture/user-data",
        b"name match only",
    );
    put(
        &home,
        "Library/Containers/org.opengdu.fixture/Documents/user-data",
        b"preserve",
    );
    let app = Application {
        name: "Fixture".into(),
        identifier: "org.opengdu.fixture".into(),
        location: Some(home.join("Applications/Fixture.app")),
        ..Default::default()
    };
    let scan = run(&home);
    let (parts, _) = inventory::components(&scan.index, &app, Some(&home), true);
    assert_eq!(
        parts.iter().map(|p| p.kind).collect::<Vec<_>>(),
        [
            ComponentKind::Bundle,
            ComponentKind::Cache,
            ComponentKind::Container
        ]
    );
    let (shared, _) = inventory::components(&scan.index, &app, Some(&home), false);
    assert_eq!(shared.len(), 1);
    assert!(!inventory::valid_bundle_id(".."));
    assert!(!inventory::valid_bundle_id("com..invalid"));
}

fn fixture_home() -> std::path::PathBuf {
    let home = platform::canonical(&dirs::home_dir().unwrap()).unwrap();
    let data = open_gdu::history::data_dir().unwrap();
    let harness = home.parent().unwrap();
    assert!(
        harness
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("open-gdu-tests-")
            && home.file_name().unwrap() == "home"
            && data == harness.join("app-data"),
        "Use scripts/test-isolated-macos.py. The fixture must never use a real home folder."
    );
    home
}

#[test]
fn leftovers_require_a_missing_bundle_and_matching_scan_coverage() {
    let home = fixture_home();
    let moved = tempfile::tempdir().unwrap();
    let bundle = home.join("Applications/History Fixture.app");
    let identifier = "org.opengdu.history-fixture";
    put(
        &home,
        "Applications/History Fixture.app/Contents/data",
        b"bundled data",
    );
    let cache = format!("Library/Caches/{identifier}/document");
    put(&home, &cache, b"keep my data");
    let apps = [Application {
        name: "History Fixture".into(),
        identifier: identifier.into(),
        location: Some(bundle.clone()),
        ..Default::default()
    }];
    let earlier = run(&home);
    let saved = [history::save_with_apps(&earlier, &apps, &AtomicBool::new(false)).unwrap()];
    assert!(history::leftovers(&earlier, &[], &saved, "").is_empty());
    fs::rename(bundle, moved.path().join("History Fixture.app")).unwrap();
    let current = run(&home);
    assert!(history::leftovers(&current, &apps, &saved, "").is_empty());
    let candidates = history::leftovers(&current, &[], &saved, "history");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].1[0].kind, ComponentKind::Cache);
    assert!(history::leftovers(&run(&home.join("Library")), &[], &saved, "").is_empty());
    assert_eq!(fs::read(home.join(cache)).unwrap(), b"keep my data");
}

#[test]
fn signed_standalone_application_has_a_trash_only_review_and_keeps_associated_data() {
    let home = fixture_home();
    let root = home.join("Applications");
    let bundle = root.join("Storage QA.app");
    let program = bundle.join("Contents/MacOS/StorageQA");
    let identifier = "org.opengdu.uninstall-fixture";
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    fs::copy("/usr/bin/true", &program).unwrap();
    let manifest = bundle.join("Contents/Info.plist");
    let fields: plist::Dictionary = [
        ("CFBundleIdentifier", identifier),
        ("CFBundleExecutable", "StorageQA"),
        ("CFBundlePackageType", "APPL"),
        ("CFBundleName", "Storage QA"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), plist::Value::String(v.into())))
    .collect();
    plist::Value::Dictionary(fields)
        .to_file_xml(&manifest)
        .unwrap();
    assert!(
        Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&bundle)
            .output()
            .unwrap()
            .status
            .success()
    );
    let container = format!("Library/Containers/{identifier}/Documents/preserve.txt");
    put(&home, &container, b"keep my synthetic data");
    let app = Application {
        name: "Storage QA".into(),
        identifier: identifier.into(),
        location: Some(bundle.clone()),
        ..Default::default()
    };
    let scan = run(&root);
    let cancel = AtomicBool::new(false);
    let id = scan.index.find(&bundle).unwrap();
    assert!(FinderReview::prepare(&scan, id, &scan.settings, None, &cancel).is_err());
    let review =
        FinderBatch::prepare_application(&scan, &app, &scan.settings, &[], &cancel).unwrap();
    assert_eq!(review.application_identifier(), Some(identifier));
    assert_eq!(review.method, Method::Trash);
    assert_eq!(review.items[0].path, bundle);
    review
        .revalidate(&scan, &scan.settings, &[], &cancel)
        .unwrap();
    review.revalidate_paths(&scan.settings).unwrap();
    assert!(
        FinderBatch::prepare_application(&scan, &app, &scan.settings, &[id + 1], &cancel).is_err()
    );
    let mut protected = scan.settings.clone();
    protected.protected.push(manifest.clone());
    assert!(review.revalidate(&scan, &protected, &[], &cancel).is_err());
    let launch_agent = format!("Library/LaunchAgents/{identifier}.plist");
    put(&home, &launch_agent, b"synthetic managed service marker");
    assert!(
        review
            .revalidate(&scan, &scan.settings, &[], &cancel)
            .is_err()
    );
    fs::remove_file(home.join(launch_agent)).unwrap();
    let trash = home.join(".Trash/Storage QA.app");
    fs::rename(&bundle, &trash).unwrap(); // model external Finder action inside the test sandbox
    assert!(review.revalidate_paths(&scan.settings).is_err());
    assert!(FinderBatch::original_path_absent(&review.items[0]).unwrap());
    assert_eq!(
        fs::read(home.join(&container)).unwrap(),
        b"keep my synthetic data"
    );
    fs::rename(&trash, &bundle).unwrap();
    assert!(bundle.exists());
    put(
        &bundle,
        "Contents/added-after-review.txt",
        b"changed bundle",
    );
    assert!(
        review
            .revalidate(&scan, &scan.settings, &[], &cancel)
            .is_err()
    );
    assert!(run(&root).index.find(&bundle).is_some());
}

#[test]
#[ignore = "requires native FSEvents delivery"]
fn native_events_invalidate_the_watched_scope() {
    let root = tempfile::tempdir().unwrap();
    let root = platform::canonical(root.path()).unwrap();
    fs::create_dir_all(root.join("nested")).unwrap();
    let (wake, events) = std::sync::mpsc::sync_channel(1);
    let watch = growth::watch::Watch::notifying(
        std::slice::from_ref(&root),
        &[],
        Some(Box::new(move || {
            let _ = wake.try_send(());
        })),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let start = Instant::now();
    put(&root, "nested/observed.txt", b"event");
    events.recv_timeout(Duration::from_secs(9)).unwrap();
    assert!(watch.generation() > 0);
    println!(
        "Native FSEvents delivered the nested change in {} ms",
        start.elapsed().as_millis()
    );
    drop(watch);
    // FSEvents releases the callback context after draining its dispatch queue.
    let deadline = Instant::now() + Duration::from_secs(5);
    while events
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .is_ok()
    {}
    assert!(matches!(
        events.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    ));
}

#[test]
#[ignore = "requires an isolated synthetic GDU benchmark fixture"]
fn measures_large_workspace_and_snapshot_comparison() {
    let root = std::path::PathBuf::from(std::env::var_os("OPEN_GDU_QUERY_FIXTURE").unwrap());
    let scan = run(&root);
    let baseline = history::save(&scan).unwrap();
    let cancel = AtomicBool::new(false);
    let mut workspace_ms = Vec::new();
    let mut compare_ms = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        workspace::analyse(&scan.index, &cancel).unwrap();
        workspace_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        let start = Instant::now();
        let result = history::compare_checked(&scan, &baseline, &cancel).unwrap();
        compare_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(result.allocation, 0);
        assert_eq!(result.counts, [0; 4]);
    }
    for (name, series) in [
        ("Workspace", &mut workspace_ms),
        ("Comparison", &mut compare_ms),
    ] {
        series.sort_by(f64::total_cmp);
        println!(
            "{name}, {} GDU entries: median {:.2} ms, range {:.2}–{:.2} ms",
            scan.index.nodes.len(),
            series[2],
            series[0],
            series[4]
        );
    }
}
