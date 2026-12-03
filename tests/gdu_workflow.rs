#[cfg(unix)]
use open_gdu::operations;
#[cfg(target_os = "macos")]
use open_gdu::operations::Method;
use open_gdu::{
    analytics::{self, Filter},
    duplicates, gdu,
    model::{Index, Settings},
    platform,
};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use tempfile::tempdir;

fn put(path: &Path, content: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn run(root: &Path, settings: Settings) -> gdu::Scan {
    gdu::scan(
        vec![root.to_owned()],
        settings,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap()
}

#[test]
fn cleanup_age_presets_share_one_cutoff_and_require_a_known_date() {
    let root = Path::new("/Downloads");
    let now = 1_800_000_000;
    let cutoff = now - 90 * open_gdu::model::DAY;
    let export = serde_json::json!([1, 2, {"progname":"gdu","progver":gdu::VERSION},
        [{"name":root}, {"name":"old.pkg","mtime":cutoff - 1},
         {"name":"boundary.dmg","mtime":cutoff}, {"name":"unknown.dmg"},
         {"name":"large.bin","dsize":1_u64 << 30}]]);
    let mut index = Index::default();
    index.ingest(export.to_string().as_bytes(), root).unwrap();
    for preset in [0, 3] {
        assert!(analytics::opportunity_at(&index, 1, preset, now));
        assert!(!analytics::opportunity_at(&index, 2, preset, now));
        assert!(analytics::opportunity_at(&index, 2, preset, now + 1));
        assert!(!analytics::opportunity_at(&index, 3, preset, now));
    }
    assert!(analytics::opportunity_at(&index, 4, 1, now));
}

#[test]
fn unavailable_location_preserves_accessible_results_and_records_partial_coverage() {
    let fixture = tempdir().unwrap();
    let parent = platform::canonical(fixture.path()).unwrap();
    let available = parent.join("available");
    put(&available.join("sample.txt"), b"fixture");
    let missing = parent.join("detached");
    let scan = gdu::scan(
        vec![missing.clone(), available.clone()],
        Settings::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(scan.roots.as_slice(), std::slice::from_ref(&available));
    assert_eq!(scan.exports.len(), 1);
    assert_eq!(scan.capacity.len(), 1);
    assert_eq!(scan.index.roots.len(), 1);
    assert!(scan.index.find(&available.join("sample.txt")).is_some());
    assert!(scan.skipped_mounts.contains(&missing));
    assert!(scan.warnings.iter().any(|w| w.contains("detached")));
    let failures = gdu::scan(
        vec![missing, parent.join("also absent")],
        Settings::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .err()
    .unwrap()
    .to_string();
    assert!(failures.contains("detached") && failures.contains("also absent"));
}

#[cfg(unix)]
#[test]
fn scan_rejects_a_location_that_disappears_before_indexing() {
    let fixture = tempdir().unwrap();
    let parent = platform::canonical(fixture.path()).unwrap();
    let root = parent.join("original");
    put(&root.join("sample.txt"), b"disposable");
    let moved = parent.join("moved");
    let result = gdu::scan(
        vec![root.clone()],
        Settings::default(),
        &AtomicBool::new(false),
        |notice| {
            if notice.starts_with("Indexing ·") {
                fs::rename(&root, &moved).unwrap();
            }
        },
    );
    let error = result
        .err()
        .expect("the vanished root must invalidate the scan");
    assert!(error.to_string().contains("moved or disconnected"));
    assert_eq!(fs::read(moved.join("sample.txt")).unwrap(), b"disposable");
}

#[cfg(target_os = "macos")]
#[test]
fn finder_review_lists_the_exact_file_and_folder_without_changes() {
    use operations::FinderReview;

    let scratch = tempdir().unwrap();
    let root = platform::canonical(scratch.path()).unwrap();
    let folder = root.join("Review folder");
    let file = folder.join("résumé.txt");
    put(&file, b"synthetic document");
    put(&folder.join(".hidden"), b"synthetic hidden item");
    let scan = run(&root, Settings::default());
    let cancel = AtomicBool::new(false);
    let protected = Settings {
        protected: vec![Path::new("/System/Volumes/Data").join(folder.strip_prefix("/").unwrap())],
        ..Settings::default()
    };
    assert!(
        FinderReview::prepare(
            &scan,
            scan.index.find(&file).unwrap(),
            &protected,
            None,
            &cancel,
        )
        .unwrap_err()
        .to_string()
        .contains("excluded or protected")
    );
    let prepare = |path| {
        FinderReview::prepare(
            &scan,
            scan.index.find(path).unwrap(),
            &scan.settings,
            None,
            &cancel,
        )
    };

    let selected = prepare(&file).unwrap();
    assert_eq!(selected.path, file);
    assert!(!selected.folder);
    assert_eq!(selected.entries.len(), 1);
    assert_eq!(
        selected.allocated,
        scan.index.get(selected.entries.start).a.allocated
    );
    selected.revalidate(&scan.settings).unwrap();

    let selected = prepare(&folder).unwrap();
    assert_eq!(selected.path, folder);
    assert!(selected.folder);
    assert_eq!(selected.entries.len(), 3);
    assert!(selected.entries.contains(&scan.index.find(&file).unwrap()));
    selected.revalidate(&scan.settings).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"synthetic document");

    put(&folder.join("new-after-review.txt"), b"added fixture");
    assert!(selected.revalidate(&scan.settings).is_err());
    let selected = prepare(&file).unwrap();
    fs::rename(&file, folder.join("previous.txt")).unwrap();
    put(&file, b"replacement fixture");
    assert!(selected.revalidate(&scan.settings).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn finder_review_blocks_protected_descendants_links_and_retained_copies() {
    use operations::FinderReview;

    let scratch = tempdir().unwrap();
    let root = platform::canonical(scratch.path()).unwrap();
    let folder = root.join("Review folder");
    let retained = folder.join("keep.txt");
    let protected = root.join("Protected folder");
    let source = root.join("original.txt");
    put(&retained, b"retained");
    put(&protected.join(".ssh/key.txt"), b"synthetic protected item");
    put(&source, b"linked fixture");
    let symbolic_link = root.join("symbolic-link.txt");
    let hard_link = root.join("hard-link.txt");
    std::os::unix::fs::symlink(&source, &symbolic_link).unwrap();
    fs::hard_link(&source, &hard_link).unwrap();
    let scan = run(&root, Settings::default());
    let cancel = AtomicBool::new(false);
    let prepare = |path: &Path, settings: &Settings, retain| {
        FinderReview::prepare(
            &scan,
            scan.index.find(path).unwrap(),
            settings,
            retain,
            &cancel,
        )
    };

    for path in [&root, &protected, &source, &hard_link, &symbolic_link] {
        assert!(
            prepare(path, &scan.settings, None).is_err(),
            "{}",
            path.display()
        );
    }
    let retained_id = scan.index.find(&retained).unwrap();
    assert!(prepare(&folder, &scan.settings, Some(retained_id)).is_err());
    assert!(prepare(&retained, &scan.settings, Some(retained_id)).is_err());
    let settings = Settings {
        protected: vec![retained],
        ..Settings::default()
    };
    assert!(prepare(&folder, &settings, None).is_err());
    assert!(
        prepare(&folder, &scan.settings, None)
            .unwrap()
            .revalidate(&settings)
            .is_err()
    );
}

#[test]
fn age_plot_preserves_every_dated_point_and_reports_undated_allocation() {
    let scratch = tempdir().unwrap();
    let root = platform::canonical(scratch.path()).unwrap();
    let mut records = vec![serde_json::json!({"name": root})];
    let name = |i| {
        if i < 4000 {
            format!("sample-{i}")
        } else {
            format!("entry-{i}")
        }
    };
    for i in 0..4600u64 {
        records.push(serde_json::json!({
            "name": name(i),
            "dsize": if i == 3 { 0 } else { i + 100 },
            "mtime": match i { 9 => 1, 700 => 1_900_000_000, _ => 1_700_000_000 + i },
        }));
    }
    records.push(serde_json::json!({"name": "undated", "dsize": 9000}));
    let export = serde_json::to_vec(&serde_json::json!([
        1, 2, {"progname": "gdu", "progver": gdu::VERSION}, records
    ]))
    .unwrap();
    let mut index = Index::default();
    index.ingest(export.as_slice(), &root).unwrap();
    let mut filter = Filter {
        global: true,
        chart: true,
        query: "sample-".into(),
        ..Filter::default()
    };
    let cancel = AtomicBool::new(false);
    let small = analytics::query(&index, &filter, &cancel).unwrap();
    assert_eq!(small.ids.len(), 4000);
    assert_eq!(small.spatial.unwrap().summary().unwrap().count, 4000);

    filter.query.clear();
    let large = analytics::query(&index, &filter, &cancel).unwrap();
    assert_eq!(large.ids.len(), 4601);
    let map = large.spatial.unwrap();
    assert_eq!(map.undated, 1);
    assert_eq!(map.undated_bytes, 9000);
    let summary = map.summary().unwrap();
    assert_eq!(summary.count, 4600);
    assert_eq!(summary.bounds.time, [1, 1_900_000_000]);
    assert_eq!(summary.bounds.bytes, [0, 4699]);
    for budget in [1, 32, 512, 5000] {
        let time = summary.bounds.time;
        let cells = map.bins(summary.bounds, budget, |at, _| {
            (((at - time[0]) as f64 / (time[1] - time[0]) as f64 * budget as f64) as usize)
                .min(budget - 1)
        });
        assert!(cells.len() <= budget);
        assert_eq!(
            cells.iter().map(|cell| cell.count).sum::<u32>(),
            summary.count
        );
        assert_eq!(
            cells.iter().map(|cell| cell.bytes).sum::<u64>(),
            summary.bytes
        );
    }
    let view = open_gdu::age_index::Bounds {
        time: [1_700_004_000, 1_700_004_599],
        bytes: [4200, 4400],
    };
    let selected = map.select(view, &cancel).unwrap();
    assert_eq!(selected.len(), 201);
    assert_eq!(map.bins(view, 1, |_, _| 0)[0].count, 201);
}

#[test]
fn mixed_age_rows_groups_and_clusters_reconcile_with_the_gdu_root() {
    use open_gdu::age_clusters::{self, Dimension};
    use open_gdu::analytics::{DateField, GroupBy};
    let root = Path::new("/fixture");
    let export = serde_json::json!([1, 2, {"progname":"gdu","progver":gdu::VERSION},
        [{"name":root,"dsize":104,"mtime":100},
         [{"name":"Example.app","dsize":68,"mtime":90},
          {"name":"first","dsize":64,"ino":7,"hlnkc":true,"mtime":-300}],
         {"name":"alias","dsize":64,"ino":7,"hlnkc":true,"mtime":0},
         [{"name":"unread","dsize":8,"read_error":true}],
         {"name":"bad-date","dsize":24,"mtime":1700000000000_i64} ]
    ]);
    let mut index = Index::default();
    index.ingest(export.to_string().as_bytes(), root).unwrap();
    index.finish(&Settings::default(), vec![]).unwrap();
    let cancel = AtomicBool::new(false);
    let mut filter = Filter::default();
    filter.preset(0);
    filter.include_roots = true;
    filter.group = GroupBy::Month;
    let rows = analytics::query(&index, &filter, &cancel).unwrap();
    let data = rows.spatial.as_ref().unwrap();
    let summary = data.summary().unwrap();
    assert_eq!(rows.ids.len(), index.nodes.len());
    assert_eq!(summary.count as usize + data.undated, rows.ids.len());
    assert_eq!((data.undated, data.undated_bytes), (2, 32));
    assert_eq!(summary.bytes + data.undated_bytes, index.summary.allocated);
    assert_eq!(rows.groups.iter().map(|g| g.3.unwrap()).sum::<u64>(), 104);
    assert_eq!(index.summary.errors.len(), 1);
    assert_eq!(summary.bounds.time, [-300, 100]);
    let groups = age_clusters::build(
        age_clusters::Input {
            index: &index,
            ids: &rows.ids,
            date_field: DateField::Modified,
            metadata_dates: None,
            observed_categories: None,
            dimension: Dimension::Applications,
            rules: &[],
            duplicates: None,
            applications: &[],
            home: None,
        },
        &cancel,
    )
    .unwrap();
    let app = groups.iter().find(|g| g.name == "Example.app").unwrap();
    assert_eq!((app.members.len(), app.allocated), (2, 68));
    assert_eq!(groups.iter().map(|g| g.allocated).sum::<u64>(), 104);
    filter.kind = 2;
    let folders = analytics::query(&index, &filter, &cancel).unwrap();
    let spatial = folders.spatial.unwrap();
    assert_eq!(folders.ids.len(), 3);
    assert_eq!(spatial.summary().unwrap().bytes + spatial.undated_bytes, 16);
}

#[test]
fn calendar_fit_retains_an_isolated_historical_date_in_full_history() {
    let mut items = vec![serde_json::json!({"name":"/fixture"})];
    for i in 0..500 {
        items.push(serde_json::json!({"name":format!("entry-{i}"),
            "mtime": if i == 0 { -315619200 } else { 1700000000 + i }, "dsize": 16 }));
    }
    let export = serde_json::json!([1,2,{"progname":"gdu","progver":gdu::VERSION},items]);
    let mut index = Index::default();
    index
        .ingest(export.to_string().as_bytes(), Path::new("/fixture"))
        .unwrap();
    let rows = analytics::query(
        &index,
        &Filter {
            global: true,
            chart: true,
            ..Default::default()
        },
        &AtomicBool::new(false),
    )
    .unwrap();
    let spatial = rows.spatial.unwrap();
    assert_eq!(
        spatial.summary().unwrap().bounds.time,
        [-315619200, 1700000499]
    );
    assert!(spatial.calendar().unwrap()[0] >= 1700000000);
    assert_eq!(spatial.summary().unwrap().count, 500);
}

#[test]
fn age_clusters_use_evidence_and_preserve_file_counts_and_allocation() {
    use open_gdu::{
        age_clusters::{Dimension, Input, build},
        analytics::DateField,
    };
    let work = tempdir().unwrap();
    let root = platform::canonical(work.path()).unwrap();
    for name in [
        "Example.app/Contents/example.bin",
        "Library/Caches/com.example.test/cache",
        "project/Cargo.toml",
        "project/src/main.rs",
        "project/datasets/test.parquet",
        ".codex/sessions/test.jsonl",
        "shared/same.png",
        "shared/backup.png",
        "outside/custom.gguf",
    ] {
        put(&root.join(name), b"synthetic");
    }
    let scan = run(&root, Settings::default());
    let index = &scan.index;
    let ids: Vec<_> = index.ids().filter(|&id| !index.get(id).folder).collect();
    let mut report = duplicates::Report::default();
    for (copy, path) in ["shared/same.png", "shared/backup.png"]
        .into_iter()
        .enumerate()
    {
        report
            .membership
            .insert(index.find(&root.join(path)).unwrap(), (0, copy));
    }
    let installed = [open_gdu::inventory::Application {
        name: "Example".into(),
        identifier: "com.example.test".into(),
        location: Some(root.join("Example.app")),
        ..Default::default()
    }];
    let cancel = AtomicBool::new(false);
    for dimension in Dimension::ALL {
        let groups = build(
            Input {
                index,
                ids: &ids,
                date_field: DateField::Modified,
                metadata_dates: None,
                observed_categories: None,
                dimension,
                rules: &[],
                duplicates: Some(&report),
                applications: &installed,
                home: Some(&root),
            },
            &cancel,
        )
        .unwrap();
        let mut members: Vec<_> = groups
            .iter()
            .flat_map(|group| group.members.iter().copied())
            .collect();
        members.sort_unstable();
        assert_eq!(members, ids, "{dimension:?}");
        assert_eq!(
            groups.iter().map(|g| g.allocated).sum::<u64>(),
            ids.iter()
                .map(|&id| index.get(id).a.counted_allocation())
                .sum::<u64>(),
            "{dimension:?}"
        );
        if dimension == Dimension::Cohorts {
            assert!(groups.iter().any(|g| {
                g.name.starts_with("Duplicate group 1 · <1 MiB · 0–30 days") && g.members.len() == 2
            }));
        }
        if matches!(dimension, Dimension::Duplicates | Dimension::Hybrid) {
            let group = groups
                .iter()
                .find(|g| g.name == "Duplicate group 1")
                .unwrap();
            assert_eq!(group.members.len(), 2);
        }
        if dimension == Dimension::Providers {
            assert!(groups.iter().any(|g| g.name == "Codex"));
        }
        if dimension == Dimension::Applications {
            assert!(
                groups
                    .iter()
                    .any(|g| g.name == "Example" && g.members.len() == 2)
            );
        }
    }
    cancel.store(true, Ordering::Relaxed);
    assert!(
        build(
            Input {
                index,
                ids: &ids,
                date_field: DateField::Modified,
                metadata_dates: None,
                observed_categories: None,
                dimension: Dimension::Folders,
                rules: &[],
                duplicates: None,
                applications: &[],
                home: None
            },
            &cancel
        )
        .is_err()
    );
}

#[test]
fn export_ingestion_is_iterative_and_rejects_partial_input() {
    let scratch = tempdir().unwrap();
    let root = platform::canonical(scratch.path()).unwrap();
    let mut export = format!(
        "[1,2,{{\"progname\":\"gdu\",\"progver\":\"{}\"}},[{{\"name\":{},\"dsize\":4096,\"asize\":10,\"items\":1026}},",
        gdu::VERSION,
        serde_json::to_string(&root).unwrap()
    );
    for _ in 0..1024 {
        export.push_str("[{\"name\":\"level\"},");
    }
    export.push_str("{\"name\":\".hidden\",\"dsize\":4096,\"asize\":10}");
    export.extend(std::iter::repeat_n(']', 1026));
    let mut index = Index::default();
    index.ingest(export.as_bytes(), &root).unwrap();
    assert_eq!(index.nodes.len(), 1026);
    assert_eq!(index.get(0).end, 1026);
    assert_eq!(index.label(1025), ".hidden");
    assert!(
        index
            .ingest(&export.as_bytes()[..export.len() - 1], &root)
            .is_err()
    );
    assert_eq!((index.nodes.len(), index.roots.len()), (1026, 1));
    assert!(
        index
            .ingest_checked(export.as_bytes(), &root, &AtomicBool::new(true))
            .is_err()
    );
    assert_eq!((index.nodes.len(), index.roots.len()), (1026, 1));
}

#[test]
fn export_records_keep_escapes_and_unknown_fields_across_buffer_boundaries() {
    let root = Path::new("/fixture");
    let name = "résumé [a, b] \"quoted\".txt";
    let json = serde_json::to_vec(&serde_json::json!([
        1, 2, {"progname":"gdu","progver":gdu::VERSION},
        [{"name":root,"items":3,"dsize":8192,"asize":45},
            {"name":name,"asize":32,"dsize":4096,
             "extra":{"nested":["a brace }",["backslash \\", {"ignored":"{[]}"}]]}},
            {"name":".hidden","asize":13,"dsize":4096}]
    ]))
    .unwrap();
    for capacity in [1, 7, 64, 128, 4096] {
        let mut index = Index::default();
        index
            .ingest(
                std::io::BufReader::with_capacity(capacity, json.as_slice()),
                root,
            )
            .unwrap();
        index.finish(&Settings::default(), Vec::new()).unwrap();
        assert_eq!(index.label(1), name);
        assert_eq!(index.label(2), ".hidden");
        assert_eq!(index.get(1).a.allocated, 4096);
        assert_eq!(index.summary.apparent, 45);
        assert_eq!(index.summary.allocated, 8192);
        assert_eq!(index.summary.files, 2);
        assert_eq!(index.get(1).rule.label(), "Inferred from file extension");
        let partial = &json[..json.len() - 14];
        assert!(
            index
                .ingest(std::io::BufReader::with_capacity(capacity, partial), root)
                .is_err()
        );
        assert_eq!((index.nodes.len(), index.roots.len()), (3, 1));
    }
}

#[test]
fn gdu_allocations_and_scan_metadata_match_official_json() {
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let name = p.join("Résumé_日本/evidence.txt");
    put(&name, &vec![42; 41_000]);
    fs::hard_link(&name, p.join("alias.txt")).unwrap();
    let sparse = p.join("sparse.bin");
    fs::File::create(&sparse)
        .unwrap()
        .set_len(12 << 20)
        .unwrap();
    let long = p
        .join("long")
        .join("a".repeat(180))
        .join("b".repeat(180))
        .join("c".repeat(100))
        .join("note.txt");
    put(&long, b"long");
    let excluded = p.join("Exclude [me]");
    put(&excluded.join("ignore.txt"), b"excluded");
    let scan = run(
        &p,
        Settings {
            exclusions: vec![excluded.clone()],
            ..Settings::default()
        },
    );
    let index = &scan.index;
    let mut bytes = Vec::new();
    flate2::read::MultiGzDecoder::new(fs::File::open(&scan.exports[0]).unwrap())
        .read_to_end(&mut bytes)
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        index.summary.allocated,
        value[3][0]["dsize"].as_u64().unwrap()
    );
    assert_eq!(
        index.summary.apparent,
        value[3][0]["asize"].as_u64().unwrap()
    );
    assert_eq!(
        index.summary.categories.iter().map(|p| p.1).sum::<u64>(),
        index.summary.allocated
    );
    assert_eq!(
        index
            .ids()
            .map(|id| index.direct_allocation(id))
            .sum::<u64>(),
        index.summary.allocated
    );
    assert!(index.find(&excluded).is_none());
    assert_eq!(index.get(index.find(&name).unwrap()).a.apparent, 41_000);
    assert!(index.get(index.find(&name).unwrap()).a.hlnkc);
    let linked = [&name, &p.join("alias.txt")].map(|path| &index.get(index.find(path).unwrap()).a);
    assert_eq!(
        linked.iter().map(|a| a.counted_allocation()).sum::<u64>(),
        linked[0].allocated,
    );
    assert_ne!(linked[0].duplicate_link, linked[1].duplicate_link);
    assert_eq!(index.get(index.find(&sparse).unwrap()).a.apparent, 12 << 20);
    assert!(index.find(&long).is_some());
}

#[test]
fn folder_scope_keeps_hidden_files_and_rejects_overlaps() {
    let fixture = tempdir().unwrap();
    let root = platform::canonical(fixture.path()).unwrap();
    let left = root.join("left");
    let right = root.join("right");
    let hidden = left.join(".hidden/deeper/検査.txt");
    put(&hidden, b"hidden fixture");
    put(&right.join("other.txt"), b"second root fixture");
    let scope = |roots| gdu::scan(roots, Settings::default(), &AtomicBool::new(false), |_| {});
    let scan = scope(vec![left.clone(), right.clone(), left.clone()]).unwrap();
    assert_eq!(scan.roots, [left.clone(), right]);
    assert!(scan.index.find(&hidden).is_some());
    let overlapping = scope(vec![left.clone(), left.join(".hidden")]);
    assert!(overlapping.err().unwrap().to_string().contains("overlap"));
}

#[test]
fn cancellation_after_engine_start_leaves_no_partial_scan() {
    use std::sync::atomic::Ordering;
    let fixture = tempdir().unwrap();
    let root = platform::canonical(fixture.path()).unwrap();
    put(&root.join("file.txt"), b"scan cancellation fixture");
    let cancelled = AtomicBool::new(false);
    let result = gdu::scan(vec![root], Settings::default(), &cancelled, |stage| {
        if stage.starts_with("Applying GDU cleanup rules") {
            cancelled.store(true, Ordering::Relaxed);
        }
    });
    assert!(cancelled.load(Ordering::Relaxed));
    assert!(format!("{:#}", result.err().unwrap()).contains("Cancelled"));
}

#[cfg(target_os = "macos")]
#[test]
fn duplicate_verification_distinguishes_links_and_enforces_keepers() {
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let one = p.join("Documents/a.txt");
    let two = p.join("Downloads/b.txt");
    let other = p.join("Documents/not_a_match.txt");
    let source = vec![5u8; 180_000];
    put(&one, &source);
    put(&two, &source);
    let mut mismatch = source.clone();
    mismatch[87_000] = 4;
    put(&other, &mismatch);
    let links = p.join("links/first.txt");
    put(&links, &source);
    fs::hard_link(links, p.join("links/second.txt")).unwrap();
    let scan = run(&p, Settings::default());
    let cancel = AtomicBool::new(false);
    let report = duplicates::find(&scan.index, &scan.settings, &cancel, |_| {}).unwrap();
    assert_eq!(report.groups.len(), 1);
    let group = &report.groups[0];
    assert_eq!(group.files.len(), 2);
    assert_eq!(group.files[0].path, one);
    assert_eq!(group.files[1].path, two);
    assert_eq!(report.hard_links, 2);
    let keeper = group.files[0].id;
    let copy = group.files[1].id;
    let prepare = |id| {
        operations::FinderBatch::prepare(
            &scan,
            &[id],
            id,
            &scan.settings,
            &[keeper],
            Method::Trash,
            &cancel,
        )
    };
    assert!(prepare(keeper).is_err());
    let batch = prepare(copy).unwrap();
    let mut bookmarks = std::collections::BTreeMap::from([(
        copy,
        operations::Target::verified_copy(&group.files[1]),
    )]);
    let folder = two.parent().unwrap();
    let folder_id = scan.index.find(folder).unwrap();
    let mut new_keeper = report.clone();
    new_keeper.set_keeper(0, copy);
    let mut wrong_file = report.clone();
    std::sync::Arc::make_mut(&mut wrong_file.groups[0]).files[1].fingerprint =
        group.files[0].fingerprint.clone();
    for nested in [false, true] {
        if nested {
            bookmarks.insert(
                folder_id,
                operations::Target::bookmark(folder.to_owned(), 0, true, "Selected folder".into()),
            );
        }
        let basket = operations::FinderBatch::prepare_basket(
            &scan,
            &bookmarks,
            &scan.settings,
            &[keeper],
            Method::Trash,
            &cancel,
        )
        .unwrap();
        assert_eq!(basket.overlapping, usize::from(nested));
        assert_eq!(
            basket
                .confirm_duplicate_copies(&report, &cancel)
                .unwrap()
                .len(),
            1
        );
        for stale in [
            None,
            Some(&duplicates::Report::default()),
            Some(&new_keeper),
            Some(&wrong_file),
        ] {
            assert!(basket.confirm_duplicate_copies(stale, &cancel).is_err());
        }
        // Exercise the final local action on a disposable target with missing evidence.
        assert!(
            basket
                .remove_here(&scan, &scan.settings, &[keeper], None, &cancel, "")
                .is_err()
        );
        assert!(two.exists() && one.exists());
    }
    let keepers = batch.confirm_duplicate_copies(&report, &cancel).unwrap();
    assert_eq!(keepers.len(), 1);
    operations::FinderBatch::revalidate_duplicate_keepers(&keepers).unwrap();
    assert!(
        batch
            .confirm_duplicate_copies(&report, &AtomicBool::new(true))
            .is_err()
    );
    fs::OpenOptions::new()
        .append(true)
        .open(&one)
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    batch.revalidate_paths(&scan.settings).unwrap();
    assert!(operations::FinderBatch::revalidate_duplicate_keepers(&keepers).is_err());
    assert!(batch.confirm_duplicate_copies(&report, &cancel).is_err());
    assert!(two.exists());
}

#[cfg(unix)]
#[test]
fn unreadable_link_and_replacement_are_safe() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let locked = p.join("locked");
    let path = p.join("normal/path.txt");
    put(&path, b"old");
    put(&locked.join("invisible.txt"), b"test");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    symlink(&locked, p.join("alias")).unwrap();
    let scan = run(&p, Settings::default());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        assert!(
            scan.index
                .get(scan.index.find(&locked).unwrap())
                .a
                .read_error
        );
    }
    assert!(
        scan.index
            .get(scan.index.find(&p.join("alias")).unwrap())
            .a
            .notreg
    );
    let selection = operations::FinderReview::prepare(
        &scan,
        scan.index.find(&path).unwrap(),
        &scan.settings,
        None,
        &AtomicBool::new(false),
    )
    .unwrap();
    fs::rename(p.join("normal"), p.join("redirected")).unwrap();
    symlink(p.join("redirected"), p.join("normal")).unwrap();
    assert!(selection.revalidate(&scan.settings).is_err());
    assert!(p.join("redirected/path.txt").exists());
}

#[test]
fn scan_cancellation_and_index_reload() {
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    put(&p.join("résumé.txt"), b"content");
    let result = gdu::scan(
        vec![p.clone()],
        Settings::default(),
        &AtomicBool::new(true),
        |_| {},
    );
    assert!(
        result
            .err()
            .unwrap()
            .to_string()
            .to_lowercase()
            .contains("cancelled")
    );
    let scan = run(&p, Settings::default());
    let mut reloaded = Index::default();
    reloaded
        .ingest_export(
            fs::File::open(&scan.exports[0]).unwrap(),
            &p,
            &AtomicBool::new(false),
        )
        .unwrap();
    reloaded.finish(&Settings::default(), Vec::new()).unwrap();
    assert_eq!(reloaded.summary.allocated, scan.index.summary.allocated);
    let filter = Filter {
        query: "RÉSUMÉ".into(),
        ..Filter::default()
    };
    assert_eq!(
        analytics::query(&reloaded, &filter, &AtomicBool::new(false))
            .unwrap()
            .ids
            .len(),
        1
    );
}

#[test]
fn upstream_cleanup_is_consumed() {
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    put(&p.join("app/Cargo.toml"), b"[package]\nname = 'sample'");
    let path = p.join("app/target/cache.dat");
    put(&path, &[1; 8192]);
    let scan = run(&p, Settings::default());
    let id = scan.index.find(&path).unwrap();
    let classification = scan
        .index
        .get(id)
        .cleanup
        .expect("upstream build artifact tag");
    assert_eq!(
        scan.index.matches[classification as usize].category,
        "build-artifact"
    );
}

#[test]
fn native_filters_and_bulk_match_attachment_keep_all_paths() {
    let root = tempdir().unwrap();
    let root = platform::canonical(root.path()).unwrap();
    for i in 0..192 {
        put(
            &root.join(format!("models/weight-{i:03}.gguf")),
            b"synthetic model",
        );
    }
    put(&root.join("README"), b"extensionless fixture");
    put(
        &root.join("data.exampleformat"),
        b"undeclared format fixture",
    );
    let scan = run(&root, Settings::default());
    assert_eq!(scan.index.matches.len(), 192);
    let filter = Filter {
        native_category: Some("ml-model"),
        ..Filter::default()
    };
    let rows = analytics::query(&scan.index, &filter, &AtomicBool::new(false)).unwrap();
    assert_eq!(rows.ids.len(), 192);
    for (name, category) in [
        ("README", "Extensionless files"),
        ("data.exampleformat", "Other file formats"),
    ] {
        let node = scan.index.get(scan.index.find(&root.join(name)).unwrap());
        assert_eq!(scan.index.category(node.category), category);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn apfs_reflinks_are_independent_with_cautious_allocation_estimates() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let source = p.join("source.txt");
    let clone = p.join("cloned.txt");
    put(&source, &vec![37u8; 2 << 20]);
    let c_source = CString::new(source.as_os_str().as_bytes()).unwrap();
    let c_clone = CString::new(clone.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::clonefile(c_source.as_ptr(), c_clone.as_ptr(), 0) },
        0,
        "APFS clonefile failed: {}",
        std::io::Error::last_os_error()
    );
    let scan = run(&p, Settings::default());
    let report =
        duplicates::find(&scan.index, &scan.settings, &AtomicBool::new(false), |_| {}).unwrap();
    assert_eq!(report.groups.len(), 1);
    assert_ne!(
        report.groups[0].files[0].fingerprint.identity,
        report.groups[0].files[1].fingerprint.identity
    );
    assert_eq!(report.groups[0].files.len(), 2);
    assert_eq!(report.groups[0].apparent, 2 << 20);
}

#[test]
fn history_combines_same_named_categories_and_handles_legacy_collisions() {
    use open_gdu::{history::Snapshot, model::CustomCategory};
    let root = tempdir().unwrap();
    let dir = platform::canonical(root.path()).unwrap();
    let mut settings = Settings::default();
    for (folder, size) in [("one", 65536), ("two", 131072)] {
        let prefix = dir.join(folder);
        put(&prefix.join("sample.bin"), &vec![7; size]);
        settings.categories.push(CustomCategory {
            prefix,
            name: "Images".into(),
        });
    }
    let scan = run(&dir, settings);
    let snapshot = Snapshot::measurement(&scan, &[]);
    let sum = scan
        .index
        .summary
        .categories
        .iter()
        .filter(|(id, _)| scan.index.category(*id) == "Images")
        .map(|(_, bytes)| bytes)
        .sum::<u64>();
    assert!(sum > 0);
    assert_eq!(snapshot.category_bytes("Images"), Some(sum));
    let mut old = serde_json::to_value(snapshot).unwrap();
    old.as_object_mut().unwrap().remove("category_names_summed");
    let legacy: Snapshot = serde_json::from_value(old).unwrap();
    assert_eq!(legacy.category_bytes("Images"), None);
    assert_eq!(legacy.category_bytes("Never observed"), Some(0));
}

#[test]
fn measured_snapshot_changes_follow_gdu_allocation() {
    use open_gdu::history::{Snapshot, compare};
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let file = p.join("folder/capacity.txt");
    put(&file, &vec![2; 14 << 20]);
    let first = run(&p, Settings::default());
    let snapshot = Snapshot {
        roots: first.roots.clone(),
        bytes: first.index.summary.allocated,
        complete: true,
        exports: first.exports.clone(),
        ..Default::default()
    };
    fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(&vec![3; 4 << 20])
        .unwrap();
    let latest = run(&p, Settings::default());
    let changes = compare(&latest, &snapshot).unwrap();
    assert_eq!(changes.files, vec![(file.clone(), 4 << 20)]);
    assert_eq!(changes.dirs, vec![(p.join("folder"), 4 << 20)]);

    // Existing snapshots use the same upstream export without gzip.
    let mut decoder =
        flate2::read::MultiGzDecoder::new(fs::File::open(&snapshot.exports[0]).unwrap());
    let plain = tempdir().unwrap();
    let path = plain.path().join("0.json");
    std::io::copy(&mut decoder, &mut fs::File::create(&path).unwrap()).unwrap();
    let old_snapshot = Snapshot {
        exports: vec![path],
        ..snapshot
    };
    assert_eq!(
        compare(&latest, &old_snapshot).unwrap().files,
        vec![(file, 4 << 20)]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn duplicate_cache_reuses_stable_candidates_and_rechecks_same_size_edits() {
    use std::{fs::FileTimes, sync::atomic::AtomicUsize};
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let one = p.join("one.txt");
    let two = p.join("two.txt");
    let bytes = vec![53u8; 192_000];
    put(&one, &bytes);
    put(&two, &bytes);
    let scan = run(&p, Settings::default());
    let cancel = AtomicBool::new(false);
    let events = AtomicUsize::new(0);
    let cold = duplicates::verify(&scan.index, &scan.settings, &cancel, &|update| {
        if let duplicates::Update::Verified(group) = update {
            assert_eq!(group.files.len(), 2);
            events.fetch_add(1, Ordering::Relaxed);
        }
    })
    .unwrap();
    assert_eq!(events.load(Ordering::Relaxed), 1);
    assert_eq!(cold.cache_hits, 0);
    assert_eq!(cold.cache_queries, 2);
    let warm = duplicates::find(&scan.index, &scan.settings, &cancel, |_| {}).unwrap();
    assert_eq!(warm.groups.len(), 1);
    assert_eq!(warm.cache_hits, 2);
    assert_eq!(
        warm.bytes_read, 384_000,
        "cached matches still need byte comparison"
    );
    assert!(cold.bytes_read > warm.bytes_read);

    // Preserve the GDU size and mtime while changing the sampled middle block.
    let original_time = fs::metadata(&two).unwrap().modified().unwrap();
    let mut changed_bytes = bytes;
    changed_bytes[80_000] = 1;
    fs::write(&two, &changed_bytes).unwrap();
    fs::File::open(&two)
        .unwrap()
        .set_times(FileTimes::new().set_modified(original_time))
        .unwrap();
    let changed = duplicates::find(&scan.index, &scan.settings, &cancel, |_| {}).unwrap();
    assert!(changed.groups.is_empty());
    assert_eq!(changed.cache_hits, 1);
}

#[cfg(unix)]
#[test]
fn duplicate_scan_skips_symlinks_and_cancels_between_verified_groups() {
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    put(&p.join("one.txt"), b"abc");
    put(&p.join("two.txt"), b"abc");
    put(&p.join("more-one.txt"), b"defg");
    put(&p.join("more-two.txt"), b"defg");
    std::os::unix::fs::symlink(p.join("one.txt"), p.join("link.txt")).unwrap();
    let scan = run(&p, Settings::default());
    let cancel = AtomicBool::new(false);
    let report = duplicates::find(&scan.index, &scan.settings, &cancel, |_| {}).unwrap();
    assert_eq!(report.nonregular, 1);
    assert_eq!((report.groups.len(), report.membership.len()), (2, 4));
    let result = duplicates::verify(&scan.index, &scan.settings, &cancel, &|event| {
        if let duplicates::Update::Verified(_) = event {
            cancel.store(true, Ordering::Relaxed);
        }
    });
    assert!(matches!(result, Err(error) if error.to_string().contains("Cancelled")));
}

#[cfg(unix)]
#[test]
fn duplicate_scan_rejects_changes_while_other_groups_are_publishing() {
    let root = tempdir().unwrap();
    let p = platform::canonical(root.path()).unwrap();
    let set_a = p.join("01-b.txt");
    let set_b = p.join("02-b.txt");
    put(&p.join("01-a.txt"), b"abcd");
    put(&set_a, b"abcd");
    put(&p.join("02-a.txt"), b"abc");
    put(&set_b, b"abc");
    let scan = run(
        &p,
        Settings {
            sequential: true,
            ..Default::default()
        },
    );
    let cancel = AtomicBool::new(false);
    let count = std::sync::atomic::AtomicUsize::new(0);
    let report = duplicates::verify(&scan.index, &scan.settings, &cancel, &|update| {
        if let duplicates::Update::Verified(group) = update
            && count.fetch_add(1, Ordering::Relaxed) == 0
        {
            let other = if group.apparent == 4 { &set_b } else { &set_a };
            let mut file = fs::OpenOptions::new().append(true).open(other).unwrap();
            file.write_all(b"changed after the scan started").unwrap();
        }
    })
    .unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.skipped, 1);
}

#[test]
fn progress_totals_survive_root_changes_and_final_indexing() {
    use gdu::{ScanScope, Stage};
    use std::cell::RefCell;
    let fixture = tempdir().unwrap();
    let a = fixture.path().join("first · location");
    let b = fixture.path().join("second");
    put(&a.join("one.txt"), b"one");
    put(&b.join("two.txt"), b"two");
    put(&b.join("three.txt"), b"three");
    let updates = RefCell::new(Vec::new());
    let scan = gdu::scan_reporting(
        ScanScope::Locations(vec![a.clone(), b.clone()]),
        Settings::default(),
        &AtomicBool::new(false),
        |p| updates.borrow_mut().push(p),
    )
    .unwrap();
    let updates = updates.into_inner();
    let counts: Vec<u64> = updates.iter().filter_map(|p| p.discovered).collect();
    assert!(counts.windows(2).all(|pair| pair[0] <= pair[1]));
    let first = updates
        .iter()
        .find(|p| p.stage == Stage::Complete && p.location_number == 1)
        .unwrap();
    assert_eq!(
        first.location.as_deref(),
        Some(a.canonicalize().unwrap().as_path())
    );
    let second = updates
        .iter()
        .find(|p| p.stage == Stage::Starting && p.location_number == 2)
        .unwrap();
    assert_eq!(second.discovered, first.discovered);
    assert_eq!(second.locations, 2);
    assert_eq!(second.location_items, None);
    let final_update = updates.last().unwrap();
    assert_eq!(final_update.stage, Stage::Summaries);
    assert_eq!(final_update.location, None);
    assert_eq!(final_update.discovered, Some(scan.index.nodes.len() as u64));
}
