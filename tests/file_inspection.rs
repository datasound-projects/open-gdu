#![cfg(target_os = "macos")]

use open_gdu::{
    analytics::{self, DateField, Filter, GroupBy, Sort},
    gdu,
    inspection::{self, Content, Format},
    model::{Attributes, Index, Node, Settings, date, now},
    operations::{FinderBatch, Method},
    platform,
};
use std::{
    collections::HashMap,
    fs::{self, File},
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant, SystemTime},
};

fn scan(root: &Path) -> gdu::Scan {
    gdu::scan(
        vec![root.to_owned()],
        Settings::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap()
}

fn write(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

#[test]
fn expanded_browse_sorts_siblings_and_scopes_ranked_consumers() {
    let dir = tempfile::tempdir().unwrap();
    let root = platform::canonical(dir.path()).unwrap();
    write(&root.join("A/inside.txt"), b"small fixture");
    write(&root.join("B/outside.txt"), b"outside");
    let scan = scan(&root);
    let idx = &scan.index;
    let a = idx.find(&root.join("A")).unwrap();
    let b = idx.find(&root.join("B")).unwrap();
    let inside = idx.find(&root.join("A/inside.txt")).unwrap();
    let mut filter = Filter {
        parent: Some(idx.roots[0]),
        sort: Sort::Name,
        ..Default::default()
    };
    std::sync::Arc::make_mut(&mut filter.expanded).insert(a);
    let cancel = AtomicBool::new(false);
    assert_eq!(
        analytics::query(idx, &filter, &cancel)
            .unwrap()
            .ids
            .as_slice(),
        [a, inside, b]
    );
    assert_eq!(idx.ranked_descendants(a, &cancel).unwrap()[0], [inside]);
    std::sync::Arc::make_mut(&mut filter.expanded).clear();
    assert_eq!(
        analytics::query(idx, &filter, &cancel)
            .unwrap()
            .ids
            .as_slice(),
        [a, b]
    );
}

#[test]
fn file_sort_and_group_combinations_preserve_matches_and_measured_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let root = platform::canonical(dir.path()).unwrap();
    for (name, bytes) in [
        ("A/report.txt", 1),
        ("B/report.txt", 1),
        ("A/media.wav", 9000),
        ("B/empty", 0),
    ] {
        write(&root.join(name), &vec![b'a'; bytes]);
    }
    let scan = scan(&root);
    let index = &scan.index;
    let cancel = AtomicBool::new(false);
    let mut expected = ["A/report.txt", "B/report.txt", "A/media.wav", "B/empty"]
        .map(|path| index.find(&root.join(path)).unwrap());
    expected.sort_unstable();
    let bytes: u64 = expected.iter().map(|&id| index.get(id).a.allocated).sum();
    for group in [
        GroupBy::None,
        GroupBy::Day,
        GroupBy::Month,
        GroupBy::Year,
        GroupBy::Category,
        GroupBy::Location,
        GroupBy::Size,
    ] {
        for sort in Sort::ALL {
            for second in Sort::ALL {
                let filter = Filter {
                    global: true,
                    kind: 1,
                    group,
                    sort,
                    second,
                    ..Filter::default()
                };
                let rows = analytics::query(index, &filter, &cancel).unwrap();
                let mut ids = rows.ids.as_ref().clone();
                ids.sort_unstable();
                assert_eq!(ids, expected);
                if group != GroupBy::None {
                    assert_eq!(
                        rows.groups.iter().map(|g| g.2).sum::<usize>(),
                        expected.len()
                    );
                    assert_eq!(rows.groups.iter().map(|g| g.3.unwrap()).sum::<u64>(), bytes);
                } else if matches!(sort, Sort::Largest | Sort::Smallest) {
                    for pair in rows.ids.windows(2) {
                        let (a, b) = (index.get(pair[0]), index.get(pair[1]));
                        if matches!(sort, Sort::Largest) {
                            assert!(a.a.allocated >= b.a.allocated);
                        } else {
                            assert!(a.a.allocated <= b.a.allocated);
                        }
                        if a.a.allocated == b.a.allocated && matches!(second, Sort::Name) {
                            assert!(a.a.name <= b.a.name);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn formats_and_native_inspection_use_only_the_selected_scan_entries() {
    let temp = tempfile::tempdir().unwrap();
    let root = platform::canonical(temp.path()).unwrap();
    let doc = root.join("concealed-image.jpg");
    write(&doc, b"%PDF-1.4\nFixture\n");
    let yaml = root.join(".settings.yaml");
    write(&yaml, b"enabled: true\n");
    let video = root.join("sample.mov");
    write(&video, b"\0\0\0\x14ftypqt  \0\0\0\0");
    let bundle = root.join("Sample.app");
    write(&bundle.join("Contents/Info.plist"), br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleName</key><string>Fixture App</string><key>CFBundleIdentifier</key><string>test.fixture.bundle</string></dict></plist>"#);
    let file = root.join("résumé.txt");
    write(&file, b"Archive member\n");
    let binary = root.join("unknown-format.testdata");
    write(&binary, &[0, 6, 255, 72]);
    let zip = root.join("review.zip");
    assert!(
        Command::new("/usr/bin/zip")
            .current_dir(&root)
            .args(["-q", "review.zip", "résumé.txt"])
            .status()
            .unwrap()
            .success()
    );
    let targz = root.join("review.tar.gz");
    assert!(
        Command::new("/usr/bin/tar")
            .current_dir(&root)
            .args(["-czf", "review.tar.gz", "résumé.txt"])
            .status()
            .unwrap()
            .success()
    );
    let database = root.join("store.db");
    assert!(
        Command::new("/usr/bin/sqlite3")
            .arg(&database)
            .arg("CREATE TABLE analysis (value TEXT);")
            .status()
            .unwrap()
            .success()
    );
    let linked = root.join("redirect");
    std::os::unix::fs::symlink(&file, &linked).unwrap();
    let cloud = root.join("CloudStorage/placeholder.txt");
    write(&cloud, b"synthetic placeholder");
    let scanned = scan(&root);
    let inspect = |path| {
        inspection::inspect(
            &scanned.index,
            scanned.index.find(path).unwrap(),
            &AtomicBool::new(false),
        )
        .unwrap_or_else(|error| panic!("{}: {error:#}", Path::new(path).display()))
    };

    let pdf = inspect(&doc);
    assert!(pdf.verified_format && pdf.kind.format == Format::Pdf);
    assert!(
        pdf.details
            .iter()
            .any(|(name, _)| *name == "Filename suggests")
    );
    let original = fs::read(&doc).unwrap();
    let private_copy = pdf
        .quick_look
        .unwrap()
        .stage(&AtomicBool::new(false))
        .unwrap();
    assert!(private_copy.path.ends_with("Preview.pdf"));
    assert!(private_copy.path.parent().unwrap() != root);
    assert_eq!(fs::read(&private_copy.path).unwrap(), original);
    assert_eq!(fs::read(&doc).unwrap(), original);

    assert!(matches!(inspect(&yaml).content, Content::Text(text) if text.contains("enabled")));
    assert!(matches!(inspect(&binary).content, Content::Hex(bytes) if bytes == [0, 6, 255, 72]));
    assert_eq!(inspect(&video).kind.format, Format::Video);
    assert!(inspect(&video).quick_look.is_none());
    assert!(matches!(inspect(&cloud).content, Content::Metadata));
    assert!(matches!(inspect(&linked).content, Content::Metadata));
    assert!(
        inspect(&bundle)
            .details
            .iter()
            .any(|(key, value)| *key == "Bundle identifier" && value == "test.fixture.bundle")
    );
    for archive in [&zip, &targz] {
        match inspect(archive).content {
            Content::Table { rows, complete, .. } => {
                assert!(complete);
                assert!(
                    rows.iter().any(|(name, _)| name == "résumé.txt" || name == "re\u{301}sume\u{301}.txt"),
                    "{rows:?}"
                );
            }
            _ => panic!("Missing bounded archive listing for {}", archive.display()),
        }
    }
    match inspect(&database).content {
        Content::Table {
            rows,
            complete: true,
            ..
        } => {
            assert!(
                rows.contains(&("analysis".into(), "table".into())),
                "{rows:?}"
            );
        }
        _ => panic!("Missing SQLite schema"),
    }
    assert!(!database.with_extension("db-wal").exists());
    assert!(!database.with_extension("db-journal").exists());
}

#[test]
fn combined_filters_distinguish_creation_and_modification() {
    let temp = tempfile::tempdir().unwrap();
    let root = platform::canonical(temp.path()).unwrap();
    let table = root.join("inside/sub/one.csv");
    let same_outside = root.join("outside/another.csv");
    let disguised = root.join("inside/sub/spec.unknown");
    write(&table, b"Name,Value\nOne,2\n");
    write(&same_outside, b"Name,Value\nTwo,3\n");
    write(&disguised, b"%PDF-1.4\n");
    // APFS moves birth time back when setting a modification date before it.
    let future = SystemTime::now() + Duration::from_secs(400 * 86_400);
    File::open(&table).unwrap().set_modified(future).unwrap();
    let scan = scan(&root);
    let index = &scan.index;
    let inside = index.find(&root.join("inside")).unwrap();
    let id = index.find(&table).unwrap();
    assert_eq!(
        index.category(index.get(id).category),
        "Spreadsheets & tables"
    );
    let cancel = AtomicBool::new(false);
    let filter = Filter {
        parent: Some(inside),
        within_folder: true,
        query: "sub".into(),
        extension: "CSV".into(),
        category: Some(30),
        kind: 1,
        from: date(Some(now())),
        to: date(Some(now())),
        date_field: DateField::Created,
        sort: Sort::CreatedNewest,
        second: Sort::Category,
        group: GroupBy::Location,
        ..Filter::default()
    };
    let rows = analytics::query_with_context(index, &filter, None, None, &cancel).unwrap();
    assert_eq!(rows.ids.as_slice(), &[id]);
    assert!(rows.creation(id).is_some());
    assert_ne!(rows.creation(id), index.get(id).a.mtime);
    let filter = Filter {
        query: "inside/sub".into(),
        ..filter
    };
    assert_eq!(
        analytics::query(index, &filter, &cancel)
            .unwrap()
            .ids
            .as_slice(),
        &[id]
    );
    let filter = Filter {
        date_field: DateField::Modified,
        ..filter
    };
    assert!(
        analytics::query_with_context(index, &filter, None, None, &cancel)
            .unwrap()
            .ids
            .is_empty()
    );
    // Read current access metadata on request and use it consistently in the
    // table, date filter, sorting and chart. Compare with the filesystem's
    // own recorded value since access-time update policies vary by volume.
    let accessed =
        platform::unix_seconds(std::fs::metadata(index.path(id)).unwrap().accessed().ok()).unwrap();
    let access_filter = Filter {
        date_field: DateField::Accessed,
        sort: Sort::Oldest,
        chart: true,
        from: date(Some(accessed)),
        to: date(Some(accessed)),
        ..filter.clone()
    };
    let access_rows = analytics::query(index, &access_filter, &cancel).unwrap();
    assert_eq!(access_rows.ids.as_slice(), &[id]);
    assert_eq!(access_rows.accessed(id), Some(accessed));
    assert_eq!(
        access_rows.spatial.unwrap().summary().unwrap().bounds.time,
        [accessed; 2]
    );
    let unknown = index.find(&disguised).unwrap();
    let facts = inspection::inspect(index, unknown, &cancel).unwrap();
    let types = HashMap::from([(unknown, facts.kind.category().unwrap())]);
    let filter = Filter {
        category: Some(2),
        global: true,
        sort: Sort::Location,
        group: GroupBy::Category,
        ..Filter::default()
    };
    assert_eq!(
        analytics::query_with_context(index, &filter, Some(&types), None, &cancel)
            .unwrap()
            .ids
            .as_slice(),
        &[unknown]
    );
}

#[test]
#[ignore = "opt-in two-million-entry performance check"]
fn large_index_keeps_query_matches_and_group_totals() {
    use open_gdu::model::Id;
    let directories: Id = 1_000;
    let files_per_directory: Id = 2_000;
    let files = directories * files_per_directory;
    let mut nodes = Vec::with_capacity((1 + directories + files) as usize);
    let make_node = |name, allocated, parent, end, folder| Node {
        a: Attributes {
            name,
            allocated,
            mtime: Some(1_706_745_600),
            ..Attributes::default()
        },
        parent,
        end,
        folder,
        category: 0,
        rule: open_gdu::model::CategoryRule::Pending,
        cleanup: None,
        unsafe_name: false,
    };
    nodes.push(make_node(
        "/synthetic".into(),
        u64::from(files) * 4096,
        None,
        1 + directories + files,
        true,
    ));
    for location in 0..directories {
        let parent = nodes.len() as Id;
        let label = if location % 2 == 0 {
            "RÉSULTS"
        } else {
            "inputs"
        };
        nodes.push(make_node(
            format!("{label}-{location:04}"),
            u64::from(files_per_directory) * 4096,
            Some(0),
            parent + files_per_directory + 1,
            true,
        ));
        for sequence in 0..files_per_directory {
            let extension = if sequence % 2 == 0 { "csv" } else { "rs" };
            nodes.push(make_node(
                format!("report-{sequence:04}.{extension}"),
                4096,
                Some(parent),
                nodes.len() as Id + 1,
                false,
            ));
        }
    }
    let mut index = Index {
        nodes,
        roots: vec![0],
        ..Index::default()
    };
    let before = Instant::now();
    index.finish(&Settings::default(), Vec::new()).unwrap();
    eprintln!(
        "Classifying {files} logical entries: {:?}",
        before.elapsed()
    );
    let filter = Filter {
        query: "résults".into(),
        extension: "CSV".into(),
        category: Some(30),
        global: true,
        kind: 1,
        from: "2024-02-01".into(),
        to: "2024-02-29".into(),
        sort: Sort::Largest,
        second: Sort::Name,
        group: GroupBy::Category,
        ..Filter::default()
    };
    let cancel = AtomicBool::new(false);
    for _ in 0..5 {
        let before = Instant::now();
        let rows = analytics::query_with_context(&index, &filter, None, None, &cancel).unwrap();
        eprintln!("Filter, sort and group: {:?}", before.elapsed());
        assert_eq!(rows.ids.len(), 500_000);
        assert_eq!(rows.groups.len(), 1);
        assert_eq!(rows.groups[0].3, Some(2_048_000_000));
        assert!(
            rows.ids
                .windows(2)
                .all(|pair| index.label(pair[0]) <= index.label(pair[1]))
        );
    }
}

#[test]
fn finder_batch_revalidates_descendants_and_tracks_individual_outcomes() {
    let temp = tempfile::tempdir().unwrap();
    let root = platform::canonical(temp.path()).unwrap();
    let folder = root.join("Working folder");
    let nested = folder.join("Inner/plan.txt");
    let sibling = root.join("readme.txt");
    let other = root.join("Other/file.txt");
    write(&nested, b"synthetic plan");
    write(&sibling, b"synthetic sibling");
    write(&other, b"synthetic other group");
    let scan = scan(&root);
    let index = &scan.index;
    let ids = [&folder, &nested, &sibling, &other].map(|p| index.find(p).unwrap());
    let mut selected = ids;
    selected.sort_unstable();
    let cancel = AtomicBool::new(false);
    let batch = FinderBatch::prepare(
        &scan,
        &selected,
        ids[1],
        &scan.settings,
        &[],
        Method::Trash,
        &cancel,
    )
    .unwrap();
    assert_eq!(batch.parent, root);
    assert_eq!(batch.items.len(), 2);
    assert_eq!(batch.overlapping, 1);
    assert_eq!(batch.remaining, 1);
    assert!(
        batch
            .items
            .iter()
            .any(|item| item.path == folder && item.entries.contains(&ids[1]))
    );
    batch
        .revalidate(&scan, &scan.settings, &[], &cancel)
        .unwrap();

    let changed = folder.join("Inner/new.txt");
    write(&changed, b"unexpected fixture");
    assert!(
        batch
            .revalidate(&scan, &scan.settings, &[], &cancel)
            .is_err()
    );
    assert!(
        FinderBatch::prepare(
            &scan,
            &selected,
            ids[1],
            &scan.settings,
            &[],
            Method::Permanent,
            &cancel
        )
        .is_err()
    );
    assert!(
        FinderBatch::prepare(
            &scan,
            &selected,
            ids[1],
            &scan.settings,
            &[ids[1]],
            Method::Trash,
            &cancel
        )
        .is_err()
    );
    let a = batch
        .items
        .iter()
        .find(|item| item.path == sibling)
        .unwrap();
    assert!(!FinderBatch::original_path_absent(a).unwrap());
    let last_modified = fs::metadata(&sibling).unwrap().modified().unwrap();
    // Simulate an independent user action on the disposable fixture, not through Finder.
    fs::rename(&sibling, root.join("fixture-receipt.txt")).unwrap();
    assert!(FinderBatch::original_path_absent(a).unwrap());
    write(&sibling, b"different sibling");
    File::open(&sibling)
        .unwrap()
        .set_modified(last_modified)
        .unwrap();
    assert!(FinderBatch::original_path_absent(a).is_err());
    let error = FinderBatch::prepare(
        &scan,
        &[ids[2]],
        ids[2],
        &scan.settings,
        &[],
        Method::Trash,
        &cancel,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("changed after the scan began"));
    assert_eq!(fs::read(&sibling).unwrap(), b"different sibling");
}
