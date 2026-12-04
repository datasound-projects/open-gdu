//! Exercise the real monitor and both removal paths on an explicitly supplied disposable APFS image.
use super::{App, View};
use crate::live_capacity::Monitor;
use eframe::egui::Context;
use objc2_app_kit::{NSWorkspace, NSWorkspaceDidWakeNotification};
use open_gdu::{
    gdu,
    growth::{self, Volume},
    model::{Settings, disk_gb},
    operations::{FinderBatch, Method},
};
use std::{
    fs,
    io::Write,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

fn assert_fixture_volume(root: &Path) {
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        fs::read(root.join(".open-gdu-test-volume")).unwrap(),
        b"disposable APFS fixture\n"
    );
    assert_ne!(
        root.metadata().unwrap().dev(),
        fs::metadata("/").unwrap().dev()
    );
    assert_eq!(growth::volume(root).unwrap().mount, root);
}

fn wait(mut read: impl FnMut() -> Option<Arc<Volume>>) -> Arc<Volume> {
    let start = Instant::now();
    loop {
        if let Some(v) = read() {
            return v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "live capacity deadline exceeded"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn decimal_disk_units_match_the_system_display() {
    assert_eq!(disk_gb(245_107_195_904), "245.11 GB");
    assert_eq!(disk_gb(27_280_000_000), "27.28 GB");
    assert_eq!(disk_gb(4_999_999), "0.00 GB");
    assert_eq!(disk_gb(5_000_000), "0.01 GB");
}

#[test]
#[ignore = "requires an explicitly provisioned disposable APFS disk image and a release build"]
fn live_capacity_follows_the_volume_through_removal_and_wake() {
    let mount = std::path::PathBuf::from(std::env::var_os("OPEN_GDU_TEST_CAPACITY_ROOT").unwrap());
    assert_fixture_volume(&mount);
    let v = growth::volume(&mount).unwrap();
    assert_eq!(v.mount, mount);
    assert!(v.total <= 512 << 20);
    let temp = tempfile::tempdir_in(&mount).unwrap();
    let root = temp.path();
    let ctx = Context::default();
    let mut app = App::new(&ctx, vec![], View::Overview, None);
    let mon = Monitor::new(&ctx);
    let uuid = Some(v.uuid);
    let sample = |m: &Monitor| m.select(root, uuid);
    let before = wait(|| sample(&mon));
    let bytes = 24 * 1024 * 1024;
    let path = root.join("disposable-allocation.bin");
    let write = |path: &Path| {
        let mut f = fs::File::create(path).unwrap();
        let block = [0x73u8; 65536];
        for _ in 0..bytes / block.len() {
            f.write_all(&block).unwrap();
        }
        f.sync_all().unwrap();
    };
    write(&path);
    let t = Instant::now();
    let occupied_limit = before.available - (bytes / 2) as u64;
    wait(|| sample(&mon).filter(|v| v.available < occupied_limit));
    println!("External write {:.3}s", t.elapsed().as_secs_f64());
    app.capacity = Some(mon);
    let cancel = AtomicBool::new(false);
    let scan = gdu::scan(vec![root.to_owned()], Settings::default(), &cancel, |_| {}).unwrap();
    let id = scan.index.find(&path).unwrap();
    let trash = FinderBatch::prepare(
        &scan,
        &[id],
        id,
        &scan.settings,
        &[],
        Method::Trash,
        &cancel,
    )
    .unwrap();
    let result = trash
        .remove_here(&scan, &scan.settings, &[], None, &cancel, "")
        .unwrap();
    assert!(result.changed && result.outcomes[0].verified);
    let previous = wait(|| sample(app.capacity.as_ref().unwrap()));
    let t = Instant::now();
    app.apply_removal_outcomes(&ctx, result.outcomes, result.changed);
    let trashed =
        wait(|| sample(app.capacity.as_ref().unwrap()).filter(|v| !Arc::ptr_eq(v, &previous)));
    println!("Internal Trash refresh {:.3}s", t.elapsed().as_secs_f64());
    assert!(trashed.available < occupied_limit);
    // Resolve only the test file inside this image's per-user Trash.
    let trash_dir = mount
        .join(".Trashes")
        .join(unsafe { libc::getuid() }.to_string());
    let trash_item = trash_dir.join(path.file_name().unwrap());
    assert_eq!(fs::metadata(&trash_item).unwrap().len(), bytes as u64);
    fs::remove_file(trash_item).unwrap();
    let t = Instant::now();
    let emptied = wait(|| {
        sample(app.capacity.as_ref().unwrap())
            .filter(|v| v.available > trashed.available + (bytes / 2) as u64)
    });
    println!("External Trash removal {:.3}s", t.elapsed().as_secs_f64());

    write(&path);
    let link = root.join("retained-apfs-clone");
    let source = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let dest = std::ffi::CString::new(link.as_os_str().as_encoded_bytes()).unwrap();
    // Distinct inodes share their data extents until either changes.
    assert_eq!(
        unsafe { libc::clonefile(source.as_ptr(), dest.as_ptr(), 0) },
        0
    );
    let scan = gdu::scan(vec![root.to_owned()], Settings::default(), &cancel, |_| {}).unwrap();
    let id = scan.index.find(&path).unwrap();
    let retained_allocation = emptied.available - (bytes / 2) as u64;
    wait(|| sample(app.capacity.as_ref().unwrap()).filter(|v| v.available < retained_allocation));
    let delete = FinderBatch::prepare(
        &scan,
        &[id],
        id,
        &scan.settings,
        &[],
        Method::Permanent,
        &cancel,
    )
    .unwrap();
    let result = delete
        .remove_here(&scan, &scan.settings, &[], None, &cancel, "DELETE")
        .unwrap();
    assert!(result.changed && result.outcomes[0].verified && link.exists() && !path.exists());
    let previous = wait(|| sample(app.capacity.as_ref().unwrap()));
    let t = Instant::now();
    app.apply_removal_outcomes(&ctx, result.outcomes, result.changed);
    let remaining =
        wait(|| sample(app.capacity.as_ref().unwrap()).filter(|v| !Arc::ptr_eq(v, &previous)));
    println!(
        "Internal deletion refresh {:.3}s",
        t.elapsed().as_secs_f64()
    );
    // APFS can reclaim metadata from earlier operations between samples. The
    // clone must still occupy data blocks until its own removal releases them.
    assert_eq!(fs::metadata(&link).unwrap().len(), bytes as u64);
    assert!(
        remaining.available < retained_allocation,
        "removing the original released the clone's allocation: {} bytes available, {} expected upper bound",
        remaining.available,
        retained_allocation,
    );
    let m = app.capacity.as_mut().unwrap();
    fs::remove_file(link).unwrap();
    let t = Instant::now();
    unsafe {
        NSWorkspace::sharedWorkspace()
            .notificationCenter()
            .postNotificationName_object(NSWorkspaceDidWakeNotification, None)
    };
    wait(|| sample(m).filter(|v| v.available > remaining.available + (bytes / 2) as u64));
    println!("Wake notification {:.3}s", t.elapsed().as_secs_f64());
    let previous = wait(|| sample(m));
    let t = Instant::now();
    m.focus(false);
    m.focus(true);
    wait(|| sample(m).filter(|v| !Arc::ptr_eq(v, &previous)));
    println!("Foreground {:.3}s", t.elapsed().as_secs_f64());
    // A replacement volume at the same path must not inherit the saved scan.
    assert!(m.select(root, Some([0; 16])).is_none());
    m.refresh();
    thread::sleep(Duration::from_millis(100));
    assert!(m.select(root, Some([0; 16])).is_none());
    assert_eq!(wait(|| sample(m)).uuid, v.uuid);
}

#[test]
#[ignore = "requires two volumes on a disposable APFS image and a mount test controller"]
fn shared_pool_activity_and_actual_remount() {
    let path = |key| std::path::PathBuf::from(std::env::var_os(key).unwrap());
    let root = path("OPEN_GDU_TEST_POOL");
    let peer = path("OPEN_GDU_TEST_PEER");
    let control = path("OPEN_GDU_TEST_MOUNT_CONTROL");
    assert_fixture_volume(&root);
    assert_fixture_volume(&peer);
    let quota = growth::volume(&peer).unwrap();
    let pool = growth::volume(&root).unwrap();
    assert!(quota.total < pool.total && quota.uuid != pool.uuid);
    let ctx = Context::default();
    let m = Monitor::new(&ctx);
    let sample = || m.select(&root, Some(pool.uuid));
    let initial = wait(sample);
    let peer_folder = tempfile::tempdir_in(&peer).unwrap();
    let mut payload = fs::File::create(peer_folder.path().join("peer-writes")).unwrap();
    let block = [0x73; 65536];
    // Exceed this fixture's 160 MB reservation, so some new blocks affect the sibling.
    for _ in 0..3072 {
        payload.write_all(&block).unwrap();
    }
    payload.sync_all().unwrap();
    drop(payload);
    let t = Instant::now();
    wait(|| sample().filter(|v| v.available + (8 << 20) < initial.available));
    println!("Sibling APFS allocation {:.3}s", t.elapsed().as_secs_f64());
    let mut previous = wait(sample);
    let mut samples = 0;
    let t = Instant::now();
    let mut ops = 0;
    while t.elapsed() < Duration::from_secs(5) {
        let p = peer_folder.path().join("short-lived");
        fs::write(&p, b"event storm").unwrap();
        fs::remove_file(p).unwrap();
        ops += 2;
        let next = sample().unwrap();
        if !Arc::ptr_eq(&previous, &next) {
            samples += 1;
            previous = next;
        }
    }
    println!("{ops} file events in 5s, {samples} capacity refreshes");
    assert!(samples <= 4);
    drop(peer_folder);
    fs::write(control.join("ready-to-detach"), b"").unwrap();
    let t = Instant::now();
    while sample().is_some() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "unmount was not observed"
        );
        thread::sleep(Duration::from_millis(20));
    }
    fs::write(control.join("ready-to-reattach"), b"").unwrap();
    let restored = wait(sample);
    assert_eq!(restored.uuid, pool.uuid);
    assert_eq!(restored.total, pool.total);
    println!(
        "Unmount and remount observed in {:.3}s",
        t.elapsed().as_secs_f64()
    );
}
