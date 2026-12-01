#![cfg(target_os = "macos")]

use open_gdu::{
    analytics::{Filter, Sort, largest_page, query_with_context},
    gdu,
    model::Settings,
};
use std::{path::PathBuf, sync::atomic::AtomicBool, time::Instant};

#[test]
#[ignore = "requires a disposable synthetic GDU fixture and an isolated runner"]
fn first_page_of_a_large_real_gdu_scan() {
    let path =
        PathBuf::from(std::env::var_os("OPEN_GDU_QUERY_FIXTURE").expect("synthetic fixture path"));
    let scan = gdu::scan(
        vec![path],
        Settings::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert!(scan.index.summary.errors.is_empty());
    let filter = Filter {
        query: "item-".into(),
        global: true,
        kind: 1,
        second: Sort::Largest,
        ..Filter::default()
    };
    let mut timings = [Vec::new(), Vec::new()];
    for run in 0..5 {
        let cancel = AtomicBool::new(false);
        let full = || {
            let start = Instant::now();
            let rows = query_with_context(&scan.index, &filter, None, None, &cancel).unwrap();
            (rows, start.elapsed().as_secs_f64() * 1000.0)
        };
        let bounded = || {
            let start = Instant::now();
            let (ids, count) = largest_page(&scan.index, &filter, 12..24, &cancel).unwrap();
            (ids, count, start.elapsed().as_secs_f64() * 1000.0)
        };
        let ((all, ms_full), (page, count, ms_page)) = if run % 2 == 0 {
            (full(), bounded())
        } else {
            let page = bounded();
            (full(), page)
        };
        assert_eq!(count, all.ids.len());
        assert_eq!(&all.ids[12..24], page.as_slice());
        timings[0].push(ms_full);
        timings[1].push(ms_page);
    }
    println!(
        "indexed_entries={} scan_seconds={:.3}",
        scan.index.nodes.len(),
        scan.duration.as_secs_f64()
    );
    for (label, samples) in ["Full sorted results", "Bounded first-page query"]
        .into_iter()
        .zip(&mut timings)
    {
        samples.sort_by(f64::total_cmp);
        println!(
            "{label}: median={:.2} ms range={:.2}–{:.2} ms",
            samples[2], samples[0], samples[4]
        );
    }
    assert!(largest_page(&scan.index, &filter, 0..12, &AtomicBool::new(true)).is_err());
}
