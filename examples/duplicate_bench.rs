use anyhow::{Context, Result, ensure};
use open_gdu::{
    duplicates, gdu,
    model::{Attributes, Index, Node, Settings},
};
use std::{path::PathBuf, sync::atomic::AtomicBool, time::Instant};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let input = args
        .next()
        .context("Provide a disposable fixture directory or --inventory COUNT")?;
    let settings = Settings::default();
    let cancel = AtomicBool::new(false);
    let index = if input == "--inventory" {
        let count: u32 = args
            .next()
            .context("Missing inventory count")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("Invalid count"))?
            .parse()?;
        ensure!(
            (1..=5_000_000).contains(&count),
            "Count outside benchmark range"
        );
        std::sync::Arc::new(Index {
            nodes: (0..count)
                .map(|id| Node {
                    a: Attributes {
                        apparent: u64::from(id) + 1,
                        allocated: 4096,
                        ..Default::default()
                    },
                    parent: None,
                    end: id + 1,
                    folder: false,
                    category: 0,
                    rule: open_gdu::model::CategoryRule::Pending,
                    cleanup: None,
                    unsafe_name: false,
                })
                .collect(),
            ..Default::default()
        })
    } else {
        let root = PathBuf::from(input);
        ensure!(
            root.join(".open-gdu-duplicate-fixture").is_file(),
            "Use a disposable benchmark fixture"
        );
        gdu::scan(vec![root], settings.clone(), &cancel, |_| {})?.index
    };
    let start = Instant::now();
    let report = duplicates::find(&index, &settings, &cancel, |_| {})?;
    println!("entries,groups,copies,skipped,seconds");
    println!(
        "{},{},{},{},{:.6}",
        index.nodes.len(),
        report.groups.len(),
        report.membership.len(),
        report.skipped,
        start.elapsed().as_secs_f64()
    );
    Ok(())
}
