//! Generate a disposable GDU-format stream and time indexing and result queries.
use open_gdu::{
    age_index::Bounds,
    analytics::{Filter, GroupBy, query},
    gdu::VERSION,
    model::{Index, Settings},
};
use std::{
    io::{self, BufReader, Read, Write},
    path::Path,
    sync::atomic::AtomicBool,
    time::Instant,
};

struct Export {
    remaining: usize,
    batch: usize,
    buffer: Vec<u8>,
    position: usize,
    done: bool,
    workspace: bool,
    dates: bool,
}

impl Export {
    fn new(files: usize, workspace: bool, dates: bool) -> io::Result<Self> {
        let mut buffer = Vec::with_capacity(128 << 10);
        let count = files + files.div_ceil(1000) + 1;
        write!(
            buffer,
            "[1,2,{{\"progname\":\"gdu\",\"progver\":\"{VERSION}\"}},[{{\"name\":\"/synthetic\",\"items\":{count},\"dsize\":{}}}",
            files * 4096
        )?;
        Ok(Self {
            remaining: files,
            batch: 0,
            buffer,
            position: 0,
            done: false,
            workspace,
            dates,
        })
    }
}

impl Read for Export {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.position == self.buffer.len() {
            if self.done {
                return Ok(0);
            }
            self.position = 0;
            self.buffer.clear();
            let count = self.remaining.min(1000);
            if count == 0 {
                self.buffer.extend_from_slice(b"]]");
                self.done = true;
            } else {
                write!(
                    self.buffer,
                    ", [{{\"name\":\"folder-{}\",\"items\":{},\"dsize\":{}}}",
                    self.batch,
                    count + 1,
                    count * 4096
                )?;
                for item in 0..count {
                    let mtime = if self.dates {
                        1_700_000_000 - ((self.batch + item) % 1095) as i64 * 86_400
                    } else {
                        1_700_000_000
                    };
                    if self.workspace {
                        let name = if item == 0 {
                            "Cargo.toml".into()
                        } else if item.is_multiple_of(32) {
                            format!("table-{item}.parquet")
                        } else if item.is_multiple_of(16) {
                            format!("file-{item}.safetensors")
                        } else {
                            format!("file-{item}.txt")
                        };
                        write!(
                            self.buffer,
                            ",{{\"name\":\"{name}\",\"asize\":32,\"dsize\":4096,\"mtime\":{mtime}}}"
                        )?;
                        continue;
                    }
                    write!(
                        self.buffer,
                        ",{{\"name\":\"file-{item}.txt\",\"asize\":32,\"dsize\":4096,\"mtime\":{mtime}}}"
                    )?;
                }
                self.buffer.push(b']');
                self.batch += 1;
                self.remaining -= count;
            }
        }
        let count = (self.buffer.len() - self.position).min(output.len());
        output[..count].copy_from_slice(&self.buffer[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

fn main() -> anyhow::Result<()> {
    let count: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "1000000".into())
        .parse()?;
    anyhow::ensure!(
        (1..=10_000_000).contains(&count),
        "Choose 1 to 10,000,000 synthetic files"
    );
    let cancel = AtomicBool::new(false);
    let workspace = std::env::args().skip(2).any(|arg| arg == "workspace");
    let dates = std::env::args().skip(2).any(|arg| arg == "dates");
    let map = std::env::args().skip(2).any(|arg| arg == "map");
    let export = BufReader::with_capacity(128 << 10, Export::new(count, workspace, dates)?);
    let mut index = Index::default();
    let started = Instant::now();
    index.ingest_checked(export, Path::new("/synthetic"), &cancel)?;
    index.finish_checked(&Settings::default(), Vec::new(), &cancel)?;
    let indexed = started.elapsed().as_secs_f64();
    let started = Instant::now();
    let rows = query(
        &index,
        &Filter {
            query: "file-9".into(),
            global: true,
            kind: 1,
            ..Filter::default()
        },
        &cancel,
    )
    .map_err(anyhow::Error::msg)?;
    assert_eq!(index.summary.files, count);
    assert_eq!(index.summary.allocated, count as u64 * 4096);
    println!(
        "files={count} entries={} index_s={indexed:.3} query_s={:.3} matches={}",
        index.nodes.len(),
        started.elapsed().as_secs_f64(),
        rows.ids.len()
    );
    if dates {
        let started = Instant::now();
        let grouped = query(
            &index,
            &Filter {
                global: true,
                kind: 1,
                group: GroupBy::Month,
                ..Filter::default()
            },
            &cancel,
        )
        .map_err(anyhow::Error::msg)?;
        let elapsed = started.elapsed().as_secs_f64();
        let order = grouped.ids.iter().fold(0u64, |checksum, &id| {
            checksum.rotate_left(5) ^ u64::from(id)
        });
        assert_eq!(grouped.ids.len(), count);
        println!(
            "group_s={elapsed:.3} month_groups={} order={order:016x}",
            grouped.groups.len()
        );
    }
    if map {
        let started = Instant::now();
        let plotted = query(
            &index,
            &Filter {
                chart: true,
                global: true,
                kind: 1,
                ..Filter::default()
            },
            &cancel,
        )
        .map_err(anyhow::Error::msg)?;
        let elapsed = started.elapsed();
        let spatial = plotted.spatial.as_ref().expect("requested storage map");
        let summary = spatial.summary().expect("dated fixture");
        assert_eq!(summary.count as usize, count);
        assert_eq!(summary.bytes, index.summary.allocated);
        let limits = summary.bounds;
        let runs = 120;
        let mut timings = Vec::new();
        for step in 0..runs {
            let in_view = if step == 0 {
                limits
            } else {
                let width = limits.time[1] - limits.time[0];
                let low = limits.time[0] + width * step / (2 * runs);
                Bounds {
                    time: [low, low + width / 2],
                    ..limits
                }
            };
            let start = Instant::now();
            let scale = 1400.0 / (in_view.time[1] - in_view.time[0]).max(1) as f64;
            let cells = spatial.bins(in_view, 1400, |at, _| {
                (((at - in_view.time[0]) as f64 * scale) as usize).min(1399)
            });
            timings.push(start.elapsed().as_secs_f64() * 1000.0);
            assert!(cells.len() <= 1400);
            let selected = cells.iter().map(|cell| cell.count).sum::<u32>();
            let allocated = cells.iter().map(|cell| cell.bytes).sum::<u64>();
            assert_eq!(allocated, u64::from(selected) * 4096);
            if step == 0 {
                assert_eq!(selected, summary.count);
            }
            if step == runs / 2 {
                let exact = spatial
                    .select(in_view, &cancel)
                    .map_err(anyhow::Error::msg)?;
                assert_eq!(exact.len(), selected as usize);
            }
        }
        timings.sort_unstable_by(f64::total_cmp);
        println!(
            "map_s={:.3} dates={} allocation={} viewport_median_ms={:.3} viewport_p95_ms={:.3}",
            elapsed.as_secs_f64(),
            summary.count,
            summary.bytes,
            timings[timings.len() / 2],
            timings[timings.len() * 95 / 100]
        );
    }
    let started = Instant::now();
    let plan = open_gdu::rescue::advisory(
        &index,
        index.roots[0],
        &open_gdu::rescue::Preferences {
            mode: open_gdu::rescue::Mode::Deep,
            strategy: open_gdu::rescue::Strategy::Comprehensive,
            ..Default::default()
        },
        &cancel,
    )?;
    assert_eq!(plan.credited, 0);
    println!(
        "rescue_s={:.3} shortlisted={} capped={}",
        started.elapsed().as_secs_f64(),
        plan.items.len(),
        plan.truncated
    );
    if workspace {
        let start = Instant::now();
        let old = open_gdu::workspace::analyse(&index, &cancel)?;
        let baseline = start.elapsed().as_secs_f64();
        let start = Instant::now();
        let new = open_gdu::workspace::catalog::build(&index, &[], &cancel)?;
        println!(
            "workspace_summary_s={baseline:.3} catalog_s={:.3} sampled={} rows={}",
            start.elapsed().as_secs_f64(),
            old.groups
                .iter()
                .map(|group| group.resources.len())
                .sum::<usize>(),
            new.entries.len()
        );
    }
    Ok(())
}
