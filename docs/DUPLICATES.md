# Duplicate detection

Open **Cleanup → Verified duplicates**, then choose **Verify duplicates**. The engine uses the current GDU index, including all of its selected volumes. Expand a group to inspect its copies. Search paths, filter by extension or minimum size, and sort by size, copy count, modification date or potential recovery.

Select copies to review across groups. The retained copy is unavailable for removal. Use a copy’s menu to change which one to retain. Choose **Add to cleanup** to review copies from different folders together in the basket. Groups already verified can be inspected and queued while verification continues. Once verification finishes, **Move to Trash…** also provides a direct same-folder review. Open-GDU rechecks identities and compares contents with the retained copy. Eligible files can move directly to Trash on writable local APFS or Mac OS Extended volumes. Finder selection is also available. Open-GDU records each outcome and keeps the dated scan available until you choose to refresh storage totals.

## Verification and coverage

1. Skip GDU-marked links, nonregular entries and ambiguous names. Group regular entries by exact logical size. Unordered size groups use hash maps with compact IDs. An already ordered inventory uses a linear pass without storing unique sizes.
2. For repeated sizes, check the live identity, scan length and timestamp. Repeated device and inode identities, hard links, dataless cloud files, protected locations and unavailable files are excluded and counted.
3. Read 16 KiB from each end of large candidates. For files of 32 KiB or less, one read produces their full BLAKE3 fingerprint.
4. Compute a full BLAKE3 hash for candidates that share a sample. Compare the bytes against a representative, partitioning any hash collisions. Recheck opened handles and their paths for changes before reporting a group.
5. Publish verified groups as work completes and finish with a complete, deterministic report. The in-progress preview holds up to 128 groups. Exact totals and removal review become available when verification finishes.

The design draws on size and sample filtering, storage-aware scheduling, and identity checks described by other duplicate finders. [fclones](https://github.com/pkolaczk/fclones#tuning) · [rmlint](https://rmlint.readthedocs.io/en/latest/cautions.html) · [jdupes](https://github.com/h2oai/jdupes)

The local cache holds up to 65,536 fingerprints, about 6.1 MiB on disk. Records contain digests and keys derived from file identity, logical length, link count, and nanosecond modification and change times. The volume key uses the macOS volume UUID or, on Linux, a device identifier within the current boot. Cache reuse is disabled when the required metadata is unavailable. The cache is checked for corruption before use. Cached fingerprints can narrow candidates, and every reported group still passes byte comparison.

The engine uses up to four verification workers for the built-in Apple Silicon storage and a conservative single worker for external or unidentified storage, sequential scans and explicit I/O or CPU limits. Worker buffers total at most 2 MiB. Grouping and the report also use memory proportional to candidate counts and verified copies. Very large files and a heavily skewed size bucket can dominate elapsed time. Progress therefore shows completed candidates, bytes read, verified groups and cache hits without extrapolating an ETA from uneven work.

The page distinguishes logical bytes from GDU allocation. Known shared extents and APFS clone references contribute zero to the removal estimate. Shared blocks that the filesystem does not identify, snapshots and Finder’s Trash can all affect the space observed after removal. Scan coverage and skipped-path examples remain available in **How verified**.

## Before and after on Apple Silicon

The benchmark excludes GDU discovery from the timed interval and uses the same official GDU v5.39.0 index for both engines. Five interleaved trials used 7,232 entries on the local APFS SSD. Each run reported 320 groups and 640 copies. A cold fingerprint trial used an empty app-data directory. The following trial reused it from a new process. The OS page cache was left to macOS.

| Engine | Median verification time | Range | Median process peak RSS |
| --- | ---: | ---: | ---: |
| v0.3.6 at `5f53c48` | 545 ms | 507–1,721 ms | 23.45 MiB |
| v0.3.7 with cold fingerprints | 135 ms | 131–137 ms | 23.36 MiB |
| v0.3.7 with cached fingerprints | 60 ms | 59–74 ms | 23.58 MiB |

A separate three-run stress test used two million synthetic, size-ordered index entries with distinct logical sizes. It measured the grouping pass without filesystem I/O. The median fell from 30.8 to 12.3 ms and process peak RSS from 262.31 to 252.59 MiB. A separate live APFS fixture with 125,127 GDU entries produced two groups with 125,001 copies in 12.57 seconds at 128.05 MiB process peak RSS. It consists mostly of empty files and exercises a heavily skewed size bucket. Two real 4 MiB sparse files with zero allocated blocks formed one verified group. The two-million-entry test measures grouping only.

The isolated suite covers retained-copy removal protection, APFS clones, hard links, symbolic links, cancellation, same-size edits with restored modification times, and changes made while other groups are being published. The warm-cache regression asserts that a cached pair is read and compared byte for byte during the next verification.

### Reproduce the benchmark

Build the pinned GDU helper. Build `examples/duplicate_bench.rs` in the current tree and copy the same harness into a separate worktree at `5f53c48` for the baseline. Use separate output directories so each executable remains available.

```sh
cargo build --release --locked --example duplicate_bench
qa=$(mktemp -d)
mkdir -p "$qa/fixture" "$qa/app-data" "$qa/tmp"
python3 - "$qa/fixture" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
(root / ".open-gdu-duplicate-fixture").touch()
for n in range(2400):
    folder = root / f"set-{n // 80:02}"
    folder.mkdir(exist_ok=True)
    payload = n.to_bytes(4, "little") * (2048 + n // 4) + b"a" * (n % 4)
    for i in range(3):
        data = payload if i == 0 or (i == 1 and n % 8 == 0) else bytes([i]) + payload[1:]
        (folder / f"{n:05}-{i}.txt").write_bytes(data)
PY

export OPEN_GDU_CLASSIFIER="$PWD/tools/gdu-classify"
export OPEN_GDU_DATA="$qa/app-data"
export TMPDIR="$qa/tmp"
/usr/bin/time -l target/release/examples/duplicate_bench "$qa/fixture"
/usr/bin/time -l target/release/examples/duplicate_bench "$qa/fixture"
/usr/bin/time -l target/release/examples/duplicate_bench --inventory 2000000
```

Use a fresh app-data directory for each cold trial and the same directory for its warm trial. The harness accepts only fixture directories that carry its marker. The automated test procedure uses `scripts/test-isolated-macos.py` to deny network access and writes outside the disposable workspace.
