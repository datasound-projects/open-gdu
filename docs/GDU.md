# GDU integration

- **Pinned release** [v5.39.0](https://github.com/dundee/gdu/releases/tag/v5.39.0)
- **Source commit** [e09ee9a20d1d9351e90e84ec3f86ab7bbcddbeea](https://github.com/dundee/gdu/tree/e09ee9a20d1d9351e90e84ec3f86ab7bbcddbeea)
- **License** [MIT](GDU-LICENSE.md)

## Engine and protocol

The app ships one helper linked to the pinned upstream GDU Go module. It calls the upstream parallel or sequential analyzer, `UpdateStats`, cleanup classifier and ncdu encoder on one tree. Volume inventory calls GDU’s device getter and travels as structured data. Windows uses its native volume APIs for capacity and drive selection.

The macOS app checks its code-signature seal before running the bundled helper. It uses the app’s exact helper path. Unbundled development builds can use an explicit, absolute `OPEN_GDU_CLASSIFIER` path. Each request and response uses the versioned `scan/7` protocol, and removal review checks the policy revision measured by the scan. `scripts/fetch-engine.py` downloads the checksum-pinned official CLI as an independent test and benchmark reference.

The scan helper uses its request pipe to detect when the app exits. On macOS, Open-GDU keeps temporary scan exports and preview copies in a private folder. It can reclaim abandoned work when next launched and skips work held by another live instance. A changed or disconnected scan root invalidates the affected results when Open-GDU previously verified that root’s identity.

On macOS, a read-only preflight tests access in both the app and the same helper used for scans. The processes open a small set of protected locations without reading or exporting their contents. Two independent successful probes in each process are required to display **Access verified**. A denial is reported as **Access restricted**. Missing probes, incompatible helpers and other inconclusive results can produce **Access unknown**. Inconclusive checks allow a scan with available access. Coverage still comes from GDU. [Apple’s permission-testing guidance](https://developer.apple.com/videos/play/wwdc2019/701/?time=1837)

Open-GDU saves the last conclusive result locally for context. If you open Settings during a requested scan, the app can resume that request for ten minutes, including after relaunch, once a fresh check passes. macOS manages the underlying authorization. Replacing a build with a different signing identity can require approval again.

Scans run at full depth with hidden entries enabled. GDU’s cross-filesystem check and nested-mount exclusions apply where supported. The adapter excludes `/proc`, `/dev`, `/sys` and `/run`, plus configured GDU directory excludes, GDU directory patterns and Open-GDU exclusions. It reports the configured exclusions and reads the upstream system and user cleanup policies. GDU ignore-file settings are inactive and block removal review when configured. The adapter disables archive browsing, symlink following and date or type filtering. `GOMAXPROCS` follows the selected worker limit. Linux exclusive allocation can fall back to allocated blocks. Windows lacks equivalent upstream mount filtering.

## Export interpretation

The adapter expects the ncdu-compatible `[1,2,metadata,directory]` envelope written by [GDU’s exporter](https://github.com/dundee/gdu/blob/v5.39.0/report/export.go). Directory metadata is the first object in each nested directory array. File entries are objects. Sizes, counts and modification dates follow [the pinned encoder](https://github.com/dundee/gdu/blob/v5.39.0/pkg/analyze/encode.go).

- `dsize` is the GDU allocated metric. `asize` is apparent size.
- `mtime` is seconds since the Unix epoch when available.
- `items` is the upstream contained-item summary.
- `read_error` flags incomplete directory reads.
- `ino` and `hlnkc` identify exported hard-link entries. GDU charges the first occurrence in each root’s traversal. The charts use that same allocation. A per-path inspection still shows the original GDU entry values, and removal checks require native identity.
- `notreg` marks some nonregular entries. Native metadata determines file type for content verification and changes.
- `shsize` reports shared extent bytes when GDU obtains them in supported Linux exclusive mode.

The helper compresses its output and classification records with gzip while writing. The app streams the original measurements into its index and checks the exported item count. New snapshots keep the compressed export, and the history reader also accepts the earlier plain JSON format. Separate GDU scan roots have independent hard-link accounting. APFS clone sharing is outside the macOS allocated-size measurement, so allocation and recoverable space can differ.

The companion calls [`cleanup.Classifier.Analyze`](https://github.com/dundee/gdu/blob/v5.39.0/pkg/cleanup/classify.go) before exporting. A separate stream preserves independent matches with their original category, confidence and hint. Rust follows the index hierarchy to show inheritance. The classifier keeps upstream rule order and removes only default literal path anchors whose paths cannot overlap the requested root. Rust parses the export with an explicit directory stack. This eliminates both the previous 350,000-entry classification cutoff and the recursive parser’s depth limit.

The adapter hides `.gitignore` names during classification so the upstream classifier never opens those paths. It restores all names before writing the GDU export. This leaves item counts and allocations intact and omits content-derived ignore hints. GDU policy files are limited to 1 MiB. Symlinked or dataless policy files are rejected. Open-GDU exclusions and protections cover both APFS Data-volume path spellings.

The macOS app reviews selected paths and hands them to Finder for the final user action. The review respects scan roots, protected paths and GDU’s deletion policy, then checks the original paths and rescans if needed. GDU’s web server and interactive deletion are outside this integration.
