# Validation and known limits

## Resource lifetime and storage costs on macOS

An optimized build scanned 500 synthetic files in an isolated profile. Sampling used native process counters after scan completion. CPU time was converted with the host's Mach timebase of 125/3 and checked against a timed half-second CPU workload. Disk counters cover physical I/O attributed to the app process.

| Settled Overview measurement | Baseline, 60 seconds | Final build, 180 seconds |
| --- | ---: | ---: |
| Mean CPU, percent of one core | 0.076% | 0.177% |
| Interrupt wakeups per minute | 35 | 78 |
| Package-idle wakeups | 0 | 0 |
| Physical bytes read / written | 0 / 0 | 0 / 0 |
| Physical footprint at last sample | 140.3 MiB | 133.5 MiB |
| Surviving processes in the fixture process group after termination | 0 | 0 |

Final footprint readings ranged from 133.2 to 145.9 MiB. The profile remained at 3,726 bytes throughout sampling. Short samples are sensitive to window activity and host filesystem events. An intermediate run during compilation also recorded a burst of 4.13 MiB of attributed reads. The timings establish low settled usage on this fixture. They do not establish an overall idle CPU or wakeup improvement.

The durable JSON write benchmark used 4,096 synthetic rows, seven atomic replacements per build and identical 112,469-byte output. Median elapsed time fell from 96.76 ms to 12.23 ms with buffered serialization. File and directory synchronization still complete before a successful return.

The live scan helper exited with status 2 within 1.6 ms of closing its parent pipe during the scanning stage. The scan replacement test tracks a weak reference to the old index and the path of its scratch export through eight consecutive rescans. The listener test checks both native event delivery and release of its callback after the stream closes.

Apple's leaks tool reported 288 allocations totaling 14,400 bytes in three Foundation XPC cycles. With allocation stack logging enabled, two samples of Open-GDU and two samples of a minimal AppKit window all reported the same three cycles, 288 allocations and 18,816 bytes. The allocation stacks identified the same system connection protocol. No growing application-owned leak appeared in these samples. This was a short single-Mac test with a small scan.

The optimized isolated test suite passed 190 test executions, including interrupted-write recovery, scratch reclamation, native callback teardown, repeated monitor teardown and repeated scan replacement. Dedicated APFS-image and large-fixture benchmarks were outside this run.

Last-scan writes now use one private staging pathname under the existing snapshot lock. Startup, a subsequent save and explicit clearing of scan data can reclaim it. Previous anonymous temporary files cannot be safely identified by name. The existing last-scan cap is 1 GiB, saved snapshots have a separate 1 GiB quota, and the duplicate fingerprint cache holds at most 65,536 records. Active scan exports also need temporary space.

## v0.10.6 live volume capacity

An Apple Silicon Mac running macOS 26.6.2 restored its existing scan after the production installation. The installed Overview and System Settings → General → Storage were read in the same second. Both showed **245.11 GB** total. Open-GDU showed **12.20 GB available now** and **232.91 GB physically occupied**. Foundation returned **12.20 GB** for ordinary capacity and **12.41 GB** estimated for important writes. Settings showed **12.55 GB available** and **232.56 GB used**.

A diagnostic APFS container inventory reported about **0.14 GB** between the container’s physically occupied bytes and the sum attributed to its volumes. Foundation’s important-write estimate added another **0.22 GB** to ordinary availability. These independently measured differences are consistent with the panel reading at its precision. Apple documents write-capacity policies and shared APFS storage. The panel’s precise accounting and refresh schedule are undocumented. The production monitor uses the native counters directly. [Foundation volume capacity](https://developer.apple.com/documentation/foundation/checking-volume-storage-capacity) · [APFS volumes](https://support.apple.com/guide/disk-utility/dskua9e6a110/mac)

| Disposable APFS check | Observed result |
| --- | --- |
| App moves a file to Trash | Refreshed in 14 ms. Its allocated blocks remained occupied. |
| App permanently deletes one APFS clone | Refreshed in 15 ms. The retained clone kept the shared blocks. |
| External write and later removal from Trash | 1.95 s and 1.99 s respectively. |
| Foreground and native workspace wake notification | 15 ms and 14 ms respectively. The wake test delivered the macOS notification in process. |
| Two volumes in one APFS container | A sibling write beyond its reservation updated the displayed volume in 1.56 s. A 900 MB quota limited the peer’s reported capacity. |
| Burst of filesystem changes | 106,004 create/delete operations in five seconds caused two capacity samples. |
| Eject and remount | The old reading cleared and the same UUID returned. The full sequence, including both operating-system commands, took 13.06 s. |

The old and new builds displayed the same two-entry scan in independent profiles. Two concurrent 90-second idle intervals were measured with macOS process resource counters. CPU percentages refer to one core. Memory is process physical footprint at the end of the second interval.

| Full app over 180 s | 0.10.5 | 0.10.6 |
| --- | ---: | ---: |
| CPU time | 3.86 ms (0.002%) | 106.71 ms (0.059%) |
| Physical footprint | 140.67 MiB | 141.99 MiB |
| Interrupt wakeups | 60 | 156 |
| Package-idle wakeups | 0 | 1 |
| Disk bytes read / written | 0 / 0 | 0 / 0 |

One coalesced FSEvents stream handles filesystem activity. A quiet volume backs off to a five-minute safety check. A missing stream retries after 30 seconds. Explicit removals, wake, foreground and mount notifications request a fresh sample immediately. Foundation’s policy estimate is requested on opening the capacity details. Repeated monitor teardown released its worker and observers.

The repository-wide simplification audit identified three copies of the descriptor-based filesystem query and an unused empty native exclusion array. The cleanup retained caller-specific volume restrictions and added no dependencies. Correctness and lifecycle checks included saved UUID mismatches, same-volume Trash, shared APFS extents, sibling reservations and mounts. The security review added a cached local-mount check before opening restored locations. Local validation passed 176 isolated Rust test executions, ten Go race-enabled tests, strict Clippy and six packaging regressions. The local DMG passed a mounted install, eject and scan.

## v0.10.5 scan access and Keychain

On macOS, disposable protected-location fixtures exercised unknown, verified and restricted access for both the app and its scanner. With both probes verified, a scan of two folders retained the readable folder and recorded the denied one. Scanning the denied folder alone returned an error.

Native Keychain tests used synthetic credentials. One session restored and refreshed across worker restarts. A second item allowed only its creating executable to read it. Open-GDU returned from that denial silently, preserved the registration, and stored and restored a new session for the same account. The tests removed their own credentials afterward.

## v0.10.4 checked basket

On disposable APFS and Mac OS Extended volumes, a restored scan supplied the same mixed selection for both native Trash and permanent deletion. The test included an unsigned third-party app with framework links, model data, a disk image, a downloaded sync-folder file, project data, and hard links shared across selected and unselected paths. Each checked path disappeared from its original location, and the unselected files and protected item kept their contents. Denying Trash access restored the test folder. A separate APFS test permanently removed a selected scan root containing 24,002 files and checked that a sibling file survived.

## v0.10.0 local cleanup release candidate

Both release builds passed 163 isolated Rust test executions on this Apple Silicon Mac. The Intel build ran under Rosetta. The pinned GDU adapter passed eight Go tests.

| Workflow | Local result |
| --- | --- |
| Container inventory | Two disposable Mac home layouts exercised named contexts, custom configuration directories and remote-context rejection. An isolated Unix socket served a four-group response to the native UI. A separate 100-image fixture verified that smaller volumes and cache entries remained browsable. Live third-party engines on other Macs remain unverified. |
| Overview and navigation | At 1272 × 977 the interactive preview verified the footer toggle beside the version, the last-scan indicator, the scope control without a second scan button, and the small-block labels. The packaged Apple Silicon app rendered the revised Overview using a disposable scan. |
| Applications and Developer & AI | Multi-selection queued two disposable application bundles and excluded the application record without a path. The native developer table queued a selected resource. |
| Verified duplicates | The native controls compared copies side by side and queued an eligible copy alongside a developer resource. During a throttled scan, two copies could be queued before another group finished. Cancelling required fresh verification before removal. |
| Trash and permanent deletion | A disposable APFS volume exercised native Trash success and denied-Trash recovery. One mixed basket moved a verified installer and a manually selected file from different folders while retaining the keeper. The cross-folder permanent-deletion test required the exact confirmation and verified each outcome. |
| Saved scan and sidebar | A separate 0.10.0 window restored 6,241,163 indexed entries. The compact native frame and its streamed image matched pixel for pixel in the fixture test. |
| Distribution archives | The Apple Silicon and Intel ZIPs passed architecture, deployment target, bundle integrity, scanner parity, tampered-helper rejection and packaging rollback checks. Both have SHA-256 checksums. |

The final pre-distribution rerun passed 163 isolated Rust test executions per architecture, eight GDU adapter tests and three additional APFS Trash tests. The verified-copy regression exercised both an individual file and a copy covered by a selected folder. It checked missing evidence, a new keeper and mismatched file identity. The compact native and sidebar frames matched pixel for pixel. The packaged Apple Silicon executable also launched, scanned a disposable folder and rendered Overview.

Both final ZIPs passed all six packaging regression checks and matched their SHA-256 manifest. The packager rejected a substituted staged executable. The public-distribution check rejected both ad hoc artifacts with the expected unsatisfied Developer ID requirement. The corrected requirement also accepted an existing Developer ID–signed application using the host trust services. [Pre-distribution review and audit](SIMPLIFICATION-AUDIT.md)

The local archives use ad hoc signatures. Public distribution still requires Developer ID signing, notarization and a clean-Mac installation check for the signed artifacts.

## v0.9.0 first launch and scanning

The release passed 159 isolated Rust test executions on Apple Silicon and 159 with Intel binaries under Rosetta on macOS 26.6.2. The GDU adapter passed eight Go race-detector tests. Both release archives passed architecture, minimum deployment target, bundle integrity, tampered-helper rejection, rollback and GDU count and byte parity checks.

A fresh profile showed setup before navigation or scanning. Restarting an interrupted setup returned to the same page. A completed setup and a migrated 0.8.0 profile went directly to scan selection. Tests exercised limited access, revocation, returning from System Settings, cancellation and recovery after a failed scan. The native permission button opened the Full Disk Access pane. Readable and denied protected-location fixtures exercised both processes without changing the test Mac’s privacy settings.

The native folder picker scanned two selected disposable folders and reported their four entries. The selected-locations screen scanned a disposable Home preset and found its two entries. During a system scan, opening the assistant preserved live progress. Cancelling returned to the preceding two-item result. Rendered tests kept the assistant visible at compact and wide window sizes across every page and during scanning.

A synthetic Keychain record exercised restoration, refresh-token replacement, expiry and disconnect. The installed 0.9.0 app restored the existing ChatGPT connection and showed all three scan choices without starting a scan. The bundled scanner reported restricted access on the upgraded Mac. Its privacy settings were left at the user’s chosen level. Live approval and revocation of a macOS privacy grant across Developer ID-signed upgrades still need a clean-Mac test.

| Measurement on Apple Silicon | Observed result |
| --- | --- |
| Native GUI scan, 2,002,001 disposable entries, two runs | 13.15 and 12.41 seconds to rendered results |
| CPU time, app and scanner combined | 32.91 and 35.73 CPU seconds across cores |
| Peak main-app memory | 376–379 MiB |
| Peak combined memory, app and scanner | 626–637 MiB |
| GDU fixture totals | 2,002,001 entries, zero read errors |
| Animated loading text, p95 CPU layout and tessellation | 0.32 ms, up to 372 vertices |
| Loading text, p95 GPU draw time | 0.68 ms animated and 0.84 ms static, 65 warmed frames each |

The scale fixture used zero-byte hard-linked files distributed across 2,000 directories. GPU measurements bracket the loading text on this Mac. End-to-end scan time and memory depend on the filesystem, data and hardware.

The local archives use ad hoc signatures. Gatekeeper rejected the Apple Silicon release archive’s app. Public distribution still requires Developer ID signing, notarization and a clean-Mac launch check. Physical Intel hardware and the macOS 13 runtime were outside this run. [Apple Developer ID](https://developer.apple.com/developer-id/)

## v0.8.0 macOS release candidate

The release suites passed 150 Rust test executions on Apple Silicon and 150 with Intel binaries under Rosetta on macOS 26.6.2. Eight Go race-detector tests passed. Three additional native Trash tests used a disposable APFS volume. A synthetic Keychain test checked restoration, token replacement and sign-out.

The rendered Overview test exercises all six projections at 840, 1120 and 1710 points wide. Native sample-window checks covered compact, laptop and wide Overview layouts and the other storage and security pages. The file-management tests verified multi-select basket review, cancellation, typed permanent deletion, and preservation of deferred siblings and replaced files. A native walkthrough confirmed the red warning, disabled confirmation before typing, and the separate Trash action.

The installed Apple Silicon application completed browser sign-in, loaded the ChatGPT model catalog, and returned the correct 25% and 75% shares in a table for a fictional 2 GiB and 6 GiB comparison. The request used synthetic text with storage tools and scan sharing off. The 30-day provider renewal and 60-day local deadlines were tested with simulated times.

Both release ZIPs passed helper integrity, GDU byte and item parity, target architecture, minimum deployment-target and packaging failure checks. Gatekeeper rejected the ad hoc candidate. Public distribution still requires Developer ID signing, notarization and verification on a clean supported Mac. [Apple Developer ID](https://developer.apple.com/developer-id/)

## v0.7.0 local macOS build

The Apple Silicon release passed 144 isolated test executions, including shared list and chart selection, explicit preset review, basket evidence merging, permanent deletion of reviewed files and folders, and storage notifications. Three additional runs used a disposable APFS disk image. They verified a native Trash move, restoration when Trash was denied, and a verified installer moved from a free-space plan through the basket to Trash with its keeper preserved.

The packaged app rendered all ten storage and security views on a sample profile. A 346-item fixture included six preserved historical timestamps. The default timeline showed 340 items in the latest year. The package matched the reference GDU item and byte totals, rejected a modified helper and passed strict code-signature verification. The installed application reported v0.7.0 at launch.

## November 30, 2026 local application audit

The audited Apple Silicon build retains the v0.6.5 version label. The installed executable and helper matched the verified package. The native walkthrough used a disposable scan and profile. The original system scan in the supplied screenshots was unavailable for record-by-record comparison.

| Page | Findings and validation |
| --- | --- |
| Overview | Checked GDU root allocation and category totals against fixture exports. The monthly chart now opens the matching file preset and clears a previous category filter. |
| Explore | Fixed grouped totals that omitted the first counted hard link. Date filters, ranking and chronological sorts now use the selected timestamp. Tests cover nested scopes, bounded previews, live metadata and stale selections. |
| Space & Age | Folders were discarded after filtering, leaving folder-only results beside an empty plot. The default now includes scan roots, directories, bundles and files. Mixed groups sum direct allocation. Folder table rows retain inclusive sizes. Tests reconcile chart, group and root totals, including undated items and cross-directory hard links. |
| Duplicates | Exercised cached fingerprints, byte verification, keeper selection, cancellation and changed-file rejection. The duplicate cluster view distinguishes a pending verification from a completed check with zero verified groups. |
| Applications | Exercised size and date sorting, inferred associations, ambiguous ownership and standalone bundle review. An interaction test opens an application cluster and verifies its dated and undated members and their allocation. |
| Cleanup | Verified the review basket, journal recovery, nested developer projects, custom provider accounting and the read-only Docker request against a fixture socket. Native Trash and denied-Trash restoration both passed on a disposable APFS image. |
| Cybersecurity | Exercised the collector with a local listener and benign file fixtures, including cancellation, inbox deduplication, stale evidence and notification targeting. The sidebar now reserves space according to the unread count. |
| Storage Rescue | Exercised target shortfalls, candidate ranking, changed-file rejection, clone exclusions and keeper protection. A navigation test verifies that a focused recommendation requires an explicit selection before Trash review. |
| Scan History | Snapshot history now has its own chart controls. File filters and file rows are hidden in this mode. Reloading snapshots invalidates cached observations, including replacements with identical endpoint times. Scope compatibility and native change detection passed. |
| Preferences | Added vertical scrolling to keep expanded settings reachable in compact windows. Verified rendering at 840 × 620 points, concurrent settings protection and rejection of unreadable settings. |

**Timestamp findings.** The pinned GDU encoder writes Unix seconds and omits absent modification metadata. Open-GDU now rejects unrepresentable times at ingestion. The calendar fit discounts common build stamps and sparse historical extremes. Full history retains representable timestamps, including epoch and pre-epoch dates. Current creation and access times are available on demand. GDU directory modification time includes descendants. Saved snapshots provide the observations used for growth comparisons.

**Measurements.** The installed package and upstream GDU agreed on item counts, allocated bytes and apparent bytes on 8,192-file and 125,000-file fixtures. The isolated suite passed 145 Rust checks and eight Go race-enabled tests. Two additional safety runs exercised successful and denied Trash operations. A six-million-entry chart benchmark measured CPU frame p95 of 1.32 ms for Timeline and 1.26 ms for Density. It excludes GPU presentation. The chart now reuses visible counts, allocation and peak intensity when the viewport is unchanged.

**Packaging.** A stale helper in the development checkout advertised scan protocol 5 while the application expected protocol 7. Rebuilding from pinned source restored scanning. macOS packaging now checks the helper protocol before signing. Archive integrity, helper tamper rejection, minimum deployment target and rollback checks passed. Formatting and Clippy passed.

**Coverage limits.** Runtime validation covered Apple Silicon. Intel execution, live AI inference, macOS notification delivery, Docker Desktop and real Full Disk Access changes were outside this run. Unreadable locations still limit scan coverage. The local build uses an ad hoc signature.

## v0.6.5 Space & Age

A disposable GDU scan with 3,840 files exercised Timeline, Density, Full history and Reset view. The initial calendar fit showed 3,072 files. Full history showed all 3,840 with their original dates. The chart displayed separate dots across empty years. An automated regression also checks bin counts, allocation and retention of meaningful old dates.

The isolated suites passed 137 Rust checks on Apple Silicon and 137 through Rosetta. Both packages matched the bundled helper checks and upstream GDU parity fixtures. The installed Apple Silicon build rendered the updated chart and matched the package. On six million generated files, the final CPU frame p95 was 1.01 ms for Timeline and 0.94 ms for Density. This measures chart processing and tessellation without GPU presentation.

## v0.6.4 version label

The expanded sidebar displays the Open-GDU version from the application manifest. The upstream GDU version appears in the label's tooltip. A native Apple Silicon preview showed Open-GDU v0.6.4 on a disposable scan. The isolated suite passed 136 Rust checks on Apple Silicon and 136 through Rosetta. Both bundles passed the package integrity, helper parity, rollback and deployment-target checks.

## v0.6.3 release candidate

A standalone replay against v0.6.2 reproduced a resolved finding that stayed closed after a newer disabled observation arrived. In v0.6.3 a user decision keeps its own timestamp, and stale-result filtering uses the setting's verification time. The same replay reopened the finding, while the regression test also checked that older evidence keeps it resolved.

The native build rendered ten primary views at 840 × 620 points. A disposable Inbox profile exercised local investigation, its observation timeline, the disconnected AI disclosure gate and unread persistence on quit. An upgrade and rollback preserved the disposable settings and history byte for byte. A malformed inbox was preserved. Three forced scan-parent exits recovered, and 20 subsequent scans left no abandoned work directories.

Apple Silicon passed 142 isolated Rust checks, including both native Trash outcomes on disposable APFS. The Intel candidate passed 136 checks through Rosetta, and all eight Go race-detector checks passed. Formatting, Clippy, Go vet and workflow lint passed. RustSec and the bundled helper audits found zero known vulnerabilities. RustSec reported three maintenance advisories for packages outside the macOS dependency graphs. Monitoring added three observations to one incident over 62 seconds and saved a menu bar capacity sample. The main app used 0.10 CPU seconds over that interval. This excludes subprocesses and does not measure battery use.

Both packages passed checksum, architecture, helper-integrity, macOS deployment-target and rollback checks. The installed Apple Silicon bundle matched the verified archive, launched successfully, and preserved the existing profile byte for byte during replacement.

All paired fixture scans matched upstream GDU on file and folder counts and both byte totals. An initial comparison using different staging locations showed 0.13 s additional wall time at 125,000 files. With both bundles freshly extracted into sibling directories, seven rotated trials per fixture returned equal median scan times of 0.07 s at 8,192 files and 0.27 s at 125,000 files. At 125,000 files, median peak RSS was 59.84 → 59.64 MiB. The ten-million-entry CPU chart run gave a p95 of 1.38 ms for Timeline and 0.53 ms for Density. These measurements establish parity in the controlled scan setup. [Paired scan harness](../scripts/compare-scans.py)

Live ChatGPT inference, native notification delivery, Docker Desktop, Full Disk Access grant and revocation, native Intel hardware, macOS 13 execution and battery impact remain unverified. Both freshly downloaded public v0.3.8 packages matched their checksums and failed Gatekeeper assessment. Publication of this candidate requires approval for coordinated history remediation and access to Developer ID signing and notarization.

## v0.6.2 release candidate

The chronology regression varies the time a security setting was checked independently of scan start and finish. An older enabled result that finishes later cannot resolve a newer disabled finding. A newer disabled result reopens a verified finding even if its scan started earlier.

On macOS 26.6.2, 141 isolated Rust checks passed on Apple Silicon, including both native Trash outcomes on disposable APFS. Another 135 passed through Rosetta. Eight Go race-detector checks passed. Both architectures passed package integrity, bundled GDU parity, tamper rejection, rollback and macOS deployment-target checks. Formatting, Clippy, workflow lint, Go vet and module verification passed. RustSec and both helper audits found zero known vulnerabilities. RustSec reported three maintenance advisories for packages outside the macOS dependency graphs.

The native build rendered ten primary views at 840 × 620 points. The walkthrough exercised the local model inventory, duplicate verification, the Rescue simulation and Back navigation. A separate disposable profile exercised an inbox investigation, the timeline, the disconnected AI disclosure gate and unread persistence on quit. Monitoring added three observations to one incident over 62 seconds, and the menu bar monitor saved a capacity sample. Three forced scan-parent exits recovered, and 20 subsequent scans left no abandoned work directories. A malformed inbox was preserved. Clean launch, upgrade from v0.6.1 and rollback passed, preserving the disposable profile. The installed app in Applications matched the Apple Silicon package and preserved the existing profile during replacement.

Five rotated trials per APFS fixture matched upstream GDU v5.39.0 on item count, allocated bytes and apparent bytes. Median wall time was 0.07 s for both versions at 8,192 files and 0.27 s at 125,000 files. Median peak RSS at 125,000 files was 59.42 → 59.09 MiB. At ten million generated entries, the CPU frame p95 was 1.51 ms in Timeline and 0.56 ms in Density. No scan or chart speed improvement is inferred from this run. [Paired scan harness](../scripts/compare-scans.py)

Live ChatGPT inference, native notification delivery, Docker Desktop, Full Disk Access grant and revocation, native Intel hardware, macOS 13 execution and battery impact were outside this validation. The public v0.3.8 ZIPs matched their checksums and failed Gatekeeper assessment. The candidate remains local pending approval for repository history remediation and access to Developer ID signing and notarization.

## v0.6.1 release candidate

The native Security Inbox walkthrough used a disposable startup plist with a nonexistent executable. It verified local investigation, supporting evidence, the observation timeline, dismissal without resolution, and the AI disclosure handoff while disconnected. Marking the event unread and quitting preserved both its unread and dismissed states. Clean-profile launch, upgrade from v0.6.0 and rollback passed. The upgrade and rollback preserved the isolated settings, evidence history and inbox byte for byte. A separate launch preserved a malformed disposable inbox without overwriting it. The bundle installed in Applications matched the verified Apple Silicon package, and the existing user profile was byte-identical during replacement.

Apple Silicon passed 141 isolated Rust checks, including both disposable APFS Trash outcomes. The Intel build passed 135 Rust checks through Rosetta. Eight Go race-detector tests passed. Additional opt-in stress tests passed for a two-million-entry index and chart rendering at one, five and ten million entries. Rust formatting, Clippy, Go module verification, Go vet and workflow lint passed. RustSec and both bundled helper audits found zero known vulnerabilities. RustSec reported three transitive maintenance advisories. Both ZIPs passed architecture, integrity, deployment-target, bundled-GDU parity and tamper tests. The native app rendered the ten storage, workspace and security views at 840 × 620 points.

Five rotated trials per fixture on Apple Silicon matched GDU v5.39.0 on item count, allocated bytes and apparent bytes. At 8,192 files, median wall time was 0.08 → 0.07 s and median peak RSS was 24.7 → 24.7 MiB. At 125,000 files, wall time was 0.31 → 0.28 s and peak RSS was 62.5 → 62.3 MiB. The scan code is identical between these builds, so the observed variation does not establish a scan speed improvement. At ten million generated entries, CPU chart-frame p95 was 1.56 → 1.53 ms in Timeline and 0.68 → 0.72 ms in Density. These frame measurements exclude GPU presentation. [Paired scan harness](../scripts/compare-scans.py)

Native Intel hardware, macOS 13 runtime, live notification delivery, live ChatGPT inference, Docker Desktop, Full Disk Access changes and battery impact still require verification. Both independently downloaded public v0.3.8 ZIPs matched their checksums and failed Gatekeeper assessment. Publication of this candidate requires authorized remediation of private commit metadata and access to Developer ID signing and notarization credentials.

## v0.6.0 Security Inbox

The native walkthrough used an uninstalled, harmless startup plist under a disposable home. **Investigate Now** recorded the observation. Opening it marked it read. Dismissal left the concern open, and later samples updated the same entry. The final package restored monitoring and the same incident after restart. Clearing the fixture inbox required confirmation and persisted an empty history. A corrupted disposable inbox remained byte-identical after startup.

A monitoring run recorded ten fixture observations over 425 seconds in a single incident. Over one 345-second interval, the main app used 0.53 CPU seconds. Resident memory was 80.8 MiB at the start and 64.5 MiB at the end. The CPU result excludes collector subprocesses and the run does not measure battery impact. Five rotated trials with 125,000 fixture files matched GDU's item and byte totals, with median wall time of 0.31 → 0.30 s and median peak RSS of 59.7 → 63.4 MiB.

The Apple Silicon suite passed 138 Rust checks, including two disposable native Trash cases. The Intel suite passed 132 through Rosetta, and eight Go race-detector checks passed. The inbox tests cover listener baselines and identity changes, deduplication and cooldown, unread and resolution states, retention, stale assessments and rejection of out-of-scope AI tools. Rust formatting, Clippy, workflow lint, Go vet, and both archive verification suites passed. RustSec and the helper audits found zero known vulnerabilities. RustSec reported three maintenance advisories.

Both ZIPs passed checksum, bundle structure, architecture, bundled GDU parity and tamper checks. An isolated clean launch, upgrade and rollback preserved prior settings and scan history. The app installed in Applications matched the verified package. The existing user profile was byte-identical during the swap.

The native app queried macOS notification availability and showed that consent could be requested. Notification IDs were tested in isolation. Live notification delivery and click-through require a grant in System Settings. The disconnected Assistant handoff and scoped request handling passed. Live ChatGPT inference, native Intel hardware, macOS 13 execution and energy impact were outside this validation. Both downloaded public v0.3.8 assets matched their checksums and failed Gatekeeper assessment.

## v0.5.0 Space & Age

The Apple Silicon package ran Timeline, Density, Clusters and History on a disposable GDU scan. The native walkthrough checked the creation-date column, cluster drill-down, exact selection shared with the file table, zoom to a table selection and a saved snapshot. The chart input regression covers a drag that begins and ends in one frame, cursor-anchored zoom and a pre-1970 timestamp. The cluster test checks that every tested dimension assigns each file once and preserves its attributed allocation.

There were 133 Rust checks on Apple Silicon, including two native Trash outcomes against a disposable APFS volume. The final macOS UI binary reran its 48 ordinary tests. There were 127 Rust checks through Rosetta and eight Go race-detector tests. Both archives passed clean extraction, architecture, deployment-target, checksum, helper-integrity and upstream GDU parity checks. RustSec and the bundled helper scans reported zero known vulnerabilities. RustSec also reported three maintenance advisories. Formatting, Clippy, Go vet and workflow linting passed.

Five rotating trials per disposable APFS fixture agreed with upstream GDU on items, allocated bytes and apparent bytes in every trial. On this Mac, median wall time for 8,192 files was 0.18 → 0.17 s (0.02 s upstream). For 125,000 files it was 0.37 → 0.36 s (0.17 s upstream), with peak RSS of 61.5 → 61.1 MiB. The benchmarks measure the packaging and indexing pipeline with unchanged GDU code. [Paired scan harness](../scripts/compare-scans.py)

Three paired generated GDU-format trials per size measured the unchanged indexing path plus the chart query. The old chart sampled up to 4,500 dated files. The new chart indexes every dated file and includes all of its attributed allocation. Map setup includes sorting the result table. Viewport latency measures the spatial query and excludes painting. Peak RSS covers the benchmark process across all of its work. [Reproduce with `index_bench <count> dates map`](../examples/index_bench.rs)

| Files | Index before → after | Peak RSS before → after | Exact map setup | Viewport query p95 |
| ---: | ---: | ---: | ---: | ---: |
| 1,000,000 | 0.324 → 0.329 s | 153.8 → 173.2 MiB | 0.274 s | 0.003 ms |
| 5,000,000 | 1.623 → 1.646 s | 727.9 → 852.3 MiB | 1.785 s | 0.005 ms |
| 10,000,000 | 3.225 → 3.285 s | 1,442.5 → 1,687.2 MiB | 4.023 s | 0.004 ms |

The separate CPU frame benchmark queried, painted and tessellated 80 moving viewports per mode using varied file sizes. Timeline p95 was 1.39, 1.53 and 1.31 ms. Density p95 was 0.51, 0.57 and 0.59 ms at one, five and ten million files. These measurements include egui layout and tessellation. The native walkthrough exercises event delivery and presentation without timing them. Reproduce with `OPEN_GDU_BENCH_FILES=10000000 cargo test --release --locked --bin open-gdu renders_million_file_viewports -- --ignored --nocapture`.

The isolated clean install, upgrade, rollback and bundle-only uninstall checks preserved the saved scan and protection settings. The Apple Silicon bundle installed in Applications matched the verified archive, and the existing profile remained byte-identical during replacement. Both independently downloaded v0.3.8 public ZIPs matched their published checksums. Gatekeeper rejected both. Public release requires approved remediation of private commit metadata and Developer ID signing and notarization credentials. Live OAuth, Docker Desktop, native Intel hardware, macOS 13 runtime and battery impact were outside this validation.

## v0.4.5 crash recovery and installation lifecycle

The packaged Apple Silicon app recovered after three forced parent exits on a disposable dataset. Each helper exited after its parent was gone, and the next scan reclaimed the abandoned work. Twenty subsequent scans left no work directories. A full disposable APFS volume produced the expected disk-space error, preserved the profile and allowed a successful retry after space was restored. Additional fixtures exercise a stalled metadata helper, a disappearing scan root, abandoned work directories, pending snapshots and interrupted journal writes. Torn journal records are preserved for review and staged user files stay untouched.

A separately extracted 0.4.4 package opened a disposable profile. Upgrading reclaimed an interrupted snapshot and recovered the journal while preserving the existing saved scan and protection settings. Rolling back loaded the same data. Removing the disposable bundle preserved the profile. The installed Apple Silicon bundle matched the verified package and completed a fixture scan. The native accessibility tree exposed names for Back and Forward, and the Back shortcut returned to Explore.

133 Rust checks passed on Apple Silicon, including native Trash and recovery on a write-restricted disposable APFS volume. 127 Rust checks passed through Rosetta. Eight Go race-detector tests passed. Both ZIPs passed checksum, integrity, source-version, rollback and macOS deployment-target checks. The Rust and Go dependency audits reported zero known vulnerabilities. RustSec also reported three maintenance notices.

Five rotated trials per APFS fixture matched upstream GDU on item count, allocated bytes and apparent bytes. Median wall time for 8,192 files was 0.06 s before and 0.07 s after. For 125,000 files it was 0.26 s before and 0.27 s after, with peak RSS of 59.9 → 58.8 MiB. [Paired scan harness](../scripts/compare-scans.py)

Multi-hour operation, live OAuth, native Intel hardware and runtime execution on macOS 13 were outside this validation. Both independently downloaded public v0.3.8 ZIPs matched the published checksums and failed Gatekeeper assessment. Public release remains blocked by the repository privacy guard and unavailable Developer ID signing and notarization.

## v0.4.4 interface and responsiveness

The native Retina review covered eight main pages, Scan History and Developer & AI at 840 × 620 and 1120 × 760 points. Keyboard navigation tests exercise all main pages at compact and regular widths. The installed app generated a Rescue plan, opened a path-specific Trash review, kept permanent deletion disabled before the typed confirmation, and saved a scan history entry from a disposable profile. The native walkthrough also opened Preferences and the assistant panel.

128 Rust checks passed on Apple Silicon, including native Trash and Trash-denied recovery on a write-restricted disposable APFS volume. 122 Rust checks passed through Rosetta. Seven Go race-detector tests passed. Both ZIPs passed checksum, bundled helper integrity, deployment-target and upstream GDU parity checks. Dependency scans reported zero known vulnerabilities and three Rust maintenance advisories. The Apple Silicon upgrade preserved the existing profile during replacement and matched both verified package executables.

Three alternating trials per size on Apple M2 used the same generated GDU-format workloads. The monthly grouping order checksum and group count matched in both builds. Peak memory includes indexing and the query. [Reproduce grouping measurements with `index_bench <count> dates`](../examples/index_bench.rs)

| Files | v0.4.3 monthly grouping | v0.4.4 monthly grouping | Peak RSS before → after |
| --- | ---: | ---: | ---: |
| 1,000,000 | 0.465 s | 0.359 s | 149.9 → 153.7 MiB |
| 5,000,000 | 2.713 s | 2.096 s | 708.7 → 727.9 MiB |
| 10,000,000 | 5.808 s | 4.495 s | 1,404.3 → 1,442.5 MiB |

Five alternating warm launches measured 0.436 s in both builds through saving the first 840 × 620 frame and exiting. Five rotated APFS scan trials per fixture matched upstream GDU's item count, allocated bytes and apparent bytes. Median time for 8,192 files was 0.12 s in both app builds and 0.02 s in upstream GDU including export. For 125,000 files it was 0.31 → 0.32 s, with 0.16 s upstream. [Paired scan harness](../scripts/compare-scans.py)

Live OAuth, prolonged battery use, native Intel hardware and operation on macOS 13 were outside this validation. The freshly downloaded public v0.3.8 archives matched their published checksums. Both failed Gatekeeper assessment on the test Mac. The v0.4.4 archives are local candidates pending the repository privacy gate, Developer ID signing and notarization.

## v0.4.3 scan access

The permission tests used disposable files and directories while running both Open-GDU and the real GDU helper. They exercised readable, denied and missing locations, permission changes across process restarts, symlink rejection, and recovery of a pending scan. The recovery test seeds a previously verified result, denies current access, then restores it. The request only resumes after live verification and resumes once. Clean and seeded profile launches exercised the native status indicator. The installed app was also checked with its existing macOS permissions and the Full Disk Access Settings handoff.

126 Rust checks passed on Apple Silicon, including two native Trash checks on a disposable APFS volume. 120 Rust checks passed through Rosetta. Seven Go race-detector tests passed. Both archives passed checksum and integrity checks, including rejection of a modified bundled helper. Both matched upstream GDU’s item count, allocated bytes and apparent bytes. The installed app matched the Apple Silicon package and preserved its existing profile during replacement.

No macOS privacy settings were changed during validation. A live grant and revocation and preservation of that grant across updates signed with Developer ID still require separate verification. The indicator reports access to the protected locations tested. GDU reports scan coverage for the actual scope. [Permission checks and scan coverage](GDU.md)

## v0.4.2 scan performance

The pinned GDU v5.39.0 analyzer supplies file discovery and measurements. The adapter keeps original rule order and user rules. It collects literal directory names and simple file suffixes while inspecting GDU’s completed tree. Built-in basename rules with no possible match are omitted before the upstream cleanup classifier runs. The Rust reader parses a complete metadata record in its current buffer and uses the streaming reader for records spanning buffers. Category evidence uses a compact enum with the same labels.

### Filesystem scans

Three rotated trials per fixture on an Apple M2 Mac with macOS 26.6.2. Official GDU time includes JSON export. App time includes bundle verification, measurement, classification, export and indexing. Existing cache state varied across trials. Every trial matched GDU item counts, allocated bytes and apparent bytes. Both app builds agreed on cleanup-match counts and access and coverage fields.

| APFS fixture | Upstream median | v0.4.1 median (range) | v0.4.2 median (range) | App peak RSS median, before → after |
| --- | ---: | ---: | ---: | ---: |
| 125,000 files | 0.20 s | 0.86 s (0.85–0.87) | 0.30 s (0.27–1.11) | 59.23 → 59.09 MiB |
| 1,000,000 files | 5.76 s | 9.83 s (9.45–10.39) | 5.48 s (5.38–6.11) | 323.66 → 333.84 MiB |

The larger fixture contained 1,001,001 GDU entries, including directories. GDU reported 64,000,000 allocated bytes and 8,000,000 apparent bytes. The app’s native classification stage took 4.368 s before and 0.273 s after. The whole-scan memory figures include the analyzer process.

### Generated index workloads

Three paired trials of the same synthetic GDU-format stream at each size. Index time includes decoding and building summaries. Peak RSS covers the benchmark process, including search and workspace analysis. The 5-million and 10-million cases exercised indexing on generated records. This host had insufficient free space for equivalent on-disk fixtures.

| Generated files | Index median before → after | Search median before → after | Peak RSS median before → after |
| --- | ---: | ---: | ---: |
| 1,000,000 | 0.642 → 0.370 s | 0.062 → 0.055 s | 152.72 → 145.03 MiB |
| 5,000,000 | 3.222 → 1.689 s | 0.319 → 0.320 s | 722.58 → 684.34 MiB |
| 10,000,000 | 6.587 → 3.439 s | 0.758 → 0.747 s | 1,436.55 → 1,361.50 MiB |

Use the [paired scan harness](../scripts/compare-scans.py) for real APFS fixtures and the [generated index benchmark](../examples/index_bench.rs) for indexing. On-disk tests require enough free space for the generated fixture and each export.

### Verification

118 Rust checks passed on Apple Silicon, including both native Trash cases on a disposable APFS volume. 112 Rust checks passed through Rosetta. Six race-detector Go tests passed, including exact upstream match and category-total comparisons. Both packages passed GDU parity, helper tamper rejection, archive limits, rollback and macOS 13 deployment-target checks. RustSec and binary Go scans reported zero known vulnerabilities. RustSec reported three dependency maintenance notices.

The installed Apple Silicon app matched the verified package. Clean-profile frames covered the primary views and workspace catalog. An isolated upgrade preserved its seeded protection rules and Rescue target. A native Rescue run verified duplicates and displayed the exact-path Trash review without approving removal. The test profile recorded menu bar capacity. Four idle samples reported 0.0% CPU at the sampled resolution. Controlled battery profiling, full manual UI coverage, live OAuth and Docker Desktop, native Intel hardware and macOS 13 runtime remain outside these checks.

The duplicate benchmark returned 384 byte-verified groups from 768 copies. A fresh profile took 174 ms. The two subsequent runs took 25 and 23 ms. The README uses the existing privacy-reviewed screenshots, whose UI matches this release.

### Release boundaries

A fresh download of both public v0.3.8 ZIPs matched the published checksums. Gatekeeper rejected the Apple Silicon app. The future public package requires a Developer ID Application signature and a stapled notarization ticket. The local privacy guard also requires approval of separate remediation for historical private commit metadata before publishing the affected source branch. [Release packaging procedure](../CONTRIBUTING.md#notarized-macos-releases)

## v0.4.1 independent validation

On macOS 26.6.2, the Apple Silicon suite passed 115 Rust checks, plus two native Trash checks on a write-restricted disposable APFS image. Trash-denied recovery restored the original bytes. The Intel suite passed 111 Rust checks through Rosetta. Five Go race-detector checks passed. Both candidate archives matched upstream GDU for item count, allocated bytes and apparent bytes. Both rejected a modified helper, unsupported ZIP members and binaries targeting newer than macOS 13. Formatting, Clippy, Go vet and module verification passed. RustSec found zero known vulnerabilities and three dependency maintenance notices outside the macOS graphs. Binary vulnerability checks found zero known vulnerabilities in both packaged Go helpers.

A stale preferences window could overwrite a protection rule saved elsewhere. Saves now compare the last loaded settings to the current validated document under a lock. A failed or stale save preserves the on-disk document and disables removal review until restart. Removal impact now rejects comparisons after replacement of a scan root.

The Apple Silicon candidate was installed in Applications and its executable and bundled helper matched the verified package byte for byte. Clean and upgrade runs used disposable profiles. The upgrade preserved a seeded protection rule and menu monitor preferences. The previous local user-profile files matched their pre-install fingerprints. Native smoke checks exercised startup, the primary views and Rescue planning. The menu monitor recorded capacity samples. Full menu interaction coverage, native Intel hardware, macOS 13 execution, live OAuth and Docker Desktop, and controlled battery profiling require separate runs.

### Performance

Five rotated warm trials used the same generated APFS fixtures for every build. GDU includes export. App timings include policy verification, GDU, classification and indexing. Every round matched GDU on both byte totals and item count.

| Fixture | Official GDU | Prior local v0.4.0 | v0.4.1 | v0.4.1 median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| 8,192 files | 20 ms | 240 ms | 100 ms | 23.45 MiB |
| 125,000 files | 160 ms | 930 ms | 790 ms | 60.20 MiB |

Duplicate verification found 384 groups from 768 copies. The initial run in a fresh profile took 148 ms and two cached runs took 16 and 17 ms. Advisory Rescue planning took 7 ms median on 1 million synthetic files, 31 ms on 5 million and 60 ms on 10 million. These measurements exclude filesystem traversal and duplicate hashing. The full 10-million-file indexing, search and workspace benchmark peaked at 1.41 GiB RSS.

A fresh download of v0.3.8 passed checksum and package integrity checks for both architectures. Gatekeeper rejected the downloaded Apple Silicon bundle. This host has no Developer ID Application identity. Public v0.4.1 binaries require signing, notarization and verification of the published downloads. [Release procedure](../CONTRIBUTING.md#notarized-macos-releases)

## v0.4.0 workspace and menu bar

The isolated release suite passed 108 Rust checks on Apple Silicon, 105 through Rosetta, and five Go race checks. Both native Trash scenarios passed on a disposable APFS volume. Provider fixtures covered coding tools, model caches, infrastructure locations, overlapping projects, custom mounts, hard links, symlinks and corrupted model headers. Both macOS ZIPs passed signature, GDU parity, tampered-helper rejection, deployment target, archive limits and rollback checks.

In the packaged UI, a saved scan and rescan measured a 64 KiB increase in a synthetic Codex cache. The inspector showed the fixture’s declared GGUF model name, architecture and quantisation. The Ollama view made exactly the two documented read-only loopback requests to a disposable HTTP server and displayed the reported loaded tag. The menu bar monitor recorded a capacity sample, remained active when its window closed, and used 0.08 seconds of process CPU during a 60-second hidden observation.

On five warm trials of a 125,000-file APFS fixture, medians were 0.18 s in upstream GDU, 0.91 s in v0.3.9, and 0.76 s in v0.4.0. The app builds used 58.73 and 59.05 MiB median peak RSS. All trials matched upstream item counts and byte totals. The measured difference is specific to this run.

Run `cargo run --release --locked --example index_bench -- 5000000 workspace` to benchmark the catalog without filesystem traversal. The generated mixed project fixture took 0.088 s to catalog one million files and 0.425 s for five million. The previous bounded summary took 0.027 s and 0.137 s on the same inputs. The larger run returned 315,000 catalog rows and peaked at 721 MiB RSS including the underlying index.

Gatekeeper rejected the ad hoc Apple Silicon candidate. Local installation and launch passed. Live Docker, live ChatGPT, Login Items registration across a reboot, native Intel and a full day of capacity sampling remain outside this run. Model storage roles are inferred from known paths. Cross-provider blob ownership, orphan status and physical recovery require additional evidence.

## Independent release audit

Both public v0.3.8 ZIPs matched their checksums and were byte-for-byte identical to the artifacts from the [tagged CI run](https://github.com/datasound-projects/open-gdu/actions/runs/46305905845). The extracted binaries passed GDU parity and rejected a modified bundled helper. macOS Gatekeeper rejected the ad hoc public bundle. A clean distribution requires the [Developer ID signing and notarization procedure](../CONTRIBUTING.md#notarized-macos-releases).

For the v0.3.9 candidate, macOS Seatbelt checks passed 102 Rust tests on Apple Silicon, 99 through Rosetta, and five Go race-detector tests. Separate APFS fixture tests verified Trash success and recovery when Trash writes were denied. The new regression test holds one removal review open, confirms a second review cannot acquire the lock, and verifies that interrupted-review recovery leaves the fixture alone. RustSec and the two packaged Go helper scans reported no known vulnerabilities.

The [paired scan script](../scripts/compare-scans.py) matched upstream GDU v5.39.0 on item counts and allocated and apparent byte totals in every trial. Two runs of five rotated trials on a synthetic APFS fixture with 125,000 files produced median times of 0.15–0.16 s for GDU, 0.87–0.90 s for public v0.3.8, and 0.75–0.90 s for the candidate. Median peak memory was 59–61 MiB across both app versions. The final run had a 0.90 s median for both app versions. The benchmark includes app classification and indexing. It does not measure cold caches or a whole-system scan.

Native checks covered all primary views, Preferences, Scan History, the assistant panel, and duplicate removal review. On a German keyboard layout, Option–Command–Left and Option–Command–Right restored the previous and next pages, including while search had focus. Automated interaction tests exercised stale selections and rescanning. Live ChatGPT and Docker Desktop, native Intel hardware, macOS Ventura, and battery use were outside this audit.

## v0.3.9 release follow-up

The removal journal compacts by bytes as well as record count. The regression fixture exceeds 8 MiB and verifies that pending recovery and the outcome being written survive compaction. An incomplete final record blocks removal. Saved scans and the cleanup basket still load, and the history view reports the error. Preserve a private copy of an interrupted journal and reconcile any staged or Finder paths before setting the damaged file aside and restarting Open-GDU.

The Apple Silicon release suite passed 100 Rust checks, including the large-fixture checks. The Intel release suite passed 97 through Rosetta. Five Go race-detector tests passed. On a disposable APFS image, native Trash succeeded when permitted and restored the fixture when Trash writes were denied. The Docker test exercised the actual read-only HTTP request over an isolated Unix socket and cancelled a stalled response in 0.33 seconds, including a 0.30-second delay before cancellation.

Both rebuilt ZIPs passed checksum, signature, minimum deployment target and official GDU parity checks. The verifier rejected a modified helper, an out-of-scope archive member and an ad hoc bundle in notarization-required mode. Packaged helpers omit local Git revision, time and dirty-checkout metadata. The installed Apple Silicon bundle matched its package byte for byte and successfully indexed a disposable fixture. RustSec and binary Go scans reported zero known vulnerabilities in the audited macOS builds.

Across five paired trials, the 125,126-entry scan stayed at a 0.75-second median. Median RSS was 57.95 MiB for the previous build and 59.61 MiB for the follow-up. A 10-million-file synthetic stream indexed in 5.87 seconds, filtered in 0.72 seconds and peaked at 1.37 GiB RSS.

The current host has no Developer ID signing identity or running Docker Desktop socket. Configure a release Keychain and follow the [notarized release procedure](../CONTRIBUTING.md#notarized-macos-releases) for an Apple-verified ZIP. To validate live Docker Desktop, start it and compare **Read Docker usage** with `docker system df`. A clean Ventura install, native Intel execution and controlled battery measurements require separate environments or runs.

## v0.3.9 local removal and navigation checks

The macOS Seatbelt suite covers unreadable protection settings, aliases, item and root replacement, duplicate retainers, and refusal when a staged folder gains a child. Release tests exercised typed permanent deletion on disposable files and folders. On a separate APFS image, the native Trash test verified the destination identity. With Trash writes denied, the original folder and its contents were restored. No existing files were selected for testing.

The navigation regression test renders the real controls at 840 and 1260 points. It verifies that focused items cannot open a removal review, Back and Forward keep the basket separate from selection, stale results cannot be selected, and a same-scope rescan restores the current folder. The Apple Silicon and Intel packages passed GDU item and byte parity, strict bundle signature checks, minimum deployment-target checks, packaging rollback, and rejection of a modified helper. Intel ran under Rosetta.

Direct removal uses writable local APFS in release builds. Permanent removal checks only reviewed GDU entries and uses empty-directory removal, so unreviewed descendants remain in place if a folder changes during execution. The results report any partial deletion and recovery location. Finder remains available for a separate reviewed handoff.

The build check detected a developer path embedded by the debug GDU fallback. Release compilation now omits the fallback, remaps source paths, and fails packaging if an executable contains the build machine’s home or project directory.

### Performance

Five rotated trials on equivalent synthetic APFS fixtures matched official GDU totals. Median wall time for official GDU, the previous local build and the hardened build was 20, 200 and 100 ms for 8,202 entries, and 150, 880 and 760 ms for 125,126 entries. The larger case used 59.14 MiB before and 60.02 MiB after. Official timing includes export, while app timing also includes classification and indexing. These runs show fixture performance under the tested conditions.

The following release-mode measurements use a generated GDU-format stream. They measure Rust parsing, indexing, categorisation and a text filter. They exclude directory traversal and disk I/O. Run `cargo run --release --locked --example index_bench -- 10000000` to reproduce the largest trial.

| Synthetic files | Index and categorise | Filter and sort | Peak RSS |
| ---: | ---: | ---: | ---: |
| 1,000,000 | 0.60 s | 0.06 s | 150 MiB |
| 5,000,000 | 2.82 s | 0.35 s | 708 MiB |
| 10,000,000 | 6.13 s | 0.68 s | 1,403 MiB |

The isolated release suite passed 95 Rust checks and five Go race-detector tests. Formatting, Clippy, Go vet and module verification passed. RustSec reported zero known vulnerabilities and three maintenance notices. The bundled Go helpers passed binary vulnerability scanning on both architectures.

The validation app completed browser OAuth, loaded available models and streamed a response about an explicitly approved synthetic scan. The response matched the two-file, 8 KiB GDU allocation. The installed Apple Silicon app matched the verified release executable and helper byte for byte, scanned a disposable fixture and opened the new privacy controls.

Security monitoring produced a fresh sample after a 15-minute observation. The app used 2.26 CPU seconds and peaked at 71.4 MiB RSS over the observation, which included the OAuth and inference checks. The power source changed during the run, so battery impact remains unmeasured. The Docker response parser passed in isolation. A live Docker Desktop query requires its running local socket. Developer ID signing, notarization and clean Ventura installation remain outside these checks.

## v0.3.8 remediation review

| Finding | Impact and correction | Evidence |
| --- | --- | --- |
| Scan coverage stopped after 200 rows | Users could see the error count but could not browse all skipped directories. The dialog now renders visible rows from the full list. | The installed Apple Silicon app reported 257 read errors from a permission-denied fixture. Scrolling reached the end of the list. |
| An error writing the ZIP could discard the prior staged bundle | A failed package update could leave a new app beside an old archive. The packager now restores the previous bundle if the archive write fails. | A disposable output directory blocked the ZIP write. The old implementation lost the previous bundle's marker. The corrected packager preserved it for both architectures. |
| The minimum macOS check only read the bundle metadata | The prior check could miss a nested executable targeting a newer macOS release. It now checks the Mach-O deployment metadata of the app and the GDU helper. CI pins both builds to macOS 13. | Both v0.3.7 public archives passed the strengthened check, including the Intel app's legacy load command. Both v0.3.8 builds rejected an otherwise signed disposable helper declaring macOS 14. |

The Seatbelt runner passed 88 Rust checks and five Go race-detector tests. Rust formatting, Clippy with warnings denied and both locked release builds passed. The isolated deployment tests confirmed GDU item, allocated byte and apparent byte parity. The installed app rejected a modified helper. The dependency checks found zero known vulnerabilities for macOS and three maintenance notices outside the macOS dependency graphs. The packaged Go helpers passed binary vulnerability checks.

Five interleaved trials on identical fixtures matched official GDU byte and item totals. Median wall times for v0.3.7 and v0.3.8 were 100 and 90 ms at 8,202 entries, and 760 ms for both at 125,126 entries. Median peak resident memory on the larger fixture was 60.53 and 61.36 MiB. The timings do not show a material scan performance change.

The installed Apple Silicon app used a disposable profile for a ten-minute monitoring check on AC power. Security samples continued at the configured 45-second cadence. The storage watch showed low space, detected a new fixture file and cleared the change notification after a GDU reconciliation scan. The app process used 2.57 CPU seconds over a nine-and-a-half-minute interval that included UI interactions. Battery impact and multi-hour operation remain unmeasured.

The ChatGPT browser attempt reached the callback wait and recovered to the sign-in screen at expiration. A completed callback and live inference remain unverified for this patch. Isolated OAuth tests passed. The Docker inspection panel handled an unavailable socket and the isolated Docker protocol test passed. Live inspection requires a running Docker Desktop service and the owned local API socket.

GDU's read errors mark incomplete coverage. The application respects macOS and filesystem access restrictions. Developer ID signing and notarization still require an eligible Apple signing identity and notarization credentials. A first launch on macOS 13 requires a Ventura environment.

## v0.3.7 engineering and release checks

The isolated runner passed 88 Rust checks and five Go race-detector tests. It exercises GDU byte and item parity, cancellation and malformed exports, protected paths, hard links, APFS clones, duplicate cache invalidation, content verification, retained-copy identity at Finder handoff, native filesystem events and a controlled loopback listener. Large fixtures include a 125,126-entry real GDU scan and a two-million-entry synthetic index. SHA-256 verification of the downloaded official GDU tools, Go module verification, Rust formatting, Clippy with warnings denied and Go vet passed.

Both macOS release ZIPs passed clean extraction, architecture and version checks, signature verification, official GDU parity, and rejection of a modified helper. Intel ran locally through Rosetta. RustSec reported zero known vulnerabilities and three maintenance advisories outside both macOS dependency graphs. Both shipped Go helpers passed vulnerability scanning.

Five runs captured the first native frame and exited. Another five rotated official GDU, installed v0.3.6 and v0.3.7 on identical APFS fixtures. All fixture scans matched on allocated bytes, apparent bytes and item count. Official timing includes export, and app timing includes verification, classification and indexing.

| Workload | Official GDU | v0.3.6 median (range) | v0.3.7 median (range) | App median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| First frame and exit | — | 330 ms (290–760) | 290 ms (270–420) | 160.09 → 161.05 MiB |
| 8,202-entry scan | 20 ms | 100 ms (90–110) | 100 ms (90–130) | 23.73 → 24.20 MiB |
| 125,126-entry scan | 150 ms | 770 ms (760–900) | 780 ms (760–840) | 59.80 → 58.13 MiB |

The same 7,232-entry duplicate workload returned 320 groups and 640 copies in all runs. Median verification took 545 ms on v0.3.6, 135 ms with v0.3.7’s cold fingerprints, and 60 ms with cached fingerprints. Both v0.3.7 runs verify matching bytes. [Reproducible duplicate benchmark](DUPLICATES.md)

Two read-only system scans on the same Apple M2 Mac used the packaged GDU pipeline. The live filesystem changed between scans. Both runs reported 457 entries with read errors.

| System scan | v0.3.6 | v0.3.7 |
| --- | ---: | ---: |
| Indexed items | 6,077,317 | 6,077,340 |
| Allocated bytes | 230,444,077,056 | 230,446,796,800 |
| Apparent bytes | 299,973,052,447 | 299,975,727,567 |
| GDU scan and export | 38.46 s | 38.34 s |
| Classification | 77.70 s | 77.07 s |
| End-to-end wall time | 125.60 s | 124.99 s |
| Peak resident memory | 2.51 GiB | 2.48 GiB |

The installed app was smoke-tested at 840 × 620 and 1120 × 760 points on macOS 26.6.2. The walkthrough covered Overview charts and navigation, Explore and file inspection, Space & Age, both Duplicates views and cancellation from the Finder review, Applications, Cleanup, saving a scan to history, Preferences, and opening and hiding the assistant. Cybersecurity Quick and Deep scans finished with standard access. The test opened and dismissed the access dialog without changing permissions. The installed app relaunched with the regular profile after the test.

Screenshots came from the installed build. Overview and Duplicates use disposable fixtures. The Cybersecurity image shows aggregate counts only. Live ChatGPT sign-in and inference were last checked in v0.3.6. v0.3.7 exercised isolated OAuth and assistant tests. Live Docker inspection, long-duration monitoring and battery testing remain outside these checks. Developer ID signing, notarization and first launch on clean macOS 13 were outside local verification.

## v0.3.6 system scan and release checks

The packaged Apple Silicon app used the same read-only GDU scan as **Scan Entire System** on a real macOS boot filesystem. GDU found 6,072,333 items and measured 231,192,809,472 allocated bytes. The index identified 457 entries with read errors. This run used one eligible scan root because the system and APFS Data aliases shared a device identity. The scan did not change permissions or remove files. GDU measurement took 41.88 seconds, classification took 47.79 seconds and the full run took 99.58 seconds with a peak resident set of 2.45 GiB.

83 Rust checks and five Go race-detector tests passed in the isolated runner. Coverage included native filesystem events, the controlled loopback socket, the 125,126-entry stress fixture, and application date and size sorting. Formatting, Clippy and Go vet passed. RustSec and the packaged Go helper audits reported no known vulnerabilities for the macOS builds. RustSec listed three maintenance advisories outside the macOS dependency graphs.

Both macOS archives passed clean extraction, architecture and version checks, signature verification, item and byte parity with the official GDU v5.39.0 CLI, and rejection of a modified helper. The local Intel test ran through Rosetta. Developer ID signing, notarization and a first launch on a clean macOS 13 installation were outside local verification.

An isolated Apple Silicon session completed browser authorization, loaded the available ChatGPT models and returned a live response using approved context from the sample workspace. The answer's largest category and allocated size matched the GDU dashboard. The public screenshot contains synthetic workspace data.

Five warm trials per fixture rotated the official CLI, released v0.3.3 and v0.3.6 using the same local APFS fixtures and freshly extracted applications. Every trial matched GDU on item count, allocated bytes and apparent bytes. CLI timing includes export. App timing includes signature verification, classification and indexing.

| GDU entries | Official CLI median (range) | v0.3.3 median (range) | v0.3.6 median (range) | App median peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 8,202 | 20 ms (20–20) | 100 ms (100–110) | 100 ms (90–610) | 23.72 → 23.89 MiB |
| 125,126 | 150 ms (150–160) | 760 ms (760–770) | 760 ms (750–760) | 58.98 → 57.58 MiB |

## v0.3.3 measurements and dashboards

Apple Silicon local validation passed 82 Rust checks and five Go race-detector tests in the isolated runner. These include real GDU scans and snapshot comparisons, hard-link allocation, protected paths, cancellation, native filesystem events and a controlled loopback socket. Rust formatting and Clippy, Go module verification and vet, and both packaged helper vulnerability scans passed. RustSec reported three maintenance advisories for dependencies outside both macOS build graphs and zero known vulnerabilities.

Both macOS packages passed clean extraction, architecture and version checks, signature verification, byte and item parity with the pinned official GDU CLI, and rejection of a modified helper. Local Intel execution used Rosetta. Native UI checks covered folder drill-down, category filtering, sunburst, Space & Age zoom and fit, duplicate verification, chat collapse and reopening, and the security access dialog. A comparison of real scans of a disposable APFS volume showed 39.0 MiB of growth. The app saved a new compressed snapshot and read legacy snapshots. Final layouts were reviewed at 840 × 620 and 1120 × 760 points.

Five warm trials per fixture rotated the official CLI, v0.3.2 and v0.3.3 using the same APFS data. All ten trials matched on allocated bytes, apparent bytes and item count. CLI timing includes export. App timing includes integrity checks, classification and indexing.

| GDU entries | Official CLI | v0.3.2 | v0.3.3 | App peak RSS, before → after |
| ---: | ---: | ---: | ---: | ---: |
| 8,202 | 20 ms (20–110) | 90 ms (90–100) | 200 ms (200–270) | 23.2 → 24.2 MiB |
| 125,126 | 160 ms (150–170) | 760 ms (750–820) | 880 ms (860–930) | 58.5 → 59.4 MiB |

The 125,126-entry measurement export shrank from 6,184,560 to 366,822 bytes, a 94.1% reduction. Both fixtures took longer end to end. The larger fixture used 1.40 → 1.43 seconds of median CPU time. The temporary export still needs writable disk space.

This patch’s checks used synthetic folders and volumes. Live ChatGPT authorization was last exercised in v0.3.2. Clean Ventura hardware and Apple notarization remain outside local verification.

## v0.3.2 browser sign-in

The isolated suite passed 76 Rust checks and five Go race-detector tests. OAuth tests covered callback state and account binding, signed identity, plan scopes, private registration files, token-free serialization, and session retention when the assistant is hidden. A native Apple Silicon test build completed live browser authorization, loaded the available ChatGPT models, kept the session when the assistant was hidden, and signed out. The private registration file contained account metadata. Both macOS packages passed version, signature, and GDU parity checks. The Intel package ran through Rosetta locally.

## v0.3.1 on macOS

The isolated suite passed 73 Rust checks and five Go race-detector tests on Apple Silicon, including native filesystem events and loopback observation. The chat regression checks exercised the Context menu and verified that disabling tools removes them from the reviewed request. Model catalog tests covered retaining supported reasoning and clearing outdated choices. Formatting, Clippy, Go vet, and the RustSec vulnerability check passed.

Native views were reviewed at 840 × 620 and 1120 × 760 points. The walkthrough checked the assistant controls, developer resource navigation and inspection, the security access dialog, and a 39 MiB growth comparison from two real scans of a disposable APFS volume. Both release packages passed clean extraction, version, signature, and GDU parity checks. The Intel package ran through Rosetta locally. Live ChatGPT sign-in and inference were outside this patch’s checks.

## v0.3.0 on macOS

Local validation used macOS 26.6.2 on an Apple M2 Mac with APFS. The Apple Silicon package ran natively and the Intel package ran through Rosetta. Each ZIP was extracted into a disposable Applications folder. Tests checked the executable architecture, bundle signature, application version, GDU parity and rejection of a modified helper. The packages are ad hoc signed. Developer ID signing, notarization and a first launch on macOS 13 were outside the local checks.

75 Rust checks and five Go race-detector tests passed locally. The isolated test runner blocks writes outside its fixture and denies network access. It verifies the write boundary against a synthetic sentinel and a link before running the binaries. Rust formatting, Clippy with warnings denied, Go module verification, Go formatting and Go vet passed. The RustSec database reported zero vulnerabilities and three maintenance advisories for dependencies outside both macOS build graphs. The Go binary audit reported zero known vulnerabilities in the bundled ARM64 helper.

| Workflow | Verification |
| --- | --- |
| GDU and Explore | Official CLI item, allocated and apparent byte parity. Hidden paths, Unicode, long paths, cancellation, hard links, APFS clones, inaccessible items, filters, duplicate retention and safe previews. A separate index stress test contained two million synthetic entries. |
| Growth | Daily, weekly and monthly calculations, insufficient-data forecasts, robust anomaly detection, earlier-baseline selection, verified relocation, incompatible volume and coverage, chart clicks and native coalesced FSEvents. |
| Uninstall and recovery | Exact bundle identifier ownership, shared data, protected descendants and managed services, current identities and retained duplicates. A signed disposable bundle passed review and a simulated handoff. Separately, the native macOS Trash API moved and restored a fixture on an isolated mounted APFS volume and preserved its bytes. |
| Developer & AI | GDU-backed application and workspace evidence, project roles, managed VM and container storage, and model and dataset classification. A synthetic API response verified Docker image, layer, volume and build cache parsing. |
| Cybersecurity | Quick and Deep collection, EICAR file and ZIP recognition, benign lookalikes, observation limits, an observed loopback socket owned by the test process, signature validation, export boundaries and cancellation. The security page exposes one access-review entry point. |
| Assistant | App actions and disclosures are separate approvals. Tests exercised real GDU and cybersecurity tool execution, scan scopes, typed references, redaction, request bounds, OAuth scope and identity checks, and interrupted-stream recovery. The native sidebar opened and collapsed on the current package. |

The new Finder handoff rechecks paths after any lengthy duplicate verification. macOS Finder still handles the final selection and removal separately. An observed absent path does not measure space recovered. The bundle removal test used the simulated handoff for the application. The separate native Trash test used one synthetic regular file. The native application rendered at 840 × 620 and 1120 × 760 points. The screenshot workflow compared two real scans of a disposable volume and showed the measured growth of 39 MiB.

### Available capabilities and manual checks

- Live model discovery, reasoning selection and subscription-authorized inference were previously verified for v0.2.0 in a dedicated account using a disposable storage scan. For v0.3.0 the isolated Keychain did not reach the sign-in control during the live attempt. The new tools' live round-trip, real token expiry and account switching remain unverified. [Assistant setup and test procedure](AI.md)
- Docker guest figures were tested with a synthetic response over an isolated Unix socket. A running Docker Desktop installation was unavailable for the live query. Storage watches signal changes and low free space while the app is open. A new GDU scan measures the changed scope. [Storage intelligence limits](STORAGE-INTELLIGENCE.md)
- Live changes to Full Disk Access, native notifications, Endpoint Security, quarantine, process termination and network enforcement were outside this build's checks. See the capability and coverage notes. [Cybersecurity coverage](CYBERSECURITY.md)
- App and security results remain local until the user explicitly exports or approves an assistant disclosure. Sample screenshots use a dedicated APFS volume and synthetic files.

### Performance

Five warm trials rotated official GDU v5.39.0, the preceding storage-intelligence build and the final package on identical APFS fixtures. All rounds agreed on item count and allocated and apparent bytes. The CLI timing includes export. App timing includes GDU, classification and indexing.

| GDU entries | Official CLI median (range) | Before median (range) | After median (range) | Median app peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 8,202 | 20 ms (20–100) | 160 ms (160–190) | 100 ms (90–100) | 23.09 → 23.23 MiB |
| 125,126 | 150 ms (150–160) | 810 ms (800–840) | 750 ms (740–770) | 58.88 → 58.16 MiB |

The larger fixture used a median 1.37 seconds of CPU in both builds. Startup through first saved native frame and exit measured 290 → 320 ms, with overlapping ranges of 290–470 and 290–410 ms. On the 125,126-entry index, workspace classification took 3.30 ms and snapshot comparison 58.18 ms. A bounded first page took 1.29 ms versus 14.97 ms for a full sort. The ARM64 executable increased by 16,096 bytes and its ZIP by 1,654 bytes.

```sh
cargo test --release --locked --no-run --message-format=json > /tmp/open-gdu-rust-tests.jsonl
python3 scripts/test-isolated-macos.py --cargo-artifacts /tmp/open-gdu-rust-tests.jsonl --storage-checks
```

The `--large-fixture` option also runs stress checks on a disposable GDU dataset. Controlled cold-cache, long-duration monitoring and battery measurements are outside this run. [Paired scan script](../scripts/compare-scans.py) · [Previous release validation](https://github.com/datasound-projects/open-gdu/blob/v0.2.0/docs/VALIDATION.md)
