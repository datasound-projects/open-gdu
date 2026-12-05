# Open-GDU 0.11.0 interface validation

For the repeatable page, workflow and platform checks, use the [verification checklist](VERIFICATION-CHECKLIST.md).

This version keeps three primary destinations. Overview shows live capacity and the last scan. Explore identifies what owns the space. Cleanup collects decisions and records their outcomes. Security Inbox, Scan history and Preferences remain accessible from the sidebar. The assistant stays in the toolbar.

The screenshots show the same disposable workspace at 1260 × 820 logical points. Volume capacity comes from the Mac at capture time. The scan contents are identical. [Before, 0.10.6](screenshots/interface-before.jpg) · [After, 0.11.0](screenshots/interface-after.jpg)

## Destination and interaction coverage

“Native journey” means a packaged macOS application operated through its own rendered controls. Its development mirror also compared a compact frame to the native pixel buffer. “Regression” means a check in the codebase exercising the data model, native operation or egui interaction. Both use disposable test data. The final row describes checks requiring a real account or system consent.

| Destination | What was reviewed and checked |
| --- | --- |
| Global navigation, toolbar and status | Expanded and collapsed navigation, Back/Forward, scope, scan timestamp, search, last subpage and retained selection. Native journey at 454 and 1272 points and keyboard navigation regressions. Search, filters and chart work use the currently displayed scope. |
| Overview and scan coverage | Available, occupied, total and measurement time come from the selected volume. Indexed allocation, date, read errors and scope come from GDU. A comparable snapshot enables growth. Ranked files and folders follow the selected map location. All six projections have layout regressions, including small blocks and full labels. |
| Explore → Files, Selection and File inspector | Entire-scan ranking and expandable folder browsing, sibling sort, path context, selection across navigation, bounded preview, metadata and reveal. Regressions cover cancelling a query, stale selection and inspector identity. Multiple selected paths can enter the basket. |
| Explore → Size over time | Timeline, Density, Relationship groups and Age distribution share the scoped index. Linear/log size, date basis, pan, rectangular selection, date outliers, undated entries and table synchronization have regression coverage. Native journey opens the age histogram. A separate chart measures saved observations. |
| Scan history, Compare, Trends and forecasts | Save current scan, pick observations, verify scope and time order, compare directory/category/application/workspace changes, navigate to current paths and expose forecasts only with enough observations. Native journey opens and dismisses History. Comparison tests cover mount identity, missing data and changed rules. |
| Explore → Applications, app details and leftovers | Bundle, associated data and combined footprints can be ranked separately. Overlapping bundles count once. Running status comes from the observed app inventory. Inspect associated paths, ownership and unknown sizes. Native captures plus inventory and selection regressions. |
| Explore → Developer & AI and resource details | Coding tools, local models, data science, development and infrastructure use classified scan paths. Provider totals exclude nested double counting. Shared model storage, configuration, source work, caches and managed resources have distinct removal implications. Native journey selects a resource and inspects Docker images, containers, volumes and build cache through a disposable Unix socket. |
| Explore → Suggestions | Rule evidence, allocation, selection and inspection needs appear together. Download, size, cache and installer presets and filtering use indexed data. Native captures plus selection and classification regressions. |
| Explore → Verified Duplicates and comparison | Candidate verification, progress, keeper choice, copy locations and selection for the basket. The attributed maximum is an estimate. Byte verification and retained-copy checks run again before removal. Native journey verifies two equal files and inspects both copies. |
| Cleanup → Space target | Live available GB, desired available GB, ranked candidates, selected estimates, remaining shortfall and observed capacity after an action. A satisfied target credits zero additional bytes. The native journey generates a plan. Numerical and keeper tests cover already-satisfied and incomplete targets. |
| Cleanup → Cleanup Basket, removal review and results | Check individual items or all, inspect, sort, review eligible and blocked paths, then choose Trash or typed permanent deletion. Nested selections and volume aliases contribute one size. An unchecked child prevents removal of its parent. Tests cover changed files, links, retained copies, protected paths, local operations and recovery after partial failure. |
| Cleanup → Past actions | UTC timestamp, action, original path and outcome. Date, operation and result filters use the retained journal. Trash recovery guidance and permanent-removal guidance are distinct. Bulk history rendering is virtualized. |
| Security Inbox and evidence | Findings, Overview, Files & Malware, Network, Applications & Privacy, System & Persistence and Scan evidence. Inspect observations, source, first/latest occurrence, confidence, review disposition, technical evidence and coverage. Local collector and inbox tests use fixtures. Empty states describe which observation is missing. |
| AI Assistant, optional connection and sharing review | Docked and floating layouts, collapse and restore, suggested prompts, session state, model chooser, chat history and evidence review. File, app, workspace, duplicate, history and security contexts require explicit approval. Regressions cover account isolation, redaction, interrupted replies and synthetic model responses. |
| Preferences | The native journey opens General, Storage, Scanning, Protection & verification, Developer & AI, AI assistant, Security, Stored data and About. Path validation runs on submission. Stored-data clearing requires confirmation. Preferences and History dismiss with Escape. |
| Setup, scope, progress and errors | First launch, interrupted setup, migration, denied/revoked access, optional sign-in, entire system, mounted locations, multiple folder selection, retained scans, cancellation and recovery. Chosen roots appear above the mounted-volume list. Compact native journey scans a disposable home. Reduced-motion rendering has a regression test. |
| Menu bar and secondary surfaces | Reviewed menu ownership, close/hide/quit, login-item state, last sample and scan time, thresholds and direct Overview/Cleanup/History actions. Reviewed scope, coverage, file preview, removal results, security access, stored-data confirmation, native pickers, Quick Look, notifications and assistant sharing. Formatter, lifecycle and confirmation tests cover the app-controlled portions. |
| External services and system-owned UI | Live ChatGPT sign-in, Apple permission prompts, login registration, Finder/Quick Look rendering, VoiceOver speech and sending a real notification were outside the fixture run. The review used the existing platform paths and synthetic consent flows. No credentials or real user files were needed for the tests. |

## Audit findings and changes

The repository-wide Ponytail audit found duplicate UTC display logic in history and Security Inbox, two styling functions that only forwarded their arguments, and repeated tests for the same scan in the dashboard. The implementation uses one formatter, calls the existing controls directly and shares the scan branch. The dependency list is unchanged.

Correctness review found inflated basket and provider totals for nested entries, ranking outside the selected map scope, and shortfall calculations that treated the desired available capacity as additional required space. Regression fixtures now cover these cases. Accessibility testing found a floating-window ID mismatch on Escape and a development mirror that omitted dropdown values. Window IDs now match the keyboard handler and the mirror reads the current value of a combo box. Destructive confirmations retain their own keyboard handling.

## Large-index benchmark

Three paired runs of the optimized index benchmark used 4,000,000 files, 4,004,001 total entries, and 16,384,000,000 allocated bytes on the same Apple Silicon Mac. Run order alternated. Values below are medians. Both builds returned 428,000 matches and the same grouped order checksum. The viewport measurement times the chart index query.

| Measurement | 0.10.6 | 0.11.0 |
| --- | ---: | ---: |
| Build index | 1.489 s | 1.484 s |
| Search | 0.233 s | 0.233 s |
| Group by month | 1.418 s | 1.458 s |
| Build chart index | 1.452 s | 1.448 s |
| Workspace catalog | 0.326 s | 0.326 s |
| Space-target shortlist | 0.023 s | 0.022 s |
| Viewport query, median / p95 | 0.151 / 0.172 ms | 0.147 / 0.166 ms |
| Peak resident memory | 688.6 MiB | 688.6 MiB |

Grouping took 40 ms longer in this sample. Its grouping key and ordering are unchanged. Timings depend on the machine, mounted volumes and competing workloads.

## Native performance and transaction checks

On an Apple M2 running macOS 26.6.2, five alternating launches per build scanned the same 24-file fixture and captured the first usable Files screen at 840 × 620. One warm-up per build was excluded. The median time from process start through capture and exit was 0.771 s on 0.10.6 and 0.723 s on 0.11.0.

Two 45-second idle samples per build used the same Overview fixture with alternating build order. The table gives both samples. macOS scheduling and other processes affect wakeups and resident memory.

| Idle measurement | 0.10.6 | 0.11.0 |
| --- | ---: | ---: |
| Process CPU time | 89.3 / 20.7 ms | 9.2 / 9.1 ms |
| Interrupt wakeups | 92 / 37 | 25 / 19 |
| Process footprint at end | 140.1 / 129.8 MiB | 130.4 / 129.9 MiB |
| Physical disk read / write and package-idle wakeups | 0 in both runs | 0 in both runs |

The local release passed 179 Rust and 8 Go test executions in the isolated runner. Additional tests on newly provisioned volumes exercised successful and denied Trash operations on APFS and HFS+, permanent removal of disposable model data from a saved scan, and an APFS basket containing an ordinary file and a verified installer copy. The keeper survived both review and removal. Space Target requires evidence of independent allocation. An HFS+ volume that cannot establish this evidence can still use the ordinary checked basket.

On the disposable APFS image, an external write refreshed the reading in 1.824 s, emptying the fixture Trash in 2.005 s, an in-app Trash action in 0.001 s and in-app permanent deletion in 0.015 s. Foreground and wake notification tests each refreshed in 0.015 s. A shared-container test observed a real unmount and remount in 9.037 s. The wake test delivered the platform notification without suspending the host.

Packaging checks covered safe replacement and rollback, binary and bundle version mismatches, the deployment target, archive limits, and the notarization release guard. The drag-install test compared item and byte counts with GDU and rejected a modified scanner. Public downloads follow the project's source installation workflow. Developer ID signing and notarization apply to a future prebuilt public installer.
