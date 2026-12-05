# Architecture

```mermaid
flowchart LR
    S[Selected roots] --> G[GDU scan process]
    G --> J[Versioned GDU JSON exports]
    J --> I[Flat Rust index]
    J --> C[Pinned GDU cleanup classifier]
    C --> I
    I --> V[Native views and charts]
    I --> D[Targeted duplicate verification]
    I --> Q[Cleanup review]
    D --> Q
    Q --> P[Revalidation and local journal]
    P --> N[Native filesystem operation]
    N --> G
    J --> H[Optional local snapshots]
```

## Index and workers

`gdu.rs` verifies the macOS resource seal, validates the request protocol and export envelope, and manages cancellable workers and private temporary files. The single Go helper calls GDU’s volume getter, analyzer and cleanup classifier. A scan returns the exact policy revision applied to its scope. The stdout stage stream provides real item counts, and stderr is retained in a bounded diagnostic buffer. The Rust parser streams the compressed export into a cancellable flat preorder index. Each scan runs offline.

`model.rs` streams GDU’s nested export into a preorder vector. Each entry stores its parent and the index immediately after its subtree. Paths are reconstructed when needed. This avoids retaining a full path for every file or simultaneously deserializing another complete Rust tree. File categories are mutually exclusive. Upstream cleanup and duplicate-group membership are separate attributes. Individual GDU hard-link entries can each show allocated bytes even when the root counts the storage once. The composition therefore assigns the remaining allocation to **Directory overhead / hard links** and keeps top-level totals from GDU.

`analytics.rs` builds rows and chart samples on a worker, and `views.rs` renders the visible table rows. Size and date sort tie-breakers are stable by index. Largest among oldest uses 30-day age buckets then size. Oldest among largest uses powers-of-two size buckets then age. Opportunity ranking uses a weighted sum of `ln(1 + allocated MiB)` and `ln(1 + days since modification)`. It computes each matched item’s score once per ranking query. Both weights are adjustable. Directory age uses the modification time exported by GDU, which can reflect the newest contained item. Creation, installation and access times are independent concepts and unknown values are left unavailable.

The duplicate worker groups GDU entries by logical size and checks live file identities. Large files are sampled before full BLAKE3 hashing, and candidate matches are compared byte for byte. The versioned local cache stores fingerprints without paths and rejects corrupt records. Cache hits still require exact comparison. A bounded worker pool reports progress and verified groups to the Duplicates view. Finder review verifies content again and checks both selected and retained identities at handoff. [Duplicate engine and benchmarks](DUPLICATES.md)

### Native rendering

`visual.rs` provides shared styles, dimensions and font-measured truncation. The interface uses the available logical width to collapse the navigation, arrange Overview cards and dock or float the assistant. The inspector fits previews into its current content area and expands metadata on demand.

`charts.rs` takes a bounded set of largest children on a cancellable worker. It sums the remaining allocated bytes into **Other paths** and reports the number of entries with zero allocation. The treemap and sunburst use these results without rewalking the index during rendering. Items outside the chart remain accessible in Explore. Explore keeps the result IDs and selection for both file views. Size over time builds a cancellable spatial index on demand from those same IDs. The index uses file allocations from GDU and attributes repeated hard links once. The painter queries bounded display cells containing exact counts and allocations. Area selection queries the underlying files directly. Cluster membership reuses the indexed hierarchy, application associations, workspace classifier and verified duplicate membership. Scan history uses the same scope checks for snapshot charts and comparisons.

`inventory.rs` uses Spotlight records and bounded bundle-manifest reads on macOS, the installed-program registry on Windows, and system package queries on Linux. Storage figures come from exact indexed paths. Related macOS data is inferred from exact bundle identifiers at specific per-user locations. A shared identifier prevents attribution of those components to individual bundles. The macOS review checks the signed code and sealed resources, receipt ownership and known service indicators. Open-GDU never launches an uninstall script.

`history.rs` stores settings, removal outcomes, the last verified scan impact, an optional cleanup basket and private snapshot directories. `OPEN_GDU_DATA` overrides the OS local application-data directory. State files must be regular files with one link. Snapshot exports resolve within their saved directories. The journal compacts completed records and retains pending recovery entries. New snapshot saves respect the user’s count limit and a 1 GiB quota. Snapshot copies and comparisons run on cancellable workers. Comparisons verify scope, volumes, exclusions, skipped mounts, settings and GDU totals. A bounded sample provides native identity evidence for relocation.

`growth.rs` samples native available capacity for each scanned root and derives daily, weekly and monthly change, growth outliers and cautious capacity projections from compatible observations. macOS FSEvents coalesces changes to the watched scope. A reconciliation scan alone updates GDU allocations. The monitor uses the application's existing job and repaint lifecycle, with its own opt-in watch and capacity interval.

`workspace/catalog.rs` builds the workspace catalog from the current GDU index on a worker. Each regular file contributes to one module and at most one project. The view pages filtered results and the assistant shares approved aggregate evidence. Ollama and Docker queries run on request and keep runtime figures separate from measured allocation.

`menu_bar.rs` owns the AppKit status item and transient popover. A local lease lets one instance per profile subscribe to startup-disk readings from the existing live capacity worker. It keeps bounded capacity history, displays the latest GDU workspace summary, and preserves live capacity if a history write fails. Login registration uses macOS Login Items. [Workspace and monitor guide](STORAGE-INTELLIGENCE.md)

## AI tool boundary

On macOS, the optional assistant has a network worker for OAuth and streamed Responses API requests. Tool proposals are accepted only from completed, validated Responses output. The UI reviews each proposed operation before dispatch to a closed list of local actions. The dispatcher uses the active GDU index, existing scan and duplicate workers, local snapshots and the established preview reader. There is no mutation dispatch in the assistant. Tool results use bounded pages, scan-bound references and a second disclosure review before continuation. The audit trail is a bounded session-local list of tool names, timestamps and outcomes.

## Mutation boundaries

`operations.rs` and `platform.rs` prepare explicitly selected regular files and eligible folders for removal. Roots, reparse points, symlinks, ambiguous names, hard links, incomplete paths, protected locations, backups, dependency trees, sensitive application data and known cloud placeholders are blocked. Protection checks include macOS Data-volume aliases. GDU’s configured deletion restrictions and policy revision are checked again before handoff.

Before staging a file its current size and modification time must match the GDU record. The review binds its identity, length, modification time, link count, resolved path and parent. macOS checks folder descendants and counts before handoff. A removed, relocated or replaced file fails preflight.

A durable journal records intent before removal and an outcome for each path. Interrupted entries remain visible. In release builds, operations/local.rs revalidates identities and stages eligible entries on writable local APFS or Mac OS Extended (HFS+) volumes. It verifies the native Trash destination or performs the explicitly approved permanent operation. Permanent deletion requires typed confirmation. Users can also select the reviewed paths in Finder.

Duplicate and free-space findings retain their evidence when merged with other entries in the basket. At review time, the current scan, keeper and byte checks are required again. Rescue also requires a current eligible plan and separate allocation.

Application removal uses a separate, Trash-only review of one verified standalone bundle. The same path, subtree, duplicate and journal checks apply. The application-specific checks are repeated before handoff. Associated preferences, containers, user data and services are outside the operation.

Finder selection is pathname-based. Selection and filesystem changes after handoff remain possible, so the review asks the user to confirm the paths in Finder. The app verifies absence from the original paths and rescans as needed. Observed allocation change is a before/after scan difference and can include unrelated filesystem changes.

## State ownership and refresh

| Data | Owner | When views update |
| --- | --- | --- |
| Live capacity | Native volume measurements, keyed by volume identity | Overview and Space target request the displayed volume. The menu bar consumes available startup-volume samples. Scan history keeps the capacity recorded at scan time. |
| Files, size over time and storage maps | The accepted GDU scan and its immutable index | A successful scan replaces the index and invalidates derived rows, charts and selections. Navigating among views reuses the index. |
| Selections | Window-local selection of IDs in the active index | Changes carry a distinct revision even when two views edit copies independently. Basket actions use the checked paths in the review window. |
| Cleanup basket and operation history | Locked profile records | Windows merge basket edits under a lock. Item identifiers survive refreshes of the same bookmark. A removal binds approved items to journal records before touching files. Recovery checks the original location and recorded evidence before clearing entries. macOS file events trigger reads of changed records. Verified removals invalidate affected previews, duplicate evidence and space plans while preserving the dated scan. |
| Application inventory | Inventory records keyed by bundle location, with separate allocated-size evidence | Inventory refresh restores selection by path. A newer explicit bundle measurement supplies the size for both table and inspector. Failed measurements appear as unknown. |
| Scan history and workspace trends | Persisted snapshots ordered by scan time and export identity | A changed snapshot list invalidates comparisons and trends. Choosing a different pair discards pending and displayed results for the previous pair. |
| Preferences | Validated settings in the profile | Saves compare against the previously loaded settings under a lock. Other macOS windows reload changed preferences and invalidate affected cleanup reviews. |

A recorded file size describes the scan that produced it. A confirmed removal can invalidate an action immediately even when the original file still appears in that scan. The removal backend checks the live path and its identity before acting.
