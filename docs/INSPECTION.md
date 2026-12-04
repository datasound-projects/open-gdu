# Inspecting and managing files on macOS

Focus an item in **Explore** and press **Space**, click **Inspect**, or choose **Inspect** in its context menu. Double-clicking a file or pressing **Return** on it also opens the inspector. Use **File properties** for classifications, timestamps and GDU hints. **Open Quick Look** uses a private, temporary copy of the checked file. Use **Open in default app** only when you want to open the original.

## Formats

| Inspection | Coverage |
| --- | --- |
| Quick Look | Recognized PDFs, common Office, OpenDocument and iWork containers, RTF, supported raster images and selected audio formats. Rendering depends on the macOS Quick Look provider. |
| Local content | Up to 64 KiB of UTF-8 or BOM-marked UTF-16 text, including source code, logs and structured text. The PNG, JPEG, GIF and WebP preview uses a bounded first image. |
| Archive listing | ZIP containers, TAR, gzip- or bzip2-compressed TAR, and CPIO where the system archive library supports the header. Lists up to 500 entries without extraction. The inspector identifies formats such as 7-Zip, RAR, XZ, Zstandard and XAR and shows metadata and bounded hex for them. |
| SQLite | Reads the schema from an immutable in-memory copy up to 12 MiB. The preview lists object names and types. WAL changes and table data are outside this view. |
| Other files and folders | Recognized signatures, registered macOS type and MIME where available, file metadata and the first 4 KiB in hex. Application bundles show fields from their indexed Info.plist. Executables and script contents are inspected as data. Video uses metadata and hex. |

Quick Look copies are limited to 48 MiB. Links, special files, unreadable paths and recognized cloud placeholders show scan metadata. Native filesystem permissions still apply. The inspector reports when a preview reaches a limit.

## Categorisation and filters

The initial pass classifies every GDU entry from names, extensions, location context, configured rules and upstream GDU matches. This pass reads only GDU output. Opening the inspector checks the file signature and macOS type registration. Explore can refine a type from this evidence for the current scan. Overview totals retain the scan-time categories. Duplicate status is a filter for content-verified groups and stays independent of the storage categories.

**Filters** combines categories, formats, duplicate status, allocated size, location and dates. Choose creation dates to query available filesystem metadata on a cancellable worker. The list and chart share the search, filters and selected files. GDU supplies modification times. Items with unavailable creation dates show a dash. Use the secondary sort and grouping controls to refine results.

## Cleanup basket

Presets preview matches. Choose the files to add. Each path contributes its allocation once even when several sources identify it. Cleanup Basket and Past actions can open before a scan. A live or restored scan must cover a saved path before Open-GDU can act on it.

Select individual entries or **Select all** in **Cleanup → Cleanup Basket**. Choose **Move to Trash…** or **Delete permanently…**. The basket reviews checked paths across folders and identifies any paths that must stay in place. A restored scan can be used after the original volume, selected items and current policy are verified. Permanent deletion has a red confirmation dialog and requires typing **DELETE**. **Remove from basket** keeps the files on disk. The basket accepts third-party app bundles and verified installer copies. Recommendations that identify duplicates also verify the retained copy.

Use **Validate selection** to check eligibility before opening a removal review. **Recheck paths** checks for changes since a bookmark was saved. The basket retains blocked, failed, stale, missing and unresolved entries, with a reason beside each. Only verified in-app removals clear an entry automatically. Past actions records the result for each path. The AI Assistant can read redacted basket states and propose entries. Adding a proposal and approving removal are separate user actions.

## Removal review

Click a row to focus it. Use checkboxes or Command-click to toggle items and Shift-click to add a range. **Select results** or Command–A adds the current results. Switch between Files and Size over time to inspect the same selection. Changing the result query clears the previous selection. Inspect an item there, reveal it in Finder, ask AI about selected items, or use × to remove it from the list. The allocation estimate collapses nested selections. Shared blocks, Trash, and filesystem snapshots affect actual free space.

Use **Move to Trash…** for eligible selections in Files or Size over time, or open the item menu in Overview. Duplicates, eligible developer resources, standalone applications, cleanup suggestions and the free-space plan also open removal review from the relevant item or selection. On Overview, select a file tile or a largest-item row. Double-click a largest-item row to open it in Explore. Path charts retain folder drill-down. Category and date aggregates open filtered views. **Back** and **Forward** also work with **Command–[** and **Command–]**.

Cleanup Basket shows a safety classification for each indexed path. Regenerable and user-managed items still require explicit review. Dependency-sensitive resources such as shared model blobs and managed virtual disks stay in place when Open-GDU cannot verify their dependencies. Application data, credentials, synced locations, system resources and unverified items stay protected. macOS-managed data in the user Library is protected. Cache, log and Xcode DerivedData locations remain subject to normal verification. A standalone application goes through a signed-bundle Trash review even when it came from the basket.

Direct Finder review covers the focused item or up to 256 selected paths with the same parent. The review lists the affected paths and checks protected locations, permissions, retained duplicate copies, changes since the scan began and unreviewed children. Open-GDU checks open files visible to the current account and macOS disk-image mounts. A permission or verification failure stops the affected review. Checks run locally and reflect the system at the time of review and execution.

In the basket, selecting a symbolic link affects that directory entry only. Other hard links to a selected file stay in place. Folder review requires exact directory entry counts. Use the owning model or container manager for shared runtime data. A new scan clears selections from the old index.

In a release build on a writable local APFS or Mac OS Extended volume, click **Move to Trash** to remove reviewed items from their original locations. To remove reviewed files or folders irreversibly, choose **Permanent deletion…**, type **DELETE**, and click **Delete permanently**. A checked folder may include a large number of entries. Open-GDU verifies the whole folder before acting. Direct uninstall recommendations and the free-space plan offer a Trash review.

The operation journal records the approved original path, and the results show the verified Trash destination. To recover a trashed item, move it from Trash to the recorded original location. The **Select in Finder** option leaves confirmation to Finder. Open-GDU can check whether the original path is still there, but Finder does not supply a verified removal result. If verification finds a changed item, the app stops and restores what it can without overwriting another file. The results report any remaining recovery path or partial outcome. Scan again to measure the resulting storage use. Trash and shared blocks can still occupy storage.

After an interrupted write, Open-GDU validates the completed journal records. It restores a missing delimiter when the final record is readable. An incomplete final record is preserved in the local app data folder for review. An unreadable completed record still blocks removal. On restart, Open-GDU checks saved removal evidence and keeps unresolved outcomes in the basket. It never resumes deletion automatically. Any staged user files remain available for manual recovery at their recorded paths.

See [validation and known limits](VALIDATION.md) for the release checks.
