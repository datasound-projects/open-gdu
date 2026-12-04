## Open-GDU 0.13.0 source release

Explore now includes cleanup suggestions and verified duplicate groups. The Cleanup Basket shows verified removal outcomes across windows and restarts. The AI Assistant offers contextual question templates backed by Open-GDU’s built-in MCP tools. Follow the [source installation instructions](../README.md#run-on-macos).

## Open-GDU 0.12.2 source release

Open the intelligence shortcuts in Overview to investigate recent growth, developer projects, local models and unresolved security findings. This version also includes the interactive macOS storage popover. Follow the [source installation instructions](../README.md#run-on-macos) to build locally on Apple Silicon or Intel.

## Open-GDU 0.12.0 source release

The macOS menu bar monitor adds capacity history, optional threshold alerts and shortcuts to scan results. Choose its indicator in Preferences. Follow the [source installation instructions](../README.md#run-on-macos) to build locally on Apple Silicon or Intel.

## Open-GDU 0.11.3 source release

Use the [macOS installation instructions](../README.md#run-on-macos) for a new installation or an upgrade. The source ZIP and its checksum are built from the tagged commit using UTC.

## Open-GDU 0.11.2 source release

Download the checksummed source ZIP and follow the two commands in the [installation instructions](../README.md#run-on-macos). This release corrects shared security preferences, storage history and cleanup recovery. Existing profiles are preserved by the local installer.

## Open-GDU 0.11.1 source release

Use the [macOS installation instructions](../README.md#run-on-macos) to build the tagged source on Apple Silicon or Intel. The ZIP includes the installer. Existing installations keep their settings and saved scans. See the [changelog](../CHANGELOG.md) for the cleanup, navigation and reliability fixes.

## Open-GDU 0.11.0 source release

The installation ZIP includes the app source and installer for Apple Silicon and Intel. Follow the two Terminal commands in the [README](../README.md#run-on-macos). Existing settings, saved scans and the cleanup basket use the same local data format.

Overview, Explore, Cleanup, Security Inbox and Preferences share navigation and local evidence. Review the [interface and validation matrix](UI-VALIDATION.md) for the routes, fixture tests, benchmark results and platform limits.

## Open-GDU 0.10.6 source release

**Overview → Available now** shows the bytes available for ordinary writes on the selected volume. **Volume occupied** uses the volume’s total minus physically free blocks. Both cards use decimal GB. **Scanned allocation** uses GiB and retains the date and scope of the GDU scan.

Moving a file to Trash normally keeps its blocks on the same volume. Emptying Trash can release them. APFS clones, snapshots and open files can retain blocks after a deletion. Open-GDU reads the resulting capacity from macOS after each completed removal.

APFS volumes can share a container. The selected volume’s public capacity counters honor quotas and reservations. Adding System, Data and sibling capacities would count shared storage multiple times. The details on **Available now** also show Foundation’s estimate for important writes. macOS can reclaim space under that policy. System Settings refreshes its own estimates on a separate schedule. Apple documents allocation policies, shared space and snapshot retention. [Volume capacity](https://developer.apple.com/documentation/foundation/checking-volume-storage-capacity) · [APFS volumes](https://support.apple.com/guide/disk-utility/dskua9e6a110/mac) · [Local snapshots](https://support.apple.com/en-us/102154)

## Open-GDU 0.10.5 source release

Use **Preferences → Permissions and AI connection → Recheck access** at any time. macOS controls Full Disk Access. Open-GDU remembers the last conclusive check and checks again when you return from System Settings. Multi-location scans report inaccessible roots in **Scan coverage** and retain results from readable roots. The assistant restores its saved connection silently when Keychain allows access. A locally rebuilt app can require renewed approval in System Settings or a new browser sign-in.

## Open-GDU 0.10.4 source release

Install the [tagged source ZIP](../README.md#run-on-macos) on macOS 13 or later. Open **Cleanup → Review basket**, check the paths you want to remove and choose **Move to Trash…** or **Delete permanently…**. Both actions support folders, third-party applications and files of any extension on writable local APFS and Mac OS Extended volumes. The review checks the saved scan against the current files and lists individual exclusions. Permanent deletion requires typing **DELETE**.

## Open-GDU 0.10.3 source release

Use the [two-command macOS installer](../README.md#run-on-macos). Cleanup can review checked files and folders from a saved scan, including local model data in Ollama, LM Studio, Hugging Face and ModelScope stores. The confirmation lists eligible paths and explains exclusions. Permanent deletion requires typing `DELETE`.

## Open-GDU 0.10.1 source release

Install the tagged source ZIP on macOS 13 or later using the [two-command installation guide](../README.md#run-on-macos). Cleanup can review generated Mac apps and internal hard links in recognized Cargo build folders. Both removal methods recheck the selected paths before acting.

## Open-GDU 0.10.0 source release

Explore supports multi-selection in Applications and Developer & AI. Cleanup has dedicated tabs for suggestions, verified duplicates, space targets, the review basket and operation history. The basket can review and process eligible items from multiple folders together.

First launch brings disk permissions and optional ChatGPT sign-in together. Returning users can choose an entire-system scan, selected locations, or one or more folders. Live progress shows GDU’s current stage, location and discovered entry count. The loading message respects Reduce Motion.

The assistant stays available in the upper-right corner during scanning and navigation. Existing connections restore from macOS Keychain, subject to the provider’s session lifetime. Overview charts adapt to the available window, and eligible files in Cleanup can move to Trash or go through a separate permanent-deletion confirmation.

Space & Age groups nearby files into screen-sized cells. Timeline uses dots at every zoom level. The initial calendar fit avoids common package timestamp defaults, which remain available under Full history.

The sidebar shows the application version. Hover over it for the bundled GDU engine version.

Security Inbox uses the time each system setting was checked to order observations and verify remediation, even when a scan returns after a user decision. Opening an event during startup marks it read after history loads. Pending alerts respect the current event state and notification threshold. Normal quit waits briefly for ordered inbox writes.

Investigate Now collects local evidence and opens Security Inbox. Intelligent Monitoring groups repeated observations and updates existing entries. Users can review an incident, choose retention, request native notifications, or approve a case-specific AI investigation.

Space & Age now maps the files in the current results across the available timestamp range. Use Timeline or Density to pan, zoom and make exact selections. Browse the evidence behind groups in Clusters, and use History to inspect earlier saved observations from a comparable scan scope.

Interrupted scans stop their bundled helper and leave temporary work eligible for recovery on the next launch. Saved scans become visible only after their exports and metadata are complete. The app rejects results when a previously verified root moves or disconnects. macOS packaging verifies the source version and uses an atomic bundle swap when replacing existing output.

Trash review uses neutral controls until the actual destructive confirmation. Access, coverage, findings and removal results use the same status colours. An active storage scan can be cancelled from Cybersecurity. Large date-grouped searches reuse calendar keys for sorting and group headers.

Open-GDU now checks protected-location access for itself and its bundled GDU helper. A system scan starts directly when access checks pass. If either process is denied access, the scan dialog offers macOS Full Disk Access settings, an individual folder picker or a scan with current access. Open-GDU can resume a requested scan after you grant access and return.

Scans use faster GDU export parsing, a smaller index and a shorter list of possible cleanup rules. On the million-file APFS fixture, median end-to-end scan time fell from 9.83 s to 5.48 s. Every run matched upstream GDU item and byte totals.

Set a recovery target in Storage Rescue, review GDU-derived opportunities and simulate what selected duplicate installer copies could recover. Rescue preserves a verified retained copy, reports shortfalls and hands eligible selections to Finder for Trash.

Browse AI coding tools, models, datasets, development projects and infrastructure in a searchable GDU-derived catalog. On macOS, the optional menu bar monitor shows free space, recent capacity change and the last scan’s workspace breakdown.

Delete reviews now use explicit selections and recheck saved protection rules. Back, Forward and same-scope rescans preserve navigation context. The cleanup basket has a cancellable validation worker and a virtualized list.

Preferences now includes local retention and data clearing controls. The assistant redacts common credential patterns before request review. Packaging rejects binaries containing local build paths.

Removal history now honors its byte limit while preserving recovery records. Docker storage inspection cancels an unanswered request promptly. The macOS verifier checks ZIP members before extraction.

The public 0.10.0 release contains the MIT-licensed source. Both architectures target macOS 13 Ventura or later. To build the app or create a local drag-to-Applications disk image, follow the [build instructions](../README.md#run-on-macos) and [packaging guide](../CONTRIBUTING.md#build-a-local-mac-installer).

[Validation and limits](VALIDATION.md) · [Storage Rescue](RESCUE.md)
