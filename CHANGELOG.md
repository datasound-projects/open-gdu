# Changelog

## 0.13.3

- Rename Data Science to Datasets under Explore → Developer & AI. Existing snapshots still support provider growth comparisons.
- Includes the synchronized Size over time selection and the Cleanup Basket safety and recovery improvements detailed below.

## 0.13.2

- Size over time opens chart matches and relationship-group members in the results table, with separate views for all results and checked items. Age bands can be combined or cleared individually. Sorting and filters keep the table and selection aligned.
- Chart and bulk selections leave protected paths, hard links and folders unchecked. Individual folder choices and cleanup actions use the existing filesystem review and confirmation checks.

## 0.13.1

- Cleanup tracks validation, authorization, processing and verification per item, and reports mixed outcomes independently. Verified removals clear the basket. Failures, changed paths and ambiguous results stay available for review.
- The removal journal reconciles interrupted operations against stored filesystem evidence. Retries require fresh validation and confirmation. A Finder handoff records what can be verified at the original location.
- Cleanup and Explore apply the same filesystem safety safeguards, including protected system and user Library data. Permanent deletion still requires typing `DELETE`.
- The AI Assistant can inspect redacted basket states and propose entries through its built-in MCP tools. Only the user can add a proposal or authorize removal.
- The release workflow checks dependencies and permissions, builds for Apple Silicon and Intel, and publishes the verified source installer with its SHA-256 checksum.

## 0.13.0

- The Cleanup Basket reconciles verified removals across windows and restarts. Failed operations and replacement files remain available for review.
- Explore now contains Suggestions and Verified Duplicates. Cleanup opens on the Cleanup Basket, with Space target and Past actions alongside it.
- The AI Assistant connects to the app through a built-in MCP endpoint and offers question templates for storage, cleanup, AI models, development resources and security. Local tool approval and evidence review still apply.
- The assistant keeps status and cancellation visible while waiting for browser sign-in, and redraws when the status changes.
- Cleanup, Explore, Duplicates and assistant recommendations share deletion classifications. Reviews protect credentials, app data and shared dependencies, check active use and mounted images, and require the signed-bundle review for standalone applications.
- The macOS installer validates an existing bundle’s identity, ownership, signature and running state before replacing it.

## 0.12.2

- The macOS release check now measures whether trashed files and retained APFS clones still occupy space while allowing for filesystem metadata changes.

## 0.12.1

- Overview links directly to recent storage growth, developer projects, AI resources and findings requiring attention in the Security Inbox.
- Developer and AI shortcuts open the corresponding inventory filters. Back and Forward retain the workspace section.

## 0.12.0

- The macOS menu bar opens an interactive storage monitor. Choose available space, utilization, total capacity, a compact bar or an icon in Preferences.
- View measured startup-disk capacity over 24 hours, 7 days or 30 days. A sustained decline can produce a time-to-full estimate. Optional notifications use thresholds for low available space and growth in occupied space.
- The popover ranks Developer & AI categories from the last scan and opens the corresponding app pages. Live readings share the existing volume monitor.

## 0.11.3

- Source ZIPs now use UTC archive timestamps, so building the release ZIP from the same commit in different time zones produces the same checksum.

## 0.11.2

- Security settings and investigation history preserve independent edits across windows.
- Scan history accounts for categories sharing a label, identifies unreadable snapshots, and supports clearing multi-location scans.
- Storage forecasts require recent, comparable measurements. The menu bar uses a consistent startup-volume identity.
- History and AI use the same baseline when two scans share a timestamp. An inconsistent saved capacity reading can no longer produce a forecast.
- Cleanup records verified removals separately from interrupted operations. Reviewing local recovery can resolve a journal entry while preserving its outcome.
- Source releases require successful installation and native regression checks on Apple Silicon and Intel.

## 0.11.1

- Separate windows now merge cleanup basket edits. If the saved basket cannot be read, Cleanup preserves it and offers Retry. Nested selections contribute their size once and keep unknown sizes visible.
- Cleanup presets use one age cutoff per search. Large scans spend less time checking files for eligibility.
- Chart, Space target and Security Inbox menus keep their options reachable. The development preview processes text typed immediately after a click in order.
- The menu bar retries failed capacity-history writes. The scanner rejects trailing data on a request, and the assistant validates object arguments against its tool schemas.

## 0.11.0

- Overview shows live disk measurements, growth since a comparable scan, rule matches and largest files or folders within the selected location.
- Explore remembers the last tab and valid file selection. Expand folders in place, inspect ranked items with their parent paths, or select an age band to see its files.
- Applications ranks measured bundles and identified related data. Developer & AI shows provider-scoped totals and distinguishes build output from original work.
- Cleanup counts nested selections once, separates rebuildable suggestions from items needing inspection, and filters operation history. Space target uses the additional space needed to reach the desired available capacity.
- Preferences groups existing settings by task. The menu bar links directly to Overview, Cleanup and Scan history. The assistant offers page-specific questions and still asks before sending evidence.

## 0.10.6

- Overview and Storage Rescue refresh volume capacity after file operations, foregrounding, wake and external disk activity. File allocation and charts still describe the saved GDU scan.
- Volume cards use decimal GB. Hover over **Available now** for physical free space and macOS’s separate estimate for important writes. The selected volume contributes one reading, including on APFS volume groups.

## 0.10.5

- Recheck app and scanner access from Preferences, scan errors or Scan coverage, including after a successful check.
- Keep results from readable locations when another selected root is inaccessible or disconnects. Show skipped paths in coverage.
- Restore AI credentials silently from Keychain and support a new browser sign-in after an app update changes access to an older credential.

## 0.10.4

- The checked Cleanup basket supports Trash and permanent deletion for ordinary files, folders and third-party apps from a verified saved scan. File extensions and Developer & AI classifications no longer determine eligibility.
- Review symbolic links as individual entries and preserve other names for a hard-linked file. Large folders and eligible named scan roots use the same review. macOS components, running apps, configured protections and retained duplicate copies remain protected.
- The basket identifies synced locations, apps and links and offers a scan-location picker for items outside the current index.

## 0.10.3

- Cleanup can move explicitly selected model data to Trash or permanently delete it after confirmation, including the Ollama `models/blobs` folder. The review explains the effect on models that share those files.
- User-owned project dependencies can also enter review. Configured exclusions, protected descendants, and checks for changed files still apply.

## 0.10.2

- Review checked items from a saved scan. Open-GDU verifies the original location and current removal rules, shows which items can proceed, and keeps protected or changed items in the basket.
- Cleanup shows the selected size, item paths and review outcomes. Completing an action keeps the saved scan open.

## 0.10.1

- Install from the release source ZIP with two Terminal commands on Apple Silicon or Intel. The installer prepares the build tools and installs the verified app in Applications.

- Cleanup can review a Cargo `target` folder containing a packaged macOS build and hard links whose names are all inside that folder. Trash and permanent deletion still require confirmation.

## 0.10.0 (local release candidate)

- Browse images, containers, volumes and build cache from the active local Docker context in Developer & AI. Infrastructure recognizes additional Mac runtime stores and lists virtual disk images separately.
- Overview gives more room to storage charts and labels small treemap blocks along the map edge. The toolbar identifies the last scan, the scope selector holds scan actions, and the navigation toggle sits beside the version.

- Review checked applications and developer resources together in Cleanup. Compare the retained duplicate with candidate copies before queuing them.
- Review selections across folders in a single in-app Trash or permanent-deletion confirmation. Each path is checked again before removal.

## 0.9.0 (Unreleased)

- First-launch setup brings disk access and optional ChatGPT sign-in together. Existing profiles retain their configuration. Both controls are available in Preferences.
- Choose an entire-system, selected-location or multi-folder scan. Live stages and cumulative counts come from GDU. A brief, recurring text animation respects Reduce Motion and accompanies the progress display.
- The AI Assistant stays in the upper-right corner across pages and during scans.

## 0.8.0 (Unreleased)

- All six Overview charts adapt to the available window. Chart values have their own space, and the largest files and folders have separate ranked lists.
- Cleanup supports selecting several basket entries, reviewing a folder at a time, moving files to Trash and confirming eligible permanent deletion. Old installers now match installer formats.
- Ask AI restores the active ChatGPT account from macOS Keychain for up to 60 days of regular use. Sharing reviews describe the data included, and comparison answers display as tables.

## 0.7.0 (Unreleased)

- Overview, Explore and Cleanup are the primary destinations. Files and Size over time share filters and selection. Scan history, Security Inbox and Preferences open from the sidebar.
- Cleanup presets preview candidates before adding them to the basket. Duplicate and free-space reviews retain verification evidence when the same path is queued twice.
- Eligible selections can move to Trash inside the app. Eligible ordinary files and folders also support permanent deletion after typed confirmation.

## 0.6.5 (Unreleased)

- Space & Age draws dots and local density cells without filling empty gaps between date groups.
- The default calendar fit avoids common package and archive timestamp defaults. Full history retains the original dates.

## 0.6.4 (Unreleased)

- The sidebar shows the Open-GDU application version. Its tooltip identifies the bundled GDU engine version.

## 0.6.3 (Unreleased)

- Security Inbox keeps scan observations and user decisions at their original times. A later decision cannot hide a newer observation that should reopen a finding.

## 0.6.2 (Unreleased)

- Security Inbox now orders changes to system settings by the time each setting was checked. A slow file scan can no longer make an earlier check appear newer.

## 0.6.1 (Unreleased)

- Keep older security samples from verifying or reopening a newer finding.
- Mark an event read when its notification opens during startup. Recheck the event and alert threshold before dispatch.
- Finish pending inbox saves in order on normal quit.

## 0.6.0 (Unreleased)

- Add a persistent Security Inbox with grouped observations, evidence timelines, unread review, separate resolution states and configurable retention.
- Open the inbox from the menu bar or a native notification. Keep notification text generic and require opt-in for alerts.
- Reuse the Assistant for case-specific review with explicit evidence approval and up to two read-only evidence queries.

## 0.5.0 (Unreleased)

- Explore all dated file results in Timeline and Density, with calendar or elapsed-age axes, linear and logarithmic size scales, and exact chart selections.
- Browse relationship groups based on indexed folders, apps, workspace classification, verified duplicates and other evidence. Open a group to inspect its members.
- Plot saved snapshots from comparable scan scopes in Space & Age History.

## 0.4.5 (Unreleased)

- Stop the scan helper when its parent exits and reclaim abandoned app-generated scan and preview files.
- Commit saved scans only after their exports and metadata are complete. Reclaim interrupted saves without changing committed history.
- Preserve and separate a torn final removal-journal record after validating the completed records. Leave staged files for manual recovery.
- Reject scans whose drive or root changes before indexing. Bound GDU metadata queries and show more useful scan failure guidance.
- Give Back and Forward explicit screen reader labels. Check the application version before packaging and swap macOS bundles atomically.

## 0.4.4 (Unreleased)

- Distinguish verified results, warnings, failures and destructive confirmations with shared colours and explicit labels.
- Show low-space warnings in Overview and Storage Rescue using the existing capacity threshold.
- Run cleanup protection checks off the UI thread and refresh them when the scan or preferences change.
- Keep scan cancellation accessible in Cybersecurity and show when cancellation is pending. Clear application selection when the selected app is filtered out.
- Cache calendar group keys during large date-grouped searches and preserve group labels, order and totals.

## 0.4.3 (Unreleased)

- Check macOS protected-location access for Open-GDU and the bundled GDU helper at launch, before a system scan and after returning from System Settings.
- Open Scan access when the checks detect a restriction. Show verified, restricted or unknown access in the status bar, with individual folder selection and an option to scan with current access.
- Recheck and resume a requested scan after approval in System Settings, including a requested app restart within ten minutes. Save the last conclusive access check locally for context.

## 0.4.2 (Unreleased)

- Parse complete GDU metadata records from the existing read buffer and preserve the streaming fallback for records that cross buffer boundaries.
- Store category evidence in a compact per-entry form while preserving the displayed explanations.
- Filter impossible built-in cleanup rules before running the upstream classifier. Verify exact matches and category totals on mixed fixtures.
- Recheck local installation, measurement parity, APFS removal recovery and large-index performance.

## 0.4.1 (Unreleased)

- Fail closed when a stale preferences window tries to overwrite protection rules changed elsewhere. Ignore removal impact comparisons when a scan root changed identity.
- Add Storage Rescue with eight modes, target shortfalls, a selection simulator, local protection and temporary ignores, and an opt-in Finder review for verified duplicate installer copies. Add a menu bar shortcut and show observed available-space changes after comparable rescans.

## 0.4.0 (Unreleased)

- Add a native macOS menu bar monitor with free and occupied capacity, 24-hour change, a low-space threshold, optional background operation and login registration.
- Add a searchable GDU workspace catalog for AI coding tools, local models, data science, development projects and infrastructure. Support custom folder rules, scoped growth comparisons and duplicate evidence.
- Show bounded GGUF and SafeTensors header metadata in the existing inspector and optional Ollama load status from its local API. Keep shared stores, settings and conversation history out of automatic content reads.
- Keep live menu bar capacity available if saving local history fails.
- Limit tag CI to build verification and artifact upload. Public releases use signed, notarized packages.

## 0.3.9 (Unreleased)

- Added a shared Delete review across the storage pages. Eligible local APFS files and folders can go to Trash or be permanently deleted after typed confirmation. Verified standalone applications have a Trash review.
- Added Back and Forward for page changes and folder drill-down. A same-scope rescan preserves the current page and nearest available folder. Keyboard focus never authorizes a removal review.
- Keep Back and Forward shortcuts available during search. Add Option–Command–Left and Option–Command–Right for keyboard layouts that require modifiers to type brackets.
- Fail closed when protection settings are unreadable. Check root identity, path aliases and retained duplicates. Reconcile interrupted Finder reviews by observing the original path.
- Keep the cleanup basket separate from the current selection. Validate candidates on a cancellable worker and render only the visible queue rows.
- Added controls for saved scans, the cleanup basket, removal history and fingerprint caching. Bound journal and snapshot storage and expanded assistant credential redaction.
- Remap local build paths and reject release binaries containing the build machine's home or project path.
- Enforce the removal journal's byte limit while retaining pending recoveries and the latest outcome. Report journal errors separately from saved scans and the cleanup basket.
- Serialize removal reviews across app instances sharing local state. Preserve an active Finder review when another window opens and sync the journal before removal.
- Redact pasted HTTP cookie headers and tab-separated bearer credentials before the assistant builds a request.
- Cancel stalled Docker usage reads and check the read-only request against a disposable Unix socket.
- Verify archive members before extraction, exercise release-mode removal tests in CI, and support Developer ID signing and notarization on a configured release Mac.

## 0.3.8

- Make every GDU directory read error browsable in Scan coverage, including scans with more than 200 errors.
- Roll back a staged macOS bundle if publishing its ZIP fails. Verify the app and GDU helper deployment targets against the minimum macOS version declared by the bundle.

## 0.3.7

- Added faster duplicate verification with size and sample filtering, a bounded local fingerprint cache, and byte comparison for every reported match.
- Added duplicate trees and a compact table, cross-group selection, filters and live recovery estimates.
- Reject corrupt fingerprint caches and recheck retained duplicate identities immediately before Finder handoff.
- Show full names and measured sizes in the Overview chart values lists. Adapt treemap labels to available tile space.

## 0.3.6

- Added a macOS `--scan-system` shortcut for the same read-only system scan used by the interface. Its optional benchmark mode reports scan coverage alongside GDU timing and storage totals.
- Stage the local macOS bundle from the release ZIP so both installation paths preserve the same bundle metadata.
- Updated the release showcase with screenshots from the native app and a GDU scan of a disposable workspace.

## 0.3.5

- Ranked applications by measured bundle size or known installation and creation dates. The table shows abbreviated paths that reveal the bundle in Finder.
- Added background GDU measurements for standard macOS application folders and individual bundles, independent of the main storage scan.

## 0.3.4

- Added a macOS scan access dialog with Full Disk Access settings and a native picker for individual folders.
- Explained why Open-GDU requests read access to other apps’ folders during user-initiated scans.

## 0.3.3

- Aligned the treemap, sunburst and storage categories with GDU’s per-root allocation. A second hard-link path no longer contributes the same bytes again.
- Clarified volume capacity, compacted the overview, and used round time intervals on the Space & Age plot. Category clicks search the scanned roots even after drilling into a folder.
- Compressed temporary scan data and saved measurements. Existing uncompressed snapshots still open.
- Replaced long scan-error messages with a short explanation and expandable diagnostics. Previous results remain available for inspection after a failed rescan.

## 0.3.2

- ChatGPT sign-in opens the system browser without a Keychain prompt from Open-GDU. OAuth tokens stay in memory during the app session.
- Remember registered accounts for browser reconnection after quitting. Keep active sessions when the assistant is hidden.

## 0.3.1

- Grouped model and reasoning choices, account controls, and conversation history into compact assistant menus.
- Moved scan, history, and tool sharing choices into the composer’s Context menu. The request review still shows what will be sent.
- Cleared unsupported reasoning settings when the model list changes.
- Simplified the startup, storage, and Cybersecurity pages. Developer resources expand to show evidence and review actions.
- Grouped scan comparison controls, put the result above the charts, and displayed timeline values in chronological order.

## 0.3.0

- Recheck reviewed paths immediately before Finder opens, and protect app data and managed service names across case variants.
- Choose an earlier compatible history baseline, bound Spotlight application queries, and verify the packaged version and release checksums.
- Added compatible scan timelines, storage growth comparisons and optional macOS change and capacity monitoring.
- Added application footprint and leftover review, with Finder Trash handoff for eligible signed standalone apps.
- Added Developer & AI storage analysis, an optional read-only Docker Desktop usage query and approved assistant tools for both views.
- Added the Cybersecurity workspace with local Quick and Deep scans, a unified access review, bounded evidence collection, optional snapshot monitoring, and approved ChatGPT investigation tools.
- Preserved file integrity warnings between scans and verified process identity across socket collectors.
- Bound security exports to the selected directory and rechecked retained duplicate contents before a Finder handoff.
- Removed the disabled direct file-mutation code and its Trash dependency.

## 0.2.0

- Added entire-system and folder scans through a single pinned upstream GDU helper. Cleanup classification now covers the full index.
- Added file inspection, multi-item selection, category filters, and Finder removal review with path and identity checks.
- Added a ChatGPT assistant with Keychain-backed sign-in, streamed replies, and individually approved GDU tools and disclosures.
- Hardened GDU policy reads, applied exclusions to both APFS path spellings, and kept automated classification from reading project .gitignore contents.
- Refined the native layouts, chart navigation, and chat rendering. Updated the installation and release checks for Apple Silicon and Intel.

## 0.1.1

Improved the Space & Age chart’s scaling, zoom and selection. [Release notes](https://github.com/datasound-projects/open-gdu/releases/tag/v0.1.1)
