# Storage Rescue

![Storage Rescue showing available capacity and recovery target controls](screenshots/rescue.png)

Scan a folder or drive and open **Cleanup → Space target**. Set the total space you want available in decimal GB, choose a mode and strategy, then generate a plan. Open-GDU subtracts the volume’s available capacity and ranks eligible copies against the remaining shortfall. A volume already above the target needs no suggested removals. Verify duplicates from the same scan to qualify compatible copies for Trash review. Each recommendation shows its GDU allocation and why it was included.

| Mode | What it helps you review |
| --- | --- |
| Quick | Verified copies, caches and temporary items |
| Deep | All opportunities allowed by the selected strategy |
| Target | A short list of eligible copies and the gap to the requested target |
| AI Workspace | Models, datasets and recognized AI tool storage |
| Developer | Build artifacts, packages, dependencies and managed infrastructure |
| Archive | Valuable files to copy to a separate destination and verify yourself |
| Emergency | A focused review of copies, installers and temporary storage |
| Custom | A selected category or indexed folder within the chosen scan root |

Conservative shows a narrower review list. Balanced adds managed resources and installers. Comprehensive adds larger personal files for archival review. All strategies use the same eligibility rules.

## Selection and accounting

- The plan uses only GDU-discovered paths and GDU’s logical and allocated sizes. The shortlist omits overlap between a displayed directory and its descendants. Large categories are capped at 256 entries so the planner and UI stay bounded.
- Only byte-verified, non-retained copies with a .dmg, .pkg, or .msi filename directly in a Downloads directory can count toward a target. Rescue also requires a complete scope, valid protection settings, a capture on the measured volume and available APFS clone metadata. A keeper, a shared copy or a file whose identity changed is ineligible.
- The selector prioritizes larger eligible allocations to reduce the number of paths and chooses the smallest remaining copy that can close the gap. The result is an upper bound. A shortfall is expected when eligible copies are scarce.
- The simulator separates logical size, allocated space, and the possible range of availability after blocks are reclaimed. Trash, snapshots and shared blocks can retain space. APFS volumes can share container capacity.
- Models, datasets, application storage and managed runtime resources are advisory. Location and classification do not establish usage, model ownership, dependency safety or the ability to restore a file.

## Review and follow-up

Inspect, exclude, or protect individual items. **Ignore for 7 days** stores up to 256 rules locally. Use **Rescue preferences** to clear the ignored list, and the app’s protection settings to manage protected paths. Prefer the owning application’s review for provider-managed storage. To archive personal files, copy them to trusted separate storage and verify the new copy before considering removal.

Review selected eligible copies now or add them to the cleanup basket. Review covers one parent folder at a time. Eligible copies can move to Trash directly on writable local APFS or Mac OS Extended volumes. Finder selection is also available. Open-GDU checks policy, identities, separate allocation and equality with each retained copy before acting. Approvals expire and a new scan invalidates the old plan. In the Cleanup basket, you can separately choose permanent deletion for a checked installer after Open-GDU revalidates the plan and keeper.

**Cleanup → Past actions** records original-path outcomes. On comparable single-root scans, Rescue shows the observed net change in available capacity after reconciliation. It includes any other activity on the volume during that interval. **Storage history** opens existing growth analysis and forecasts when enough comparable snapshots are available. You can manage saved scans and removal history under **Privacy and stored data**.

The optional menu bar monitor opens Rescue and shows the latest eligible plan’s estimate and time. It reuses the monitor’s existing capacity measurements and low-space threshold. Ask the existing AI Assistant about a candidate only when you want to review what will be shared.

## Local validation

The Apple Silicon release build was exercised with disposable GDU fixtures and a macOS write-restricted test profile. Regression cases cover every mode, incomplete coverage, corrupted settings, protected paths, retained copies, APFS clones, changed identities, cancellation and navigation across rescans.

Run the planner benchmark with `cargo run --release --locked --example index_bench -- 1000000 workspace`. Set the file count to 5,000,000 or 10,000,000 for larger runs. Commas are omitted in the argument.

| Synthetic files | Advisory shortlist | Whole benchmark peak RSS |
| ---: | ---: | ---: |
| 1,000,000 | 7 ms median, 6–7 ms over 3 runs | 153 MiB median |
| 5,000,000 | 30 ms | 722 MiB |
| 10,000,000 | 59 ms | 1.40 GiB |

The shortlist timing starts after indexing. It excludes filesystem traversal, duplicate hashing, live identity checks and UI rendering. Peak RSS covers the full benchmark process, including GDU-format parsing, the index, search and workspace catalog construction.
