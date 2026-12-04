# Storage intelligence on macOS

## Explore → Size over time

**Timeline** and **Density** use the same results as Files. Choose **Entire scan** to include indexed roots, folders and application bundles. Each point or cell sums directly attributed allocation. A folder contributes its GDU total less its counted immediate children. A repeated hard link contributes once across its scan root. The table shows inclusive folder sizes so you can find large trees. Open **Scan coverage** in the status bar for exclusions and directory read errors.

The date selector offers GDU modification time and live filesystem creation and last-access times where available. For directories, GDU reports the latest modification in the subtree. Filesystem policies can delay access-time updates. Missing dates appear in the undated count and allocation.

Timeline, Density and Relationship groups open on **Latest 12 months**, ending on the day of the latest eligible file or folder timestamp in the results. **Reset view** returns to that period. Packages can preserve fixed dates such as January 1, 1970. The chart skips known package stamps and future days when choosing its anchor. If every date is a known stamp or in the future, it opens on **Full history** and explains why. Zooming changes which points are visible. The table keeps all matching items.

**Calendar dates** fits a wider range of recorded dates. On scans with at least 100 eligible dates it starts at the first percentile if the oldest date is more than a year earlier. **Full history** includes every representable recorded date, including dates before 1970.

**Relationship groups** groups the current results by evidence such as an indexed parent, application bundle, project marker or verified duplicate set. Open a group to see its members, attributed bytes and date range. Click a member to select it or double-click to open it in Explore.

**Age distribution** splits directly attributed allocation into four age intervals and a separate group for dates after the scan. Choose a bar to select matching items in the table. The chart reports missing dates separately.

**Scan history → Trends and forecasts** shows whole-scope allocation at saved scan times. Only comparable, complete scans contribute observations. Use **Snapshot dates** to limit the historical chart.

## See what changed

1. Scan a folder or volume and open **Scan history**. Choose **Save current scan** to record a baseline.
2. Scan the same scope again. Choose the earlier scan and either the current scan or a second saved scan. Select **Compare scans**.
3. Expand the directory, file, application or ecosystem changes. Use **Explore** to locate entries that are present in the current scan. Save more scans to build timelines for allocated space, volume availability, categories, application footprints and developer resources.

Timelines require complete scans of the same roots, volumes, mount coverage and settings. The comparison picker requires a verified matching scope. Older snapshots without this evidence remain available to inspect. Category history also requires matching category rules. Application history requires matching bundle identity and indexed coverage. Storage changes in parent and child directories can describe the same files. **Appeared** and **Disappeared** describe paths. The app reports **Relocated** only when sampled large files have matching native identities, sizes, times and allocation on the same volume.

Daily, weekly and monthly windows use nearby observed scans and show how far apart they were. The latest growth rate is compared with the median and median absolute deviation of previous rates. Available-space forecasts need at least five eligible intervals over at least seven days, a consistent decline and a bounded projection. The displayed range reflects changes in the observed rates. APFS snapshots, shared extents and other activity can affect space available. Application and category growth are changes in indexed allocation. They can differ from changes in free space.

In **Preferences → Storage**, choose **Watch scanned locations** to receive macOS change notifications and sample free capacity while Open-GDU is open. Choose a low-space threshold. **Rescan watched locations** reconciles changes with GDU. Monitoring does not calculate file sizes from events or start unattended full-disk scans. It stops if a watched root or mount changes. The status bar links storage alerts back to history.

## Review an application for removal

1. In **Applications**, expand the app. Its bundle is measured at the indexed location. The separate related-data list uses exact bundle identifiers at known locations and labels these associations as inferred. Potential leftovers require a matching saved inventory, prior scan coverage, and the absence of the old bundle from the current scan and inventory.
2. For an eligible app, choose **Delete app…** and review the bundle path, identity, item count and allocated bytes. Quit the application first. An unreadable or stale file, protected descendant, link, registered package or known managed service can prevent removal.
3. Choose **Move to Trash** on writable local APFS or Mac OS Extended volumes, or **Select in Finder** for Finder's review. Open-GDU records the outcome. Scan again when you want updated storage totals. The removal history identifies the original bundle path and the verified Trash destination for in-app moves.

To choose either Trash or permanent deletion for a third-party app, add the bundle to **Cleanup → Cleanup Basket**. Quit it, check the bundle path and confirm the action.

The direct uninstall workflow handles one signed and verifiable standalone bundle in `/Applications` or the user’s Applications folder. It leaves inferred caches, preferences, containers and personal data in place. For managed or receipt-installed software, use the vendor’s instructions. Spotlight visibility and Apple’s available metadata limit the inventory. Last-use, group-container ownership and arbitrary external service ownership are unavailable. Bundle allocation is an upper bound for recovery. Trash relocation alone may not increase free space.

## Inspect development and AI resources

Open **Explore → Developer & AI** after a scan. Use the ecosystem selector and filter the displayed resources. Each result gives the local marker or format behind its role and links to the indexed item. The largest 64 resources per ecosystem are displayed. The reported totals include other matching resources in the scan. Project rows can overlap ecosystem rows. A development cache, dataset, custom model or training checkpoint can still be valuable or shared.

In **Explore → Developer & AI → Infrastructure**, open **Docker images, containers & volumes** to read the selected local engine. Browse images, container writable layers, volumes and build cache by size. Shared image layers count once in the layer total. These are measurements inside the runtime. The file inventory below measures host allocation, including recognized Docker Desktop, Colima, OrbStack, Rancher Desktop, Lima and Podman storage. A stopped runtime can still have host files in the scan.

The inspector honors the local Docker context, `DOCKER_CONTEXT`, `DOCKER_HOST` and `DOCKER_CONFIG`. It reads disk usage over a Unix socket owned by the current user. Select a local context if the active context points to a remote host. Use the owning runtime to manage images, containers, volumes and caches. [Docker contexts](https://docs.docker.com/engine/manage-resources/contexts/) · [Engine disk usage API](https://docs.docker.com/reference/api/engine/version/v1.44/)

Recognized GDU build or cache candidates link to the regular removal review when eligible. The owning tool can be better placed to clean its managed resources. A rebuild may take time or download data. No ecosystem commands are run from a cleanup hint. See [file inspection and removal](INSPECTION.md) and [assistant approvals](AI.md).


## Developer and AI workspace catalog

Use **Explore → Developer & AI** to browse five modules and filter by provider, search term or project. Sort by allocated size, modification date or name. The inventory represents readable regular files in the current GDU index. Each file contributes to one module and at most one project, with nested projects receiving their own file totals. Directory overhead is excluded. GDU-attributed hard-link aliases and symlink references add no extra allocation. APFS clone and snapshot sharing can limit physical recovery.

| Module | Evidence |
| --- | --- |
| AI coding tools | Codex, Claude Code, Cursor, Windsurf, Gemini CLI, GitHub Copilot, Cline, Roo Code, Aider and OpenCode paths. Histories, credentials, configuration, logs, caches and extensions have separate labels. |
| AI models | Ollama, LM Studio, Hugging Face, MLX, llama.cpp, GPT4All and PyTorch store paths. Recognizes model extensions, shared blob stores, revision references and partial download candidates. |
| Data science | Datasets, tables, notebooks, training checkpoints and MLflow or experiment folders. |
| Development | Git and build manifests, source, package and environment directories, build artifacts and Xcode storage. |
| Infrastructure | Docker, Podman, local Kubernetes, virtual machines, known virtual disks and database extensions. Docker runtime figures require the separate read-only Docker query. |

Provider names and roles are inferred from index paths. The **Custom provider folders** control associates an absolute scanned path with a provider and module. The longest matching rule wins. These rules affect classification only. Workspace indexing reads neither contents nor configuration from the live filesystem. [Claude Code settings](https://code.claude.com/docs/en/settings) · [Copilot CLI configuration](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference) · [OpenCode configuration](https://opencode.ai/docs/config/)

On macOS, **AI models → Ollama runtime** can explicitly request model tags and currently loaded digests from the default loopback server. These observations include provider-declared model names, sizes, family, quantisation and parameter counts. Runtime sizes remain separate from GDU allocation, and an absent digest does not establish that a weight is unused. [Ollama model tags](https://docs.ollama.com/api/tags) · [Ollama running models](https://docs.ollama.com/api/ps)

For weights, **Inspect** reads a bounded header in the existing safe file inspector. GGUF fields are declared by the writer. SafeTensors element counts apply only to the inspected file or shard. Header metadata may be absent or beyond the limit. Shared stores and revision references offer inspection and guidance. Unknown reference ownership and active use mean recoverable bytes remain unknown. Reuse an existing verified duplicate report to identify byte-equal weights. You can explicitly select model data in supported stores under your home folder, including `~/.ollama/models/blobs`, and review it for Trash or permanent deletion. Removing shared weights can affect multiple models. Custom model and infrastructure files can also be explicitly selected in the basket. Protection and exclusion rules in Preferences apply to every selection. [Hugging Face cache layout](https://huggingface.co/docs/hub/en/local-cache) · [GPT4All storage settings](https://docs.gpt4all.io/gpt4all_desktop/settings.html) · [GGUF format](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md)

Use **Compare saved scan** after saving a complete scan and rescanning the same scope. The comparison shows ranked path changes from GDU history and provider deltas when both measurements use equivalent provider rules. Older snapshots can still show path changes. They need a new saved scan to establish provider totals.

## macOS menu bar monitor

Enable the monitor in Preferences and choose a menu bar indicator. Click it for the writable startup volume’s available, physically occupied and total capacity in decimal GB. The monitor shares Overview’s filesystem notifications and capacity worker. It continues tracking the startup disk when Overview shows an external volume.

Choose **24 hours**, **7 days** or **30 days** for available-space history. Open-GDU keeps local measurements about 15 minutes apart for two days, then keeps one observation per six-hour interval for up to 30 days. Gaps reflect times without observations. Growth alerts compare physical occupation with a reading near 24 hours earlier. The exhaustion estimate requires a sustained decrease in ordinary available capacity on the same volume. Workspace rankings use allocated bytes from the timestamped GDU scan.

Enable low-space or unusual-growth alerts independently in Preferences and set each threshold in GiB. Clicking a storage alert opens Overview.

Optional background mode hides the main window when it closes. The menu can show the window again or quit the app. Login registration uses macOS Login Items through the installed bundle. [Apple background process guidance](https://developer.apple.com/documentation/appkit/managing-ongoing-background-processes-in-your-mac) · [Apple SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)
