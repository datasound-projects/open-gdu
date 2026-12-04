# Open-GDU

A native, open-source macOS app for understanding disk usage and reviewing what you can remove. Scans run on your Mac with the bundled GDU engine.

## What you can do

| Area | How it helps |
| --- | --- |
| **Overview** | Read live volume capacity and scan coverage, visualize indexed storage, and find the biggest files and folders. Compare saved scans and see growth trends. The optional menu bar monitor adds capacity history and storage alerts. |
| **Explore** | Browse, search, preview and filter files. Use Size over time, inspect app sizes and related data, find cleanup suggestions, and verify duplicate copies byte for byte. Developer & AI detects projects, repositories, environments, dependencies, caches, container storage and local model stores. Recognized model weights include formats such as GGUF and SafeTensors. Their format alone cannot establish an open-weight license. |
| **Cleanup** | Inspect the Cleanup Basket, review a free-space target, and check past actions. Move eligible items to Trash or explicitly confirm permanent deletion. The basket retains failed removals for review. |
| **Security Inbox** | Review local security findings, process and network observations, listening ports and visibility limits. Track findings across observations and enable periodic monitoring and alerts if needed. |
| **AI Assistant** | Ask a question or choose a template. Built-in MCP tools use local scan results, inventories and security observations as evidence. Using a local tool and sharing its result with ChatGPT are separate approvals. |

Manage scan scope, protections, access, storage retention, and optional AI sign-in in Preferences. [Privacy and AI](docs/AI.md) · [Storage and workspace details](docs/STORAGE-INTELLIGENCE.md)

## Screenshots

Screenshots show the app with disposable example data.

| Overview | Explore |
| --- | --- |
| ![Storage overview with capacity, storage map and largest items](docs/screenshots/overview.png) | ![Explore with file sizes and navigation to Suggestions and Verified Duplicates](docs/screenshots/explore.png) |

| Cleanup | Security Inbox |
| --- | --- |
| ![Cleanup Basket with review controls and sample items](docs/screenshots/cleanup.png) | ![Security Inbox with local investigation and review controls](docs/screenshots/security-inbox.png) |

## Run on macOS

**Latest release · macOS 13 or later · Apple Silicon and Intel**

Quit Open-GDU if it’s running. Press **Command–Space**, type **Terminal**, and press **Return**. Paste these two lines together. The first downloads the release ZIP into a fresh folder. The second builds and installs the app.

```sh
cd "$(mktemp -d)" && curl -fLO https://github.com/datasound-projects/open-gdu/releases/latest/download/Open-GDU.zip &&
unzip -q Open-GDU.zip && bash ./open-gdu-*/install.sh
```

If you prefer Finder, [download the same ZIP](https://github.com/datasound-projects/open-gdu/releases/latest/download/Open-GDU.zip) and double-click it. Open the extracted folder. In Terminal, type `bash` followed by a space, drag `install.sh` from that folder into Terminal, then press **Return**.

Keep Terminal open and stay online during the first build. The installer sets up Rust and Go as needed. If macOS asks for **Command Line Tools**, click **Install**, wait for it to finish, then run the installer again. When Terminal says **Installed**, open **open-gdu** in **Applications**. If your account can’t write to the system Applications folder, a new installation goes into your home Applications folder.

To verify a download manually, place the release’s `SHA256SUMS` beside `Open-GDU.zip` and run `shasum -a 256 -c SHA256SUMS` in that folder. It should report `Open-GDU.zip: OK`.

To clean up, open your last scan or scan a location. Add items to **Cleanup → Cleanup Basket** and select the ones you want to remove. **Move to Trash…** and **Delete permanently…** each open a review. Permanent deletion requires typing `DELETE`. The same actions work for ordinary files of any type, folders and third-party apps on writable local APFS or Mac OS Extended volumes. Quit an app before selecting its bundle. Removing a shortcut removes the link itself. The review explains skipped items, including macOS components and paths you protected in Preferences.

[Contributing and local packaging](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
