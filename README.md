# Open-GDU

Open-GDU shows what is taking up space on your Mac and helps you decide what to remove. Scan a folder, a drive or your accessible system with GDU. The storage map shows the largest items and lets you open them in Explore.

[Install Open-GDU on your Mac ↓](#run-on-macos)

![Open-GDU storage map of a sample workspace, with folder sizes and the largest files](docs/screenshots/dashboard.png)

- **Find large or forgotten files.** Expand a folder tree, rank files across the scan, or select an age band to investigate older storage.
- **Review before removing.** Inspect files in the cleanup basket, keep one copy of each byte-verified duplicate, and move eligible items to Trash. Permanent deletion requires explicit confirmation.
- **Track growth.** Compare scans of the same locations to see which folders, apps or developer tools have grown.

Enable the optional monitor in **Preferences → General → Menu bar storage monitor** to see live startup-disk capacity, recent trends and the last scan’s Developer & AI rankings. Click the menu bar indicator to open it.

Scanning works locally. The optional AI assistant asks before sharing scan evidence. [Privacy and AI](docs/AI.md)

![Explore showing file sizes over the past year in the same sample workspace](docs/screenshots/space-age.png)

Overview links to growth comparisons, developer projects, AI resources and the macOS Security Inbox. Overview shows live volume capacity in decimal GB. File sizes and charts describe the most recent scan. Hover over **Available now** to see how much space macOS can use or reclaim.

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

To clean up, open your last scan or scan a location. Add items to **Cleanup → Review basket** and select the ones you want to remove. **Move to Trash…** and **Delete permanently…** each open a review. Permanent deletion requires typing `DELETE`. The same actions work for ordinary files of any type, folders and third-party apps on writable local APFS or Mac OS Extended volumes. Quit an app before selecting its bundle. Removing a shortcut removes the link itself. The review explains skipped items, including macOS components and paths you protected in Preferences.

[Contributing and local packaging](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
