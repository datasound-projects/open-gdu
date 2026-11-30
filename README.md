# Open-GDU

Open-GDU shows what is taking up space on your Mac and helps you decide what to remove. Scan a folder, a drive or your accessible system with GDU. The storage map shows the largest items and lets you open them in Explore.

![Open-GDU storage map of a sample workspace, with folder sizes and the largest files](docs/screenshots/dashboard.png)

- **Find large or forgotten files.** Browse by folder, search the scan, or compare file size and modification date on a timeline.
- **Review before removing.** Inspect files in the cleanup basket, keep one copy of each byte-verified duplicate, and move eligible items to Trash. Permanent deletion requires explicit confirmation.
- **Track growth.** Save scans and compare them to see which folders, apps or developer tools have grown.

Scanning works locally. The optional AI assistant asks before sharing scan evidence. [Privacy and AI](docs/AI.md)

![Explore showing file sizes over the past year in the same sample workspace](docs/screenshots/space-age.png)

## Run on macOS

Version 0.10.0 is a **source release** for Apple Silicon and Intel Macs running macOS 13 or later. [Download the source ZIP](https://github.com/datasound-projects/open-gdu/archive/refs/tags/v0.10.0.zip) or clone the repository.

Install Xcode Command Line Tools, rustup, Go 1.27.4 and Python 3.11 or later. Run these commands from the project directory.

```sh
python3 scripts/fetch-engine.py
cargo run --locked
```

Choose a scan location on first launch. Full Disk Access is optional and lets the scanner read additional protected folders.

[Contributing and local packaging](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
