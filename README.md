# Open-GDU

Open-GDU shows what is taking up space on your Mac and helps you decide what to remove. Scan a folder, a drive or your accessible system with GDU. The storage map shows the largest items and lets you open them in Explore.

[Install Open-GDU on your Mac ↓](#run-on-macos)

![Open-GDU storage map of a sample workspace, with folder sizes and the largest files](docs/screenshots/dashboard.png)

- **Find large or forgotten files.** Browse by folder, search the scan, or compare file size and modification date on a timeline.
- **Review before removing.** Inspect files in the cleanup basket, keep one copy of each byte-verified duplicate, and move eligible items to Trash. Permanent deletion requires explicit confirmation.
- **Track growth.** Save scans and compare them to see which folders, apps or developer tools have grown.

Scanning works locally. The optional AI assistant asks before sharing scan evidence. [Privacy and AI](docs/AI.md)

![Explore showing file sizes over the past year in the same sample workspace](docs/screenshots/space-age.png)

## Run on macOS

**Install Open-GDU 0.10.0 from the source ZIP** on an Apple Silicon or Intel Mac running macOS 13 or later. Your Mac builds the app once. After that, you can open it from Applications.

1. **Download and unzip Open-GDU.** Save the [version 0.10.0 source ZIP](https://github.com/datasound-projects/open-gdu/archive/refs/tags/v0.10.0.zip) in **Downloads**. Double-click it in Finder. If Safari already unpacked it, skip the double-click. You should see a folder named `open-gdu-0.10.0`.
2. **Install two build tools** if you don’t already have them. For [Go](https://go.dev/dl/), choose the macOS `.pkg` for **ARM64** (Apple chip) or **x86-64** (Intel). We tested Go 1.27.4. You can check your chip under ** → About This Mac**. For [Python](https://www.python.org/downloads/macos/), choose a macOS installer for Python 3.11 or newer. After installing Python, double-click **Install Certificates.command** in its folder under Applications.
3. **Open Terminal.** Press **Command–Space**, type **Terminal**, and press **Return**. Copy the entire block below, paste it into Terminal, and press **Return**. It sets up Rust if needed and builds the app. If Apple prompts for **Command Line Tools**, click **Install**, wait for it to finish, then paste the same block again. Keep Terminal open and stay online. Lines that say `Compiling` are normal, and the first build can take several minutes.

```bash
/bin/bash <<'OPEN_GDU'
set -e
cd -P "$HOME/Downloads/open-gdu-0.10.0" || { echo "Unzip the version 0.10.0 download in Downloads, then try again."; exit 1; }
if ! xcode-select -p >/dev/null 2>&1; then
  xcode-select --install
  echo "Finish installing Apple’s tools, then paste this block again."
  exit 1
fi
export PATH="$HOME/.cargo/bin:/usr/local/go/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:$PATH"
command -v go >/dev/null || { echo "Install Go from step 2, then try again."; exit 1; }
python3 -c 'import tomllib' 2>/dev/null || { echo "Install Python 3.11 or newer from step 2, then try again."; exit 1; }
if ! command -v rustup >/dev/null; then
  installer=$(mktemp -t open-gdu-rustup)
  curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o "$installer"
  sh "$installer" -y --profile minimal --default-toolchain none --no-modify-path
fi
export MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build"$'\x1f'"--remap-path-prefix=$PWD=/build/open-gdu"
python3 scripts/fetch-engine.py
rustup run --install 1.98.0 cargo build --release --locked --bin open-gdu --target-dir target
case "$(uname -m)" in
  arm64) package=macos-arm64 ;;
  x86_64) package=macos-amd64 ;;
  *) echo "This release supports Apple Silicon and Intel Macs."; exit 1 ;;
esac
python3 scripts/package.py "$package" --binary target/release/open-gdu
open -R "$PWD/dist/open-gdu.app"
OPEN_GDU
```

4. **Install and open the app.** Finder highlights **open-gdu** (the `.app` ending may be hidden). Press **Command–C**, then **Shift–Command–A** to open Applications, then **Command–V**. Double-click **open-gdu** in Applications. If you’re updating, quit the older copy before choosing **Replace** in Finder.

On first launch, finish setup and choose a folder or drive to scan. You can skip the AI connection and scan accessible folders without granting Full Disk Access. Once the copy in Applications opens, you can move the downloaded ZIP and its extracted folder to Trash.

[Contributing and local packaging](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
