# Contributing to open-gdu

Bug reports and focused pull requests are welcome. For a larger change, open an issue first so the design can be discussed before implementation.

## Live macOS UI preview

With the pinned helper in `tools/`, run `python3 scripts/sidebar-preview.py` from the checkout. Open the printed local URL in the Codex browser panel. The running Open-GDU development window supplies the pixels, control labels and hit areas. Click or type in either view. Choose **Ask for changes** in the Codex browser toolbar to send a comment on a specific control. **Desktop size** shows the app at its desktop dimensions.

Edit the regular Rust UI files. The launcher rebuilds changed Rust sources, verifies their signed bundle, and runs an isolated scan and pixel comparison before switching. A failed build or check leaves the working window available. An untouched window reloads automatically. Once you have interacted with it, **Apply build** lets you choose when to start a fresh native session. Browser preview assets reload in place. The local URL stays valid for the life of the launcher. Ctrl-C stops it.

The preview uses a separately signed development bundle and a private profile in `.local/sidebar-preview/`. To keep one window open while testing another, run the launcher with `--session annotations`. Each session has its own loopback URL and saved scan. File operations use the normal review and confirmation flow. Folder pickers, Finder, Keychain and macOS permission dialogs open on the Mac. Login-item registration belongs to the installed app. The local development session has its own AI connection and disk permissions.

For a parity check after a UI change, run `python3 scripts/test-sidebar-preview.py "/path/to/Open-GDU Preview.app"`. The current bundle path is printed in `.local/sidebar-preview/build.log`. The check exercises browser input, a GDU scan of disposable files, native and streamed pixels, and the rebuild handoff.

The macOS release workflow remaps Rust build paths. The pinned Go helper build strips build paths and private checkout metadata. For a local package, run the locked release build with `RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/build/open-gdu"` from the repository root. The packager checks executables for both local prefixes before distributing them.

- Include your OS, CPU architecture, open-gdu version, and a small set of reproduction steps with bug reports. Replace private paths and filenames with synthetic examples.
- Keep filesystem traversal and storage totals in GDU. Use temporary fixtures for file-operation tests.
- Run `cargo fmt --all -- --check` and the [isolated test runner](scripts/test-isolated-macos.py) before opening a pull request. If dependencies change, update the relevant lockfile and bundled third-party notices.

For development in a clone, use Apple’s Command Line Tools, rustup, Go 1.27.4 and Python 3.9 or newer. From the repository root, run `python3 scripts/fetch-engine.py` to prepare GDU, then `cargo run --locked` to launch a development build. Changes are contributed under the [MIT License](LICENSE).

## Build a local Mac installer

After preparing GDU as described above, run these commands from the repository root on the Mac that will use the app.

```sh
export MACOSX_DEPLOYMENT_TARGET=13.0
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/build/open-gdu"
cargo build --release --locked --bin open-gdu
case "$(uname -m)" in
  arm64) package=macos-arm64 ;;
  x86_64) package=macos-amd64 ;;
esac
python3 scripts/package.py "$package" --binary target/release/open-gdu
scripts/macos-dmg.sh "dist/open-gdu-$package.zip" "$(uname -m)"
```

Open the resulting `-local.dmg` and drag Open-GDU onto Applications. The script mounts the image, tests a copy of the app in a temporary Applications folder and verifies a scan after ejecting the volume. This image uses a local ad hoc signature. The public source ZIP includes the local installer.

## Notarized macOS releases

On a release Mac, install a Developer ID Application identity and create a Keychain profile with `xcrun notarytool store-credentials PROFILE`. Use your release Keychain to store the private key and Apple credentials. [Apple notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow/)

From the validated release commit, use the macOS 13 deployment target, the locked build and the path remapping above. Build each architecture with its matching GDU helper. For each package, pass `--signing-identity "$MACOS_SIGNING_IDENTITY" --notary-profile "$MACOS_NOTARY_PROFILE"` to `scripts/package.py`. It signs, submits and staples the bundle before writing the distribution ZIP. Verify both completed ZIPs with `scripts/verify-macos.sh ARCHIVE arm64|x86_64 --require-notarized`, then generate `SHA256SUMS` from those exact files.

Tag builds produce ad hoc CI artifacts for verification. Public prebuilt Mac downloads require a signed and notarized build. Source releases can ship a ZIP of the tagged files with the local installer and its SHA-256 checksum. After tag checks pass, create a GitHub draft targeting the verified tag, attach the signed ZIPs and their checksums, and record signing status in the release notes. Verify the uploaded bytes before publishing the draft. [GitHub CLI release guide](https://cli.github.com/manual/gh_release_create)
