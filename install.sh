#!/bin/bash
# Build the tagged source on this Mac and install the verified bundle.
set -euo pipefail

fail() { echo "$*" >&2; exit 1; }

[[ $# -le 1 ]] || fail "Usage: bash install.sh [Applications directory]"
[[ $(uname -s) == Darwin ]] || fail "Open-GDU requires macOS."
[[ $(sw_vers -productVersion | cut -d. -f1) -ge 13 ]] || fail "Open-GDU requires macOS 13 or later."
cd -P -- "$(dirname -- "$0")"
case "$(uname -m)" in
  arm64)
    arch=arm64
    host=aarch64-apple-darwin
    go_sha=91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4
    rustup_sha=aeb4105778ca1bd3c6b0e75768f581c656633cd51368fa61289b6a71696ac7e1 ;;
  x86_64)
    arch=amd64
    host=x86_64-apple-darwin
    go_sha=2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43
    rustup_sha=33cf85df9142bc6d29cbc62fa5ca1d4c29622cddb55213a4c1a43c457fb9b2d7 ;;
  *) fail "Open-GDU supports Apple Silicon and Intel Macs." ;;
esac
if ! xcrun --find clang >/dev/null 2>&1; then
  xcode-select --install || true
  fail "Finish installing Apple's Command Line Tools, then run bash install.sh again from the extracted folder."
fi

apps=${1:-/Applications}
if [[ $# == 0 && ! -e /Applications/open-gdu.app && ( -e "$HOME/Applications/open-gdu.app" || ! -w /Applications ) ]]; then
  apps="$HOME/Applications"
fi
mkdir -p -- "$apps"
[[ -w "$apps" ]] || fail "You need write access to $apps to update Open-GDU."
check_closed() {
  local executable="$apps/open-gdu.app/Contents/MacOS/open-gdu"
  if [[ -f "$executable" ]] && /usr/sbin/lsof -t -- "$executable" >/dev/null 2>&1; then
    fail "Quit Open-GDU with Command–Q, then run bash install.sh again from the extracted folder."
  fi
}
check_closed

work=$(mktemp -d "${TMPDIR:-/tmp}/open-gdu-install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
download() {
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 "$1" -o "$3"
  printf '%s  %s\n' "$2" "$3" | shasum -a 256 -c -
}

echo "Preparing the build tools for this Mac…"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:/usr/local/go/bin:$PATH"
if ! command -v rustup >/dev/null; then
  download "https://static.rust-lang.org/rustup/archive/1.29.0/$host/rustup-init" "$rustup_sha" "$work/rustup-init"
  chmod 700 "$work/rustup-init"
  "$work/rustup-init" -y --profile minimal --default-toolchain none --no-modify-path
fi
channel=$(sed -n 's/^channel = "\([^"]*\)"/\1/p' rust-toolchain.toml)
export RUSTUP_TOOLCHAIN="$channel-$host"
if ! rustup run "$RUSTUP_TOOLCHAIN" rustc --version >/dev/null 2>&1; then
  rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --no-self-update
fi
if [[ "$(GOTOOLCHAIN=local go version 2>/dev/null || true)" != "go version go1.27.4 darwin/$arch" ]]; then
  download "https://dl.google.com/go/go1.27.4.darwin-$arch.tar.gz" "$go_sha" "$work/go.tar.gz"
  tar -xzf "$work/go.tar.gz" -C "$work"
  export PATH="$work/go/bin:$PATH"
fi

echo "Building Open-GDU and its disk scanner. The first build can take several minutes."
export MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build"$'\x1f'"--remap-path-prefix=$PWD=/build/open-gdu"
build=${CARGO_TARGET_DIR:-"$work/target"}
/usr/bin/python3 scripts/fetch-engine.py --dest "$work/tools" --classifier-only
cargo build --release --locked --bin open-gdu --target-dir "$build"
check_closed
/usr/bin/python3 scripts/package.py "macos-$arch" --binary "$build/release/open-gdu" --tools "$work/tools" --install-dir "$apps"
echo "Open open-gdu in $apps to start."
