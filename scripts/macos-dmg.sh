#!/bin/bash
# Make a drag-to-Applications disk image for testing a local build.
set -euo pipefail

if [[ $# != 2 || ( $2 != arm64 && $2 != x86_64 ) ]]; then
  echo "Usage: $0 PACKAGE.zip arm64|x86_64" >&2
  exit 2
fi
arch=$2
case "$arch" in arm64) package=macos-arm64 ;; x86_64) package=macos-amd64 ;; esac
dir=$(cd -- "$(dirname -- "$1")" && pwd -P)
archive="$dir/$(basename -- "$1")"
output="$dir/open-gdu-$package-local.dmg"
scripts=$(cd -- "$(dirname -- "$0")" && pwd -P)
work=$(mktemp -d "$dir/.dmg-build.XXXXXXXX")
volume="$work/mount"
mounted=false
cleanup() {
  if "$mounted"; then hdiutil detach "$volume" -quiet || return 1; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/layout" "$volume" "$work/Applications"
cp "$archive" "$work/input.zip"
"$scripts/verify-macos.sh" "$work/input.zip" "$arch"
ditto -x -k "$work/input.zip" "$work/layout"
ln -s /Applications "$work/layout/Applications"
hdiutil create -quiet -fs HFS+ -format UDZO -volname Open-GDU -srcfolder "$work/layout" "$work/image.dmg"
hdiutil verify -quiet "$work/image.dmg"
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$volume" "$work/image.dmg"
mounted=true
test "$(readlink "$volume/Applications")" = /Applications
app="$work/Applications/open-gdu.app"
ditto "$volume/open-gdu.app" "$app"
diff -qr "$work/layout/open-gdu.app" "$app"
codesign --verify --deep --strict "$app"
hdiutil detach -quiet "$volume"
mounted=false

mkdir "$work/home" "$work/fixture"
printf 'Local installation check\n' > "$work/fixture/example.txt"
env -u OPEN_GDU_ENGINE -u OPEN_GDU_CLASSIFIER HOME="$work/home" OPEN_GDU_DATA="$work/data" \
  "$app/Contents/MacOS/open-gdu" --benchmark "$work/fixture" > "$work/scan.csv"
python3 - "$work/scan.csv" <<'PY'
import csv, sys
with open(sys.argv[1]) as scan:
    result, = csv.DictReader(scan)
if int(result["items"]) != 2 or int(result["read_errors"]) != 0:
    raise SystemExit("The app copied from the disk image failed its one-file scan.")
PY
mv -f -- "$work/image.dmg" "$output"
echo "Local test image: $output"
