#!/bin/bash
# Verify the shipped archive and scan a temporary fixture with the installed bundle.
set -euo pipefail

if [[ $# != 2 && ! ( $# == 3 && $3 == --require-notarized ) ]]; then
  echo "Usage: $0 ARCHIVE arm64|x86_64 [--require-notarized]" >&2
  exit 2
fi

archive=$1
expected_arch=$2
if [[ $expected_arch != arm64 && $expected_arch != x86_64 ]]; then
  echo 'Expected architecture must be arm64 or x86_64.' >&2
  exit 2
fi
scratch=$(mktemp -d "${OPEN_GDU_VERIFY_TMPDIR:-${TMPDIR:-/tmp}}/open-gdu-verify.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
# GitHub's macOS TMPDIR can start with the /var symlink.
canonical_scratch=$(cd -- "$scratch" >/dev/null && pwd -P)
scratch=$canonical_scratch
export TMPDIR="$scratch"
export HOME="$scratch/home" XDG_CONFIG_HOME="$scratch/config"
install_dir="$scratch/Applications"
mkdir -p "$install_dir" "$scratch/Scan fixture" "$HOME" "$XDG_CONFIG_HOME"
"${OPEN_GDU_VERIFY_PYTHON:-python3}" - "$archive" <<'PY'
from pathlib import Path
from stat import S_IFDIR, S_IFMT, S_IFREG
from unicodedata import normalize
from zipfile import ZipFile, ZIP_STORED, ZIP_DEFLATED
import sys

archive = Path(sys.argv[1])
if archive.stat().st_size > 256 << 20:
    raise SystemExit('Mac ZIP exceeds its file size limit.')
with ZipFile(archive) as bundle:
    members = bundle.infolist()
    if len(members) > 256 or sum(entry.file_size for entry in members) > 256 << 20:
        raise SystemExit('Mac archive exceeds its member or expanded size limit.')
    seen = set()
    for entry in members:
        name = entry.orig_filename.rstrip('/')
        parts = name.split('/')
        kind = S_IFMT(entry.external_attr >> 16)
        allowed_root = parts[0] == 'open-gdu.app' or (
            parts[0] == '__MACOSX' and (
                (len(parts) == 1 and entry.is_dir()) or parts[1:2] == ['open-gdu.app']
            )
        )
        key = normalize('NFD', name).casefold()
        if (not allowed_root or any(part in {'', '.', '..'} for part in parts)
                or any(ord(char) < 32 or char in '\\:' for char in name)
                or key in seen or entry.flag_bits & 1
                or kind not in (0, S_IFDIR if entry.is_dir() else S_IFREG)
                or entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
            raise SystemExit('Mac archive contains an unsupported or ambiguous member.')
        seen.add(key)
PY
ditto -x -k "$archive" "$scratch"
mv "$scratch/open-gdu.app" "$install_dir/"
app="$install_dir/open-gdu.app"

codesign --verify --deep --strict "$app"
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Contents/Info.plist")" = app.open-gdu.desktop
if [[ ${3:-} == --require-notarized ]]; then
  requirement='=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
  for code in "$app/Contents/Resources/gdu-classify" "$app"; do
    codesign --verify --strict -R "$requirement" "$code" || {
      status=$?
      if [[ $status == 3 ]]; then
        echo 'A Developer ID Application signature is required.' >&2
      fi
      exit "$status"
    }
  done
  xcrun stapler validate "$app"
fi
minimum=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$app/Contents/Info.plist")
test "$minimum" = 13.0
for binary in Contents/MacOS/open-gdu Contents/Resources/gdu-classify; do
  test "$(lipo -archs "$app/$binary")" = "$expected_arch"
  if ! vtool -show-build "$app/$binary" | awk -v minimum="$minimum" '
    function verify(target, versions, ceiling, compatible, i, part, limit) {
      versions = split(target, part, ".")
      ceiling = split(minimum, limit, ".")
      compatible = 1
      for (i = 1; i <= (versions > ceiling ? versions : ceiling); i++) {
        if (part[i]+0 != limit[i]+0) {
          compatible = part[i]+0 < limit[i]+0
          break
        }
      }
      valid = target ~ /^[0-9]+(\.[0-9]+)+$/ && compatible
      found++
    }
    $1 == "cmd" { command = $2; platform = "" }
    $1 == "platform" { platform = $2 }
    command == "LC_BUILD_VERSION" && platform == "MACOS" && $1 == "minos" { verify($2) }
    command == "LC_VERSION_MIN_MACOSX" && $1 == "version" { verify($2) }
    END { exit !(found == 1 && valid) }
  '; then
    echo "$binary must target macOS $minimum or earlier." >&2
    exit 1
  fi
done
test ! -e "$app/Contents/Resources/gdu"
test -n "$(/usr/libexec/PlistBuddy -c 'Print :NSAppDataUsageDescription' "$app/Contents/Info.plist")"
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app/Contents/Info.plist")" = "$version"
test "$("$app/Contents/MacOS/open-gdu" --version)" = "open-gdu $version"

mkdir -p "$HOME/Library/Safari" "$HOME/Library/Mail"
check_access() {
  "$app/Contents/Resources/gdu-classify" --check-access |
    "${OPEN_GDU_VERIFY_PYTHON:-python3}" -c '
import json
import sys

reply = json.load(sys.stdin)
assert reply == {"protocol": "gdu-classify v5.39.0 scan/7", "value": sys.argv[1]}, reply
' "$1"
}
check_access unknown
printf 'Disposable access probe\n' > "$HOME/Library/Safari/History.db"
check_access verified
if [[ $(id -u) != 0 ]]; then
  chmod 000 "$HOME/Library/Safari/History.db"
  check_access restricted
  chmod 600 "$HOME/Library/Safari/History.db"
  check_access verified
fi
echo 'Bundled helper rechecked access to disposable protected-location fixtures.'

printf 'Open-source release packaging check\n' > "$scratch/Scan fixture/résumé.txt"
cp "$scratch/Scan fixture/résumé.txt" "$scratch/Scan fixture/copy.txt"
unset OPEN_GDU_ENGINE OPEN_GDU_CLASSIFIER
export OPEN_GDU_DATA="$scratch/data"
"${OPEN_GDU_REFERENCE_ENGINE:-tools/gdu}" --non-interactive --no-progress --no-color \
  --config-file "$scratch/empty.yaml" --log-file "$scratch/gdu.log" \
  --output-file "$scratch/scan.json" -- "$scratch/Scan fixture"
OPEN_GDU_CLASSIFIER="$scratch/missing-helper" \
  "$app/Contents/MacOS/open-gdu" --benchmark "$scratch/Scan fixture" > "$scratch/index.csv"
"${OPEN_GDU_VERIFY_PYTHON:-python3}" -c '
import csv
import json
import sys
from pathlib import Path

root = json.loads(Path(sys.argv[1]).read_text())[3][0]
row, = csv.DictReader(Path(sys.argv[2]).read_text().splitlines())
assert int(row["items"]) == root["items"] == 3
assert int(row["allocated_bytes"]) == root["dsize"] > 0
assert int(row["apparent_bytes"]) == root["asize"] > 0
assert int(row["read_errors"]) == 0
print("Installed bundle matched GDU item count and byte totals.")
' "$scratch/scan.json" "$scratch/index.csv"

printf 'changed fixture' >> "$app/Contents/Resources/gdu-classify"
if "$app/Contents/MacOS/open-gdu" --benchmark "$scratch/Scan fixture" > "$scratch/modified.log" 2>&1; then
  echo 'The installed app accepted a modified GDU helper.' >&2
  exit 1
fi
grep -Fq 'bundle failed its integrity check' "$scratch/modified.log"
echo 'Installed bundle rejected a modified GDU helper.'
