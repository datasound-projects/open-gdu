#!/bin/bash
# Export only committed files. Both macOS jobs install this exact release asset.
set -euo pipefail
out=${1:?Usage: release-source.sh NEW_DIRECTORY [TAG]}
tag=${2:-}
commit=$(git rev-parse HEAD)
version=$(git show "$commit:Cargo.toml" | sed -n 's/^version = "\([0-9][0-9.]*\)"/\1/p')
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && ( -z "$tag" || "$tag" == "v$version" ) ]]; then
  echo "Release tag '$tag' and package version '$version' do not match." >&2
  exit 1
fi
readme=$(git show "$commit:README.md")
for required in "/releases/download/v$version/Open-GDU.zip" "bash open-gdu-$version/install.sh"; do
  if [[ "$readme" != *"$required"* ]]; then
    echo "README installation instructions must include $required" >&2
    exit 1
  fi
done
mkdir -- "$out"
git archive --format=zip --prefix="open-gdu-$version/" --output="$out/Open-GDU.zip" "$commit"
(cd "$out" && shasum -a 256 Open-GDU.zip > SHA256SUMS)
