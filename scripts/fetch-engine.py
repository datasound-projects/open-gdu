#!/usr/bin/env python3
"""Install a verified official GDU binary and build the pinned classifier."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
import os
import platform
import subprocess
import tarfile
import urllib.request
import zipfile

VERSION = "v5.39.0"
ASSETS = {
    ("darwin", "arm64"): ("gdu_darwin_arm64.tgz", "320a43faaa4e57928218292f70941581f334768477f337c641dd01aa8c904ba8"),
    ("darwin", "amd64"): ("gdu_darwin_amd64.tgz", "b3b966daaa18f743f4d25c194fe22b383c5232e437c39e3875712ef9a78115ec"),
    ("linux", "amd64"): ("gdu_linux_amd64_static.tgz", "7e1036cba1696ecceda40ff79dacd43db9c157fa137ea5d50e4a198b047418a1"),
    ("linux", "arm64"): ("gdu_linux_arm64.tgz", "95900a16b9f9dad97f975b667644ddc073a1b377e95a0b4dfdf50045bf556ad0"),
    ("windows", "amd64"): ("gdu_windows_amd64.exe.zip", "2c2c28a4edeb1a2742076ede3a0fc7851589d482c8cf679f293faa17ed9888b9"),
    ("windows", "arm64"): ("gdu_windows_arm64.exe.zip", "811748098f890bb9f86c76025199856914c8d8329b6cc13b3293a92b816c6f10"),
}

repo = Path(__file__).resolve().parents[1]
parser = ArgumentParser(description=__doc__)
parser.add_argument("--os", default=platform.system().lower(), choices=["darwin", "linux", "windows"])
parser.add_argument("--arch", default={"x86_64": "amd64", "x64": "amd64", "aarch64": "arm64"}.get(platform.machine().lower(), platform.machine().lower()), choices=["arm64", "amd64"])
parser.add_argument("--dest", type=Path, default=repo / "tools")
parser.add_argument("--go", default="go")
parts = parser.add_mutually_exclusive_group()
parts.add_argument("--no-classifier", action="store_true")
parts.add_argument("--classifier-only", action="store_true", help="Build just the helper shipped in the app.")
args = parser.parse_args()
args.dest.mkdir(parents=True, exist_ok=True)
suffix = ".exe" if args.os == "windows" else ""
if not args.classifier_only:
    asset, digest = ASSETS[(args.os, args.arch)]
    url = f"https://github.com/dundee/gdu/releases/download/{VERSION}/{asset}"
    with urllib.request.urlopen(url, timeout=120) as response:
        archive = response.read(80 << 20)
    if sha256(archive).hexdigest() != digest:
        raise SystemExit(f"GDU checksum mismatch for {asset}")

    member = asset.removesuffix(".zip").removesuffix(".tgz")
    if asset.endswith(".zip"):
        with zipfile.ZipFile(BytesIO(archive)) as release:
            binary = release.read(next(n for n in release.namelist() if PurePosixPath(n).name == member))
    else:
        with tarfile.open(fileobj=BytesIO(archive), mode="r:gz") as release:
            entry = next(f for f in release if f.isfile() and PurePosixPath(f.name).name in {member, member.removesuffix("_static")})
            with release.extractfile(entry) as file:
                binary = file.read()

    output = args.dest / f"gdu{suffix}"
    temporary = output.with_suffix(".new")
    temporary.write_bytes(binary)
    temporary.chmod(0o755)
    temporary.replace(output)
    print(f"Verified {asset} → {output}")
if not args.no_classifier:
    subprocess.run([args.go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o",
                    str((args.dest / f"gdu-classify{suffix}").resolve()), "."],
                   cwd=repo / "engine", env={**os.environ, "GOOS": args.os, "GOARCH": args.arch, "CGO_ENABLED": "0"}, check=True)
