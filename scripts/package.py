#!/usr/bin/env python3
"""Bundle the release executable, pinned GDU helper, and licenses."""
import ctypes
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import zipfile
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp


def exchange_bundles(a, b):
    exchange = ctypes.CDLL(None, use_errno=True).renamex_np
    exchange.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    rename_swap = 0x00000002
    if exchange(os.fsencode(a), os.fsencode(b), rename_swap):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), a, None, b)


def staged_version(path):
    try:
        return subprocess.check_output([str(path.resolve()), "--version"], text=True, timeout=10).strip()
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise SystemExit(f"Cannot verify the staged {path.name} version: {error}") from error


def existing_app(path, identifier):
    if not path.exists() and not path.is_symlink():
        return False
    contents = path / "Contents"
    info_path = contents / "Info.plist"
    binary = contents / "MacOS/open-gdu"
    helper = contents / "Resources/gdu-classify"
    for member in (path, contents, contents / "MacOS", contents / "Resources", info_path, binary, helper):
        if member.is_symlink() or not member.exists() or member.stat().st_uid not in (0, os.geteuid()):
            raise SystemExit(f"Refusing to replace an unrelated or unverified bundle at {path}")
    try:
        info = plistlib.loads(info_path.read_bytes())
        version = info.get("CFBundleShortVersionString", "")
        valid = (info.get("CFBundleIdentifier") == identifier
                 and info.get("CFBundlePackageType") == "APPL"
                 and info.get("CFBundleExecutable") == "open-gdu"
                 and info.get("CFBundleVersion") == version
                 and isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version))
    except (OSError, ValueError, AttributeError, plistlib.InvalidFileException):
        valid = False
    if not valid or not binary.is_file() or not helper.is_file():
        raise SystemExit(f"Refusing to replace an unrelated or unverified bundle at {path}")
    verified = subprocess.run(["codesign", "--verify", "--deep", "--strict", str(path)], capture_output=True)
    if verified.returncode:
        raise SystemExit(f"Refusing to replace a bundle whose signature could not be verified at {path}")
    open_files = subprocess.run(["/usr/sbin/lsof", "-t", "--", str(binary), str(helper)], capture_output=True)
    if open_files.stdout:
        raise SystemExit("Quit Open-GDU and finish its scans before replacing it.")
    if open_files.returncode != 1 or open_files.stderr:
        raise SystemExit(f"Could not verify that the existing bundle is unused at {path}")
    return True


parser = ArgumentParser(description=__doc__)
parser.add_argument("target", choices=["macos-arm64", "macos-amd64", "windows-x64", "windows-arm64", "linux-x64", "linux-arm64"])
parser.add_argument("--binary", required=True, type=Path)
parser.add_argument("--tools", type=Path, default=Path("tools"))
destination = parser.add_mutually_exclusive_group()
destination.add_argument("--output-dir", type=Path, help="Write the archive and app bundle here.")
destination.add_argument("--install-dir", type=Path, help="Install only the locally built Mac app here.")
parser.add_argument("--runtime-file", type=Path, action="append", default=[],
                    help="Copy a platform runtime DLL or its license into the package. Repeat for multiple files.")
parser.add_argument("--signing-identity", help="Developer ID Application identity in the release keychain.")
parser.add_argument("--preview-bundle", action="store_true", help="Make a separately identified local macOS development bundle in a fresh output directory.")
parser.add_argument("--notary-profile", help="Keychain profile created with xcrun notarytool store-credentials.")
args = parser.parse_args()
repo = Path(__file__).resolve().parents[1]
dist = args.install_dir or args.output_dir or repo / "dist"
# Cargo can read the manifest with the Python shipped by Apple's Command Line Tools.
manifest = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"], cwd=repo,
))
version = next(p["version"] for p in manifest["packages"] if p["manifest_path"] == str(repo / "Cargo.toml")).split("-", 1)[0]
mac = args.target.startswith("macos")
notarize = args.signing_identity is not None or args.notary_profile is not None
if args.install_dir and (not mac or notarize or args.preview_bundle):
    parser.error("Direct installation is for a local macOS build.")
if args.preview_bundle and (not mac or not args.output_dir or notarize):
    parser.error("A preview bundle requires a local macOS output directory and ad hoc signing.")
if notarize and not (mac and args.signing_identity and args.signing_identity != "-" and args.notary_profile):
    parser.error("Mac distribution signing requires both a Developer ID identity and a notary keychain profile.")
suffix = ".exe" if args.target.startswith("windows") else ""
name = f"open-gdu-{args.target}"
dist.mkdir(parents=True, exist_ok=True)
with TemporaryDirectory(prefix=".open-gdu-package-", dir=dist if args.preview_bundle or args.install_dir else None) as scratch:
    folder = Path(scratch) / ("open-gdu.app" if mac else name)
    resources = folder / "Contents" / "Resources" if mac else folder
    executable = folder / "Contents" / "MacOS" if mac else folder
    resources.mkdir(parents=True, exist_ok=True)
    executable.mkdir(parents=True, exist_ok=True)
    staged_app = executable / f"open-gdu{suffix}"
    staged_helper = resources / f"gdu-classify{suffix}"
    shutil.copy(args.binary, staged_app)
    shutil.copy(args.tools / f"gdu-classify{suffix}", staged_helper)
    for runtime in args.runtime_file:
        shutil.copy2(runtime, resources)
    shutil.copy2(repo / "docs/GDU-LICENSE.md", resources)
    for notice in ("LICENSE", "THIRD_PARTY_NOTICES.txt"):
        shutil.copy2(repo / notice, resources)
    for file in (staged_app, staged_helper):
        content = file.read_bytes()
        for prefix in {str(Path.home().resolve()), str(repo.resolve())}:
            if len(prefix) > 3 and prefix.encode() in content:
                raise SystemExit(f"{file.name} contains a local build path. Rebuild with Rust path remapping and Go -trimpath.")
    if mac:
        actual_version = staged_version(staged_app)
        expected = f"open-gdu {version}" + (" (sidebar preview)" if args.preview_bundle else "")
        if actual_version != expected:
            raise SystemExit("The application binary version does not match the source version or requested build type.")
        helper_protocol = staged_version(staged_helper)
        if helper_protocol != "gdu-classify v5.39.0 scan/7":
            raise SystemExit("Incompatible GDU helper. Rebuild it with scripts/fetch-engine.py.")
        signing = ["codesign", "--force", "--sign", args.signing_identity or "-"]
        if notarize:
            signing.extend(["--options", "runtime", "--timestamp"])
        arch = "arm64" if args.target == "macos-arm64" else "x86_64"
        binaries = [staged_app, staged_helper]
        for binary in binaries:
            actual = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).strip()
            if actual != arch:
                raise SystemExit(f"Expected {arch} in {binary.name}, found {actual}")
            subprocess.run([*signing, str(binary)], check=True)
        shutil.copy2(repo / "assets/AppIcon.icns", resources)
        info = {"CFBundleIconFile": "AppIcon", "CFBundleName": "open-gdu", "CFBundleDisplayName": "open-gdu",
                "CFBundleIdentifier": "app.open-gdu.desktop", "CFBundleExecutable": "open-gdu",
                "CFBundleVersion": version, "CFBundleShortVersionString": version,
                "CFBundlePackageType": "APPL", "LSMinimumSystemVersion": "13.0",
                "NSAppDataUsageDescription": "Open-GDU reads storage metadata in other apps’ folders during scans you start.",
                "NSHighResolutionCapable": True, "LSApplicationCategoryType": "public.app-category.utilities"}
        if args.preview_bundle:
            info.update(CFBundleIdentifier="app.open-gdu.sidebar-preview", CFBundleDisplayName="Open-GDU Preview", CFBundleName="Open-GDU Preview")
        with (folder / "Contents" / "Info.plist").open("wb") as file:
            plistlib.dump(info, file)
        subprocess.run([*signing, str(folder)], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(folder)], check=True)
        if args.install_dir:
            local = dist / "open-gdu.app"
            if existing_app(local, info["CFBundleIdentifier"]):
                exchange_bundles(folder, local)
            else:
                folder.rename(local)
            print(f"Installed {local}")
            raise SystemExit(0)
        if args.preview_bundle:
            preview = dist / "Open-GDU Preview.app"
            if preview.exists() or preview.is_symlink():
                parser.error("The preview output directory must be fresh.")
            folder.rename(preview)
            subprocess.run([sys.executable, repo / "scripts/test-sidebar-preview.py", preview], check=True)
            print(preview)
            raise SystemExit(0)
        if notarize:
            developer_id = "=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
            for path in (*binaries, folder):
                subprocess.run(["codesign", "--verify", "--strict", "-R", developer_id, str(path)], check=True)
            submission = Path(scratch) / "notary-submission.zip"
            subprocess.run(["ditto", "-c", "-k", "--keepParent", str(folder), str(submission)], check=True)
            result = subprocess.check_output([
                "xcrun", "notarytool", "submit", str(submission), "--keychain-profile", args.notary_profile,
                "--wait", "--timeout", "30m", "--output-format", "json",
            ], text=True)
            receipt = json.loads(result)
            if receipt.get("status") != "Accepted":
                raise SystemExit("Apple did not accept the notarization submission. Inspect it with xcrun notarytool history and log.")
            subprocess.run(["xcrun", "stapler", "staple", str(folder)], check=True)
            subprocess.run(["xcrun", "stapler", "validate", str(folder)], check=True)
        archive = dist / f"{name}.zip"
        local = dist / "open-gdu.app"
        staging = Path(mkdtemp(prefix=".open-gdu-stage-", dir=dist))
        keep_staging = False
        try:
            staged = staging / "open-gdu.app"
            replacing = existing_app(local, info["CFBundleIdentifier"])
            zipped = staging / archive.name
            archive_flags = [] if notarize else ["--norsrc"]
            subprocess.run(["ditto", "-c", "-k", *archive_flags, "--keepParent", str(folder), str(zipped)], check=True)
            subprocess.run(["ditto", "-x", "-k", str(zipped), str(staging)], check=True)
            if replacing:
                exchange_bundles(staged, local)
            else:
                staged.rename(local)
            try:
                zipped.replace(archive)
            except BaseException:
                try:
                    if replacing:
                        exchange_bundles(staged, local)
                    else:
                        local.rename(staged)
                except OSError as error:
                    keep_staging = True
                    raise RuntimeError(f"Could not restore the package output. Recovery files remain in {staging}.") from error
                raise
        finally:
            if not keep_staging:
                shutil.rmtree(staging)
    else:
        archive = dist / f"{name}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=7) as out:
            for file in sorted(folder.rglob("*")):
                if file.is_file():
                    out.write(file, Path(name) / file.relative_to(folder))
print(archive)
