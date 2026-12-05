#!/usr/bin/env python3
"""Exercise the package rollback and deployment-target checks with disposable copies."""
from pathlib import Path
import os
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile


def rollback(archive, target, root):
    subprocess.run(["ditto", "-x", "-k", archive, root], check=True)
    app = root / "open-gdu.app"
    marker = app / "Contents/Resources/previous-release-marker"
    marker.write_text("original bundle\n")
    subprocess.run(["codesign", "--force", "--sign", "-", app], check=True)
    blocked_zip = root / archive.name
    blocked_zip.mkdir()
    result = subprocess.run([
        sys.executable, "scripts/package.py", target,
        "--binary", app / "Contents/MacOS/open-gdu",
        "--tools", app / "Contents/Resources",
        "--output-dir", root,
    ], capture_output=True, text=True)
    if (result.returncode == 0 or str(blocked_zip) not in result.stderr
            or not marker.is_file() or marker.read_text() != "original bundle\n"
            or not blocked_zip.is_dir()):
        raise SystemExit(f"Failed to restore the previous bundle after a ZIP error.\n{result.stderr}")


def unrelated_bundle(archive, target, root):
    original = root / "verified-source"
    subprocess.run(["ditto", "-x", "-k", archive, original], check=True)
    source = original / "open-gdu.app/Contents"
    installed = root / "open-gdu.app"
    (installed / "Contents").mkdir(parents=True)
    shutil.copyfile(source / "Info.plist", installed / "Contents/Info.plist")
    marker = installed / "user-file.txt"
    marker.write_text("keep this unrelated file\n")
    result = subprocess.run([
        sys.executable, "scripts/package.py", target,
        "--binary", source / "MacOS/open-gdu", "--tools", source / "Resources",
        "--install-dir", root,
    ], capture_output=True, text=True)
    if (result.returncode == 0 or "unrelated or unverified bundle" not in result.stderr
            or marker.read_text() != "keep this unrelated file\n"):
        raise SystemExit(f"A foreign bundle was not preserved.\n{result.stderr}")


def wrong_version_binary(root):
    binary = root / "wrong-version"
    binary.write_text("#!/bin/sh\necho 'open-gdu 0.0.0 (sidebar preview)'\n")
    binary.chmod(0o700)
    return binary


def version_mismatch(archive, target, root):
    subprocess.run(["ditto", "-x", "-k", archive, root], check=True)
    app = root / "open-gdu.app"
    result = subprocess.run([
        sys.executable, "scripts/package.py", target,
        "--binary", wrong_version_binary(root),
        "--tools", app / "Contents/Resources",
        "--output-dir", root,
    ], capture_output=True, text=True)
    if result.returncode == 0 or "version does not match the source version" not in result.stderr:
        raise SystemExit(f"Expected rejection of an incorrect source version.\n{result.stderr}")


def staged_binary(archive, target, root):
    subprocess.run(["ditto", "-x", "-k", archive, root], check=True)
    contents = root / "open-gdu.app/Contents"
    binary = contents / "MacOS/open-gdu"
    replacement = wrong_version_binary(root)
    copy = shutil.copy

    def replace_staged_app(source, destination):
        return copy(replacement if source == binary else source, destination)

    args = ["scripts/package.py", target, "--binary", str(binary),
            "--tools", str(contents / "Resources"), "--output-dir", str(root)]
    with patch.object(sys, "argv", args), patch.object(shutil, "copy", replace_staged_app):
        try:
            runpy.run_path(args[0], run_name="__main__")
        except SystemExit as error:
            if "version does not match the source version" in str(error):
                return
            raise
    raise SystemExit("Packaging accepted a staged binary different from its validated input.")


def deployment_target(archive, arch, root):
    subprocess.run(["ditto", "-x", "-k", archive, root], check=True)
    app = root / "open-gdu.app"
    helper = app / "Contents/Resources/gdu-classify"
    changed = root / "helper-with-newer-minos"
    subprocess.run([
        "vtool", "-set-build-version", "macos", "14.0", "26.0",
        "-replace", "-output", changed, helper,
    ], check=True)
    shutil.copymode(helper, changed)
    changed.replace(helper)
    for path in [helper, app]:
        subprocess.run(["codesign", "--force", "--sign", "-", path], check=True)
    too_new = root / "too-new.zip"
    subprocess.run(["ditto", "-c", "-k", "--keepParent", app, too_new], check=True)
    result = subprocess.run([
        "scripts/verify-macos.sh", too_new, arch,
    ], env={**os.environ, "OPEN_GDU_VERIFY_TMPDIR": str(root)}, capture_output=True, text=True)
    if result.returncode == 0 or "gdu-classify must target macOS 13.0 or earlier." not in result.stderr:
        raise SystemExit(f"Failed to reject a helper with a higher deployment target.\n{result.stderr}")


def archive_limits(archive, arch, root):
    extra = root / "extra-member.zip"
    shutil.copyfile(archive, extra)
    with ZipFile(extra, "a") as fixture:
        fixture.writestr("extra-document.txt", "synthetic archive member\n")
    result = subprocess.run([
        "scripts/verify-macos.sh", extra, arch,
    ], env={**os.environ, "OPEN_GDU_VERIFY_TMPDIR": str(root)}, capture_output=True, text=True)
    if result.returncode == 0 or "unsupported or ambiguous member" not in result.stderr:
        raise SystemExit(f"Failed to reject an unexpected archive member.\n{result.stderr}")


def notarization_guard(archive, arch, root):
    subprocess.run(["ditto", "-x", "-k", archive, root], check=True)
    app = root / "open-gdu.app"
    subprocess.run(["codesign", "--force", "--sign", "-", str(app)], check=True)
    fixture = root / "ad-hoc.zip"
    subprocess.run(["ditto", "-c", "-k", "--keepParent", str(app), str(fixture)], check=True)
    result = subprocess.run([
        "scripts/verify-macos.sh", fixture, arch, "--require-notarized",
    ], env={**os.environ, "OPEN_GDU_VERIFY_TMPDIR": str(root)}, capture_output=True, text=True)
    if result.returncode != 3 or "A Developer ID Application signature is required." not in result.stderr:
        raise SystemExit(f"Failed to reject ad hoc signing in the notarization check.\n{result.stderr}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in {"arm64", "x86_64"}:
        raise SystemExit(f"Usage: {sys.argv[0]} ARCHIVE arm64|x86_64")
    release = Path(sys.argv[1]).resolve(strict=True)
    architecture = sys.argv[2]
    package = "macos-arm64" if architecture == "arm64" else "macos-amd64"
    if release.name != f"open-gdu-{package}.zip":
        raise SystemExit(f"Expected an open-gdu-{package}.zip archive")
    with TemporaryDirectory(prefix="open-gdu-packaging-test-") as scratch:
        for name, verify, platform in (
            ("rollback", rollback, package),
            ("unrelated-bundle", unrelated_bundle, package),
            ("version-mismatch", version_mismatch, package),
            ("staged-binary", staged_binary, package),
            ("deployment-target", deployment_target, architecture),
            ("archive-limits", archive_limits, architecture),
            ("notarization-guard", notarization_guard, architecture),
        ):
            directory = Path(scratch) / name
            directory.mkdir()
            verify(release, platform, directory)
            print(f"macOS package {name} check passed.")
