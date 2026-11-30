#!/usr/bin/env python3
"""Serve the real macOS Open-GDU development window in a local browser."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import platform
import queue
import secrets
import signal
import struct
import subprocess
import sys
import threading
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {"/": ("sidebar-preview.html", "text/html; charset=utf-8"),
          "/preview.js": ("sidebar-preview.js", "text/javascript; charset=utf-8")}
STOP = threading.Event()


def source_stamp():
    files = [ROOT / name for name in ("Cargo.toml", "Cargo.lock", "engine/access-probes.txt", "scripts/package.py", "scripts/test-sidebar-preview.py", "tools/gdu-classify")]
    for folder in ("src", "assets"):
        files.extend(p for p in (ROOT / folder).rglob("*") if p.is_file())
    return tuple((p, p.stat().st_mtime_ns) for p in sorted(files) if p.exists())


def asset_stamp():
    return str(max((ROOT / "scripts" / name).stat().st_mtime_ns for name, _ in ASSETS.values()))


class Preview:
    def __init__(self, directory):
        self.directory = directory
        self.condition = threading.Condition()
        self.process = self.bundle = self.frame = None
        self.outbox = None
        self.instance = self.sequence = 0
        self.state = "building"
        self.token = secrets.token_urlsafe(32)

    def status(self, state):
        with self.condition:
            self.state = state
            self.condition.notify_all()

    def send(self, message):
        # Native file pickers can block the UI thread. Do not let a full pipe block HTTP.
        with self.condition:
            if self.process is None:
                return False
            try:
                self.outbox.put_nowait(message)
                return True
            except queue.Full:
                return False

    @staticmethod
    def write_window(process, outbox):
        with process.stdin as pipe:
            while process.poll() is None:
                try:
                    message = outbox.get(timeout=0.5)
                except queue.Empty:
                    continue
                try:
                    pipe.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
                    pipe.flush()
                except (BrokenPipeError, OSError):
                    break

    def launch(self, args=()):
        profile = self.directory / "profile"
        profile.mkdir(mode=0o700, exist_ok=True)
        env = dict(os.environ, OPEN_GDU_DATA=str(profile), OPEN_GDU_SIDEBAR="1")
        binary = Path(self.bundle.name) / "Open-GDU Preview.app/Contents/MacOS/open-gdu"
        with self.condition, (self.directory / "native.log").open("ab") as log:
            self.process = subprocess.Popen([binary, *args], cwd=ROOT, env=env, stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE, stderr=log)
            self.instance += 1
            self.frame = None
            self.state = "live"
            self.condition.notify_all()
            self.outbox = queue.Queue(32)
            threading.Thread(target=self.write_window, args=(self.process,self.outbox), daemon=True).start()
            threading.Thread(target=self.read_window, args=(self.process,self.bundle), daemon=True).start()

    def read_window(self, process, running_bundle):
        # Keep the running app bundle and its verified helper alive through a pending rebuild.
        try:
            while header := process.stdout.read(4):
                length, = struct.unpack(">I", header)
                if not 4 <= length <= 128 * 1024 * 1024:
                    raise ValueError("invalid native frame length")
                data = process.stdout.read(length)
                if len(data) != length:
                    break
                meta_len, = struct.unpack(">I", data[:4])
                if not 0 < meta_len <= length - 4:
                    raise ValueError("invalid native metadata length")
                with self.condition:
                    if self.process is not process:
                        break
                    if meta_len == length - 4:
                        self.state = json.loads(data[4:])["state"]
                    else:
                        self.frame = data
                        self.sequence += 1
                    self.condition.notify_all()
        finally:
            process.stdout.close()
            process.wait()
            with self.condition:
                if self.process is process:
                    restarting = self.state == "restarting" and not STOP.is_set()
                    self.process = self.frame = None
                    self.status("closed")
                    if restarting:
                        self.launch()

    def watch(self):
        last = None
        while not STOP.is_set():
            stamp = source_stamp()
            if stamp != last:
                last = stamp
                self.status("building")
                try:
                    bundle = self.build()
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    with (self.directory / "build.log").open("a") as log:
                        print(error, file=log)
                    self.status("error")
                    continue
                if STOP.is_set():
                    return
                if source_stamp() == stamp:
                    with self.condition:
                        self.bundle = bundle
                        if self.process is None:
                            self.launch()
                        else:
                            self.send({"type": "rebuild", "confirmed": False})
            STOP.wait(0.7)

    def build(self):
        # The normal packager verifies the bundled helper and seals a uniquely identified app.
        bundle = tempfile.TemporaryDirectory(prefix="native-", dir=self.directory)
        platform_name = "macos-arm64" if platform.machine() == "arm64" else "macos-amd64"
        command = ["cargo", "build", "--profile", "sidebar-preview", "--locked", "--bin", "open-gdu",
                   "--features", "sidebar-preview", "--message-format=json-render-diagnostics"]
        env = dict(os.environ, CARGO_INCREMENTAL="0",
                   MACOSX_DEPLOYMENT_TARGET="13.0")
        remap = f"--remap-path-prefix={Path.home()}=/build"
        if not ROOT.is_relative_to(Path.home()):
            remap += f" --remap-path-prefix={ROOT}=/build/open-gdu"
        env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " " + remap).strip()
        with (self.directory / "build.log").open("w") as log:
            build = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                   stderr=log, text=True, check=True)
            binary = next(item["executable"] for item in map(json.loads, build.stdout.splitlines())
                          if item.get("executable") and item["target"]["name"] == "open-gdu")
            subprocess.run([sys.executable, ROOT / "scripts/package.py", platform_name, "--binary", binary,
                            "--preview-bundle", "--output-dir", bundle.name], cwd=ROOT, check=True, stdout=log, stderr=log)
        return bundle


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, data=b"", mime="text/plain", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for key, value in (headers or {}).items():
            self.send_header(key, str(value))
        self.end_headers()
        if data:
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def permitted(self, private):
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != host or self.headers.get("Origin", f"http://{host}") != f"http://{host}":
            self.reply(403)
            return False
        if private and not secrets.compare_digest(self.headers.get("Authorization", "").encode(), b"Bearer " + self.server.preview.token.encode()):
            self.reply(403)
            return False
        return True

    def do_GET(self):
        url = urlsplit(self.path)
        if not self.permitted(url.path not in ASSETS):
            return
        if url.path in ASSETS:
            name, mime = ASSETS[url.path]
            return self.reply(200, (ROOT / "scripts" / name).read_bytes(), mime)
        if url.path != "/frame":
            return self.reply(404)
        try:
            since = int(parse_qs(url.query).get("after", ["0"])[0])
        except ValueError:
            return self.reply(400)
        preview = self.server.preview
        with preview.condition:
            state = preview.state
            preview.send({"type": "watch", "fresh": preview.frame is None})
            preview.condition.wait_for(lambda: (preview.frame and preview.sequence > since) or state != preview.state, timeout=2)
            headers = {"X-Frame": preview.sequence, "X-Instance": preview.instance,
                       "X-Preview-State": preview.state, "X-Assets": asset_stamp()}
            data = preview.frame if preview.sequence > since else None
        self.reply(200 if data else 204, data or b"", "application/octet-stream", headers)

    def do_POST(self):
        if not self.permitted(True):
            return
        if self.headers.get("Content-Type") != "application/json":
            return self.reply(415)
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 < size <= 32768:
                return self.reply(413)
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                return self.reply(400)
        except (ValueError, UnicodeError):
            return self.reply(400)
        preview = self.server.preview
        with preview.condition:
            if body.get("instance") != preview.instance:
                return self.reply(409)
            if self.path == "/input" and isinstance(body.get("events"), list) and 0 < len(body["events"]) <= 128:
                ok = preview.send({"type": "input", "size": body.get("size"), "events": body["events"]})
            elif self.path == "/size" and all(type(body.get(k)) is int and 0 < body[k] <= 4096 for k in ("width","height")):
                ok = preview.send({"type": "size", "width": body["width"], "height": body["height"]})
            elif self.path == "/relaunch" and preview.state == "pending":
                ok = preview.send({"type": "rebuild", "confirmed": True})
            elif self.path == "/relaunch" and preview.state == "closed" and preview.bundle:
                preview.launch()
                ok = True
            else:
                return self.reply(400)
        self.reply(204 if ok else 409)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0, help="Loopback port (default: choose an available port)")
    parser.add_argument("--session", default="sidebar-preview", help="Name of the isolated local preview profile")
    args = parser.parse_args()
    if not args.session.isascii() or not args.session.replace("-", "").isalnum() or len(args.session) > 48:
        parser.error("Use a short session name containing letters, digits or hyphens.")
    if sys.platform != "darwin":
        parser.error("The native development preview requires macOS.")
    if not (ROOT / "tools/gdu-classify").is_file():
        parser.error("Build the pinned helper with python3 scripts/fetch-engine.py first.")
    directory = ROOT / ".local" / args.session
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / "launcher.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.exit(1, f"A preview already owns this profile. Its local URL is in {directory / 'url'}.\n")
        with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
            preview = server.preview = Preview(directory)
            url = f"http://127.0.0.1:{server.server_port}/#{preview.token}"
            link = directory / "url"
            with os.fdopen(os.open(link, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                print(url, file=f)
            print(url, flush=True)
            signal.signal(signal.SIGTERM, lambda *_: STOP.set())
            signal.signal(signal.SIGINT, lambda *_: STOP.set())
            threading.Thread(target=preview.watch, daemon=True).start()
            server.timeout = 0.4
            try:
                while not STOP.is_set():
                    server.handle_request()
            finally:
                STOP.set()
                with preview.condition:
                    process = preview.process
                    preview.send({"type": "close"})
                if process:
                    process.wait()
                link.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
