#!/usr/bin/env python3
"""Check a sidebar development bundle with an isolated home, scan and HTTP client."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import socketserver
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request

spec = importlib.util.spec_from_file_location("sidebar", Path(__file__).with_name("sidebar-preview.py"))
sidebar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sidebar)



class DockerFixture(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.readline(512) != b"GET /v1.44/system/df HTTP/1.1\r\n":
            return
        while self.rfile.readline(4096) not in (b"\r\n", b""):
            pass
        body = json.dumps({
            "Images": [{"Id": "fixture", "RepoTags": ["studio:dev"], "Size": 8192}],
            "Containers": [{"Id": "worker", "Names": ["/studio-worker"], "SizeRw": 1024}],
            "Volumes": [{"Name": "studio-data"}],
            "BuildCache": [{"ID": "studio-cache", "Size": 512}],
        }).encode()
        self.wfile.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)

def test(bundle, scratch, cleanup=False):
    home = scratch / "Home"
    home.mkdir()
    (home / "Preview test.txt").write_text("Open-GDU disposable file\n")
    if cleanup:
        disk = home / ".colima" / "_lima" / "colima-team" / "diffdisk"
        disk.parent.mkdir(parents=True)
        disk.write_bytes(b"synthetic disk" * 250000)
        for folder in (home / ".codex" / "sessions", home / "Copies"):
            folder.mkdir(parents=True)
            (folder / "test-export.txt").write_bytes(b"fixture data" * 2048)
    for folder in ("tmp", "config"):
        (scratch / folder).mkdir()
    preview = sidebar.Preview(scratch)
    preview.bundle = SimpleNamespace(name=str(bundle.parent))
    native_image = scratch / "native.png"
    opener = build_opener(ProxyHandler({}))
    with sidebar.ThreadingHTTPServer(("127.0.0.1", 0), sidebar.Handler) as server:
        server.preview = preview
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sequence = 0
        frame = {}

        def request(path, body=None, headers=None):
            defaults = {"Authorization": "Bearer " + preview.token, "Content-Type": "application/json"}
            data = None if body is None else json.dumps({"instance": preview.instance, **body}).encode()
            return opener.open(Request(origin + path, data=data, headers=defaults | (headers or {})), timeout=6)

        def denied(code, path, body=None, headers=None):
            try:
                request(path, body, headers).close()
            except HTTPError as error:
                assert error.code == code, error
            else:
                raise AssertionError(f"Expected HTTP {code}")

        def until(label, width=None, reference=False):
            nonlocal sequence, frame
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                with request("/frame?after=" + str(sequence)) as response:
                    if response.status == 200:
                        sequence = int(response.headers["X-Frame"])
                        data = response.read()
                        length, = struct.unpack(">I", data[:4])
                        frame = json.loads(data[4:4+length])
                        png = data[4+length:]
                        assert png.startswith(b"\x89PNG\r\n\x1a\n")
                        if (any(w["name"] == label for w in frame["widgets"]) and (not width or frame["size"][0] == width)
                                and (not reference or frame.get("native_reference"))):
                            return png
            raise AssertionError(f"Missing visible native widget {label!r} among {[w['name'] for w in frame.get('widgets', [])][:100]}")

        def events(items):
            with request("/input", {"size": frame["size"], "events": items}) as response:
                assert response.status == 204

        def click(label):
            row = next(w for w in frame["widgets"] if w["name"] == label)
            assert not row["disabled"]
            x, y, w, h = row["rect"]
            p = {"x": x + w/2, "y": y + h/2, "mods": 0}
            events([{"kind": "move", **p}, *[{"kind": "button", "button": 0, "down": down, **p} for down in (True, False)]])

        try:
            preview.launch(["--capture-frame", str(native_image), "--capture-manual"])
            denied(403, "/frame", headers={"Authorization": ""})
            denied(403, "/input", {}, {"Origin": "https://example.invalid"})
            denied(403, "/frame", headers={"Host": "example.invalid"})
            denied(409, "/input", {"instance": -1,"events": []})
            until("Continue to scan selection")
            click("Continue to scan selection")
            until("Scan Selected Locations")
            with request("/size", {"width": 454, "height": 780}) as response:
                assert response.status == 204
            until("Scan Selected Locations", width=454)
            click("Scan Selected Locations")
            until("Home folder")
            click("Home folder")
            until("Scan selected locations")
            click("Scan selected locations")
            until("Storage overview")
            # The release app's independent F9 capture provides a reference for the streamed pixels.
            events([{"kind": "leave"},
                    {"kind": "key", "key": "F9", "down": True, "repeat": False, "mods": 0},
                    {"kind": "key", "key": "F9", "down": False, "repeat": False, "mods": 0}])
            mirrored = scratch / "mirror.png"
            mirrored.write_bytes(until("Storage overview", reference=True))
            deadline = time.monotonic() + 15
            while not native_image.exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            assert native_image.exists(), "Native reference capture did not complete"
            def pixels(png):
                bmp = png.with_suffix(".bmp")
                subprocess.run(["/usr/bin/sips","-s","format","bmp",str(png),"--out",str(bmp)],check=True,stdout=subprocess.DEVNULL)
                data = bmp.read_bytes()
                return data[struct.unpack_from("<I",data,10)[0]:]
            assert pixels(native_image) == pixels(mirrored), "Native and browser-transport pixel buffers differ"
            print("Matched native and streamed pixels at compact width; preset scanned the disposable home.", flush=True)
            if cleanup:
                with request("/size", {"width": 1180, "height": 900}) as response:
                    assert response.status == 204
                until("Explore", width=1180)
                click("Explore")
                until("Developer & AI")
                click("Developer & AI")
                until("Select page")
                click("Select page")
                until("Clear selection")
                add = next(w["name"] for w in frame["widgets"] if w["name"].startswith("Add to cleanup ("))
                click(add)
                until("1 queued")
                click("Cleanup")
                until("Verified duplicates")
                click("Verified duplicates")
                until("Verify duplicates")
                click("Verify duplicates")
                until("Select all eligible copies in this group")
                group = next(w["name"] for w in frame["widgets"] if "test-export.txt" in w["name"] and "2 copies" in w["name"])
                click(group)
                until("Retained copy")
                click("Select all eligible")
                until("Add to cleanup")
                click("Add to cleanup")
                until("Review basket (2)")
                click("Review basket (2)")
                until("Inspect")
                click("Select all")
                until("2 of 2 selected")
                click("Remove from basket")
                until("Your review basket is empty")
                assert all((folder / "test-export.txt").is_file() for folder in (home / ".codex" / "sessions", home / "Copies"))
                click("Overview")
                with request("/size", {"width": 1272, "height": 977}) as response:
                    assert response.status == 204
                until("Small blocks", width=1272)
                widgets = {w["name"]: w for w in frame["widgets"]}
                version = next(w for n,w in widgets.items() if n.startswith("Open-GDU v"))
                toggle = widgets["Collapse navigation"]["rect"]
                assert abs(toggle[1] - version["rect"][1]) < 22 and toggle[0] > version["rect"][0]
                assert "Rescan" not in widgets and any(n.startswith("Last completed scan") for n in widgets)
                click("Collapse navigation")
                until("Expand navigation")
                click("Expand navigation")
                until("Collapse navigation")
                click("Explore")
                until("Developer & AI")
                click("Developer & AI")
                until("Select page")
                infra = next(w["name"] for w in frame["widgets"] if w["name"].startswith("Infrastructure"))
                click(infra)
                until("Docker images, containers & volumes")
                click("Docker images, containers & volumes")
                until("studio:dev")
                for group, name in [("Containers (1)", "studio-worker"), ("Volumes (1)", "studio-data"), ("Build cache (1)", "studio-cache")]:
                    click(group)
                    until(name)
                click("Overview")
                until("Storage overview")
                print("Verified footer navigation, scan badge, small-block labels and all four Docker inventory groups.", flush=True)
                print("Verified developer selection, duplicate comparison and multi-item basket review on the native controls.", flush=True)
            first = preview.instance
            preview.send({"type":"rebuild","confirmed":False})
            with preview.condition:
                assert preview.condition.wait_for(lambda: preview.state == "pending",timeout=10)
                assert first == preview.instance
            with request("/relaunch", {}) as response:
                assert response.status == 204
            with preview.condition:
                assert preview.condition.wait_for(lambda: preview.instance > first,timeout=12)
            until("Storage overview")
            denied(409, "/input", {"instance": first, "size":frame["size"], "events":[{"kind":"leave"}]})
            # A fresh idle window can take the same update without losing user work.
            idle = preview.instance
            preview.send({"type":"rebuild","confirmed":False})
            with preview.condition:
                assert preview.condition.wait_for(lambda: preview.instance > idle,timeout=12)
            until("Storage overview")
            print("Verified protected endpoints, individual controls, automatic and deferred rebuilds, and stale input rejection.", flush=True)
        finally:
            sidebar.STOP.set()
            with preview.condition:
                proc = preview.process
                preview.send({"type":"close"})
            if proc:
                proc.wait(timeout=15)
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Path to the launcher's Open-GDU Preview.app")
    parser.add_argument("--cleanup", action="store_true", help="Exercise cleanup selection with disposable duplicate files.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="open-gdu-sidebar-test-", dir="/private/tmp") as tmp:
        scratch = Path(tmp).resolve()
        socket = scratch / "engine.sock"
        with socketserver.UnixStreamServer(str(socket), DockerFixture) as engine, patch.dict(os.environ,
                        DOCKER_CONTEXT="", DOCKER_HOST="unix://" + str(socket), HOME=str(scratch / "Home"), TMPDIR=str(scratch / "tmp"),
                        XDG_CONFIG_HOME=str(scratch / "config"), OPEN_GDU_SIDEBAR_CHECK="1"):
            worker = threading.Thread(target=engine.serve_forever, daemon=True)
            worker.start()
            try:
                test(args.bundle.resolve(strict=True), scratch, args.cleanup)
            finally:
                engine.shutdown()
                worker.join()
