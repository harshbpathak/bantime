"""`bantime board`: the public results board. Read-only, stdlib HTTP server.

    GET /             the board page
    GET /api/board    everything the page shows, as JSON
    GET /healthz      liveness

`bantime board --snapshot PATH --export DIR` writes the same page as a static site instead
(index.html, static/*, api/board.json; relative URLs, so it works under a sub-path).

Two modes. Live: built from Flagsmith with the organisation key. Snapshot (`--snapshot PATH`):
serves a board.json written by `bantime report`, needs no key, and re-reads the file when it
changes. The payload contract is docs/board-payload.md.

Statistics come only from Flagsmith's results endpoint (results.fetch). Host-side numbers
(tarpit sockets, arrivals per lab hour, /24 clustering, event counters) are fetched from each
host's status endpoint and labelled "host". The Flagsmith key stays in this process; the JSON
never contains a key or an address (scrub() redacts anything that looks like one).
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

import requests

from bantime import __version__
from bantime.admin import Admin
from bantime.results import (MIN_CONVERSIONS, MIN_IDENTITIES, RECONCILIATION_TOLERANCE, aa_status, annotate,
                             fetch, provenance)

log = logging.getLogger("bantime.board")


@dataclass
class BoardSettings:
    flagsmith_url: str
    api_key: str
    project: str
    environment: str
    hosts: list[str] = field(default_factory=list)
    label: str = "live"
    note: str = ""
    cache_seconds: float = 30.0
    refresh_every: float = 0.0  # ask Flagsmith to recompute (>= 300 s; Flagsmith throttles to 5 min)
    bind: str = "0.0.0.0"
    port: int = 8150
    snapshot: str | None = None  # path to a board.json written by `bantime report`


def payload(shaped: dict, hosts: list[dict], label: str, note: str = "", *, mode: str = "live") -> dict:
    """The /api/board object (docs/board-payload.md). Shared by the live board and `bantime report`."""
    annotate(shaped, hosts, label)
    exps = shaped.get("experiments", {})
    up = [h for h in hosts if h.get("reachable", True) is not False]
    now = int(time.time())
    return {
        "version": __version__,
        "data_source": label,
        "note": note,
        "generated_epoch": now,
        "mode": mode,
        "snapshot_of": None if mode == "live" else {
            "label": label, "generated_epoch": now,
            "results_as_of": {k: e.get("results_as_of") for k, e in exps.items()}},
        "provenance": provenance(label),
        "thresholds": {"min_identities_per_arm": MIN_IDENTITIES, "min_conversions": MIN_CONVERSIONS,
                       "win_probability": 0.95},
        "reconciliation_tolerance": dict(RECONCILIATION_TOLERANCE),
        "experiments": exps,
        "aa": aa_status(shaped),
        "hosts": hosts,
        "hosts_unreachable": len(hosts) - len(up),
        "tarpit_open_sockets_total": sum((h.get("tarpit") or {}).get("open_sockets", 0) for h in up),
        "tarpit_peak_open_sockets_max": max([(h.get("tarpit") or {}).get("peak_open_sockets", 0) for h in up] or [0]),
    }


_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![0-9a-f:])"
                   r"|(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?(?![0-9a-f:])")
_KEYLIKE = re.compile(r"\bser\.[A-Za-z0-9_-]{8,}|\bApi-Key\b", re.I)


def leaks(obj, secrets: tuple[str, ...] = ()) -> list[str]:
    """Strings in obj that look like an IP address or a key, or contain a known secret."""
    found: list[str] = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(k)
                walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)
        elif isinstance(x, str):
            if _IPV4.search(x) or _IPV6.search(x) or _KEYLIKE.search(x) or any(s and s in x for s in secrets):
                found.append(x)

    walk(obj)
    return found


def scrub(obj, secrets: tuple[str, ...] = ()):
    """Copy of obj with every leaking string replaced by "[redacted]"."""
    if isinstance(obj, dict):
        return {scrub(k, secrets): scrub(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v, secrets) for v in obj]
    if isinstance(obj, str) and leaks(obj, secrets):
        return "[redacted]"
    return obj


class BoardData:
    def __init__(self, s: BoardSettings):
        self.s = s
        self.admin = Admin(s.flagsmith_url, s.api_key)
        self._cache: dict | None = None
        self._cache_at = 0.0
        self._last_refresh = 0.0
        self._lock = threading.Lock()
        self._project_id: int | None = None
        self._env_key: str | None = None

    def _resolve(self) -> tuple[int, str]:
        if self._project_id is None or self._env_key is None:
            p = self.admin.find_project(self.s.project)
            if p is None:
                raise RuntimeError(f"project {self.s.project!r} not found in Flagsmith")
            env = next((e for e in self.admin.environments(p["id"]) if e["name"] == self.s.environment), None)
            if env is None:
                raise RuntimeError(f"environment {self.s.environment!r} not found")
            self._project_id, self._env_key = p["id"], env["api_key"]
        return self._project_id, self._env_key

    def _hosts(self) -> list[dict]:
        out = []
        for i, url in enumerate(self.s.hosts):
            try:
                h = requests.get(url, timeout=3).json()
                h["reachable"] = True
            except (requests.RequestException, ValueError) as exc:
                h = {"reachable": False, "error": exc.__class__.__name__}
            h["name"] = f"host {i + 1}"
            out.append(h)
        return out

    def build(self) -> dict:
        pid, env_key = self._resolve()
        refresh = bool(self.s.refresh_every) and time.time() - self._last_refresh >= max(300.0, self.s.refresh_every)
        if refresh:
            self._last_refresh = time.time()
        shaped = fetch(self.admin, env_key, pid, refresh=refresh, wait=30)
        hosts = self._hosts()
        return scrub(payload(shaped, hosts, self.s.label, self.s.note, mode="live"), (self.s.api_key, env_key))

    def get(self) -> dict:
        with self._lock:
            if self._cache is None or time.time() - self._cache_at > self.s.cache_seconds:
                try:
                    self._cache = self.build()
                    self._cache["error"] = None
                except Exception as exc:  # noqa: BLE001 - the page shows the error state
                    log.warning("board build failed: %s", exc)
                    base = self._cache or {"experiments": {}, "hosts": [], "aa": None, "data_source": self.s.label,
                                           "mode": "live", "snapshot_of": None,
                                           "provenance": provenance(self.s.label),
                                           "reconciliation_tolerance": dict(RECONCILIATION_TOLERANCE)}
                    base["error"] = f"Could not reach Flagsmith ({exc.__class__.__name__}). Showing the last good data, if any."
                    self._cache = base
                self._cache_at = time.time()
            return self._cache


class SnapshotData:
    """Serves a board.json written by `bantime report`. Needs no Flagsmith key; re-read on change."""

    def __init__(self, path: str):
        self.path = path
        self._cache: dict | None = None
        self._sig: tuple | None = None
        self._lock = threading.Lock()

    def get(self) -> dict:
        with self._lock:
            try:
                st = os.stat(self.path)
                sig = (st.st_mtime_ns, st.st_size)
                if self._cache is None or sig != self._sig:
                    with open(self.path, encoding="utf-8") as f:
                        obj = json.load(f)
                    if not isinstance(obj, dict):
                        raise ValueError("board.json is not a JSON object")
                    obj.setdefault("mode", "snapshot")
                    obj["error"] = obj.get("error")
                    self._cache, self._sig = scrub(obj), sig
            except (OSError, ValueError) as exc:
                log.warning("snapshot read failed: %s", exc)
                base = dict(self._cache or {"experiments": {}, "hosts": [], "aa": None, "mode": "snapshot",
                                            "snapshot_of": None})
                base["error"] = f"Could not read the snapshot file ({exc.__class__.__name__}). Showing the last good data, if any."
                return base
            return self._cache


def _static(name: str) -> bytes:
    return resources.files("bantime").joinpath("board_static", name).read_bytes()


TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
         ".txt": "text/plain; charset=utf-8"}  # .txt: three.LICENSE.txt ships beside the vendored three.js
CSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"


def make_handler(data) -> type[BaseHTTPRequestHandler]:
    """Request handler over any object with get() -> dict (BoardData, SnapshotData or a fake)."""

    class H(BaseHTTPRequestHandler):
        server_version = "bantime-board"

        def _send(self, code: int, body: bytes, ctype: str, cache: str = "no-store") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/board":
                self._send(200, json.dumps(data.get()).encode(), "application/json")
            elif path == "/healthz":
                self._send(200, b"ok\n", "text/plain")
            elif path in ("/", "/index.html"):
                self._send(200, _static("index.html"), TYPES[".html"])
            elif path.startswith("/static/"):
                name = path[len("/static/"):]
                if "/" in name or "\\" in name or ".." in name:
                    self._send(404, b"not found", "text/plain")
                    return
                ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
                try:
                    self._send(200, _static(name), TYPES.get(ext, "application/octet-stream"), "public, max-age=300")
                except (FileNotFoundError, OSError):
                    self._send(404, b"not found", "text/plain")
            else:
                self._send(404, b"not found", "text/plain")

        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

    return H


def make_server(data, bind: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((bind, port), make_handler(data))
    srv.daemon_threads = True
    return srv


EXPORT_DATA = "api/board.json"


def export(snapshot: str, out_dir: str) -> list[str]:
    """Write a static copy of the board built from a snapshot board.json into out_dir.

    The site is index.html, static/<assets> and api/board.json, all referenced by relative URLs,
    so it can be hosted under a sub-path (e.g. GitHub Pages). The dev fixtures are never copied.
    Raises ValueError if the snapshot is not a JSON object or anything in it looks like an address
    or a key. Returns the written paths, relative to out_dir.
    """
    with open(snapshot, encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise ValueError("board.json is not a JSON object")
    obj.setdefault("mode", "snapshot")
    obj["error"] = obj.get("error")
    found = leaks(obj)
    if found or scrub(obj) != obj:
        raise ValueError(f"snapshot contains {len(found)} string(s) that look like an address or a key; not exporting")

    page = _static("index.html").decode("utf-8")
    head = ('<meta charset="utf-8">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
            '<meta name="referrer" content="no-referrer">\n'
            f'<meta name="bantime-data" content="{EXPORT_DATA}">')
    if '<meta charset="utf-8">' not in page:
        raise ValueError("index.html has no charset meta to anchor the export metadata")
    page = page.replace('<meta charset="utf-8">', head, 1).replace('href="api/board"', f'href="{EXPORT_DATA}"')

    files: dict[str, bytes] = {"index.html": page.encode("utf-8"),
                               EXPORT_DATA: (json.dumps(obj, indent=1) + "\n").encode("utf-8")}
    for entry in resources.files("bantime").joinpath("board_static").iterdir():
        name = entry.name
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if entry.is_file() and name != "index.html" and ext in TYPES:  # skips dev/ (a directory)
            files[f"static/{name}"] = entry.read_bytes()

    root = os.path.abspath(out_dir)
    for rel, body in files.items():
        dest = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(body)
    return sorted(files)


def serve(s: BoardSettings) -> None:
    data = SnapshotData(s.snapshot) if s.snapshot else BoardData(s)
    srv = make_server(data, s.bind, s.port)
    where = f"snapshot {s.snapshot}" if s.snapshot else f"data source: {s.label}"
    print(f"board on http://{'localhost' if s.bind in ('0.0.0.0', '') else s.bind}:{s.port}  ({where})", flush=True)
    srv.serve_forever()
