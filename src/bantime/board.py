"""`bantime board`: the public results board. Read-only, stdlib HTTP server.

    GET /             the board page
    GET /api/board    everything the page shows, as JSON
    GET /healthz      liveness

Statistics come only from Flagsmith's results endpoint (results.fetch). Host-side numbers
(tarpit sockets, arrivals per lab hour, /24 clustering) are fetched from each host's status
endpoint and labelled "host". The Flagsmith key stays in this process; the JSON never
contains a key or an address.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

import requests

from bantime import __version__
from bantime.admin import Admin
from bantime.results import MIN_CONVERSIONS, MIN_IDENTITIES, aa_status, fetch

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
        return {
            "version": __version__,
            "data_source": self.s.label,
            "note": self.s.note,
            "generated_epoch": int(time.time()),
            "thresholds": {"min_identities_per_arm": MIN_IDENTITIES, "min_conversions": MIN_CONVERSIONS,
                           "win_probability": 0.95},
            "experiments": shaped["experiments"],
            "aa": aa_status(shaped),
            "hosts": hosts,
            "tarpit_open_sockets_total": sum((h.get("tarpit") or {}).get("open_sockets", 0) for h in hosts if h.get("reachable")),
            "tarpit_peak_open_sockets_max": max([(h.get("tarpit") or {}).get("peak_open_sockets", 0) for h in hosts if h.get("reachable")] or [0]),
        }

    def get(self) -> dict:
        with self._lock:
            if self._cache is None or time.time() - self._cache_at > self.s.cache_seconds:
                try:
                    self._cache = self.build()
                    self._cache["error"] = None
                except Exception as exc:  # noqa: BLE001 - the page shows the error state
                    log.warning("board build failed: %s", exc)
                    base = self._cache or {"experiments": {}, "hosts": [], "aa": None, "data_source": self.s.label}
                    base["error"] = f"Could not reach Flagsmith ({exc.__class__.__name__}). Showing the last good data, if any."
                    self._cache = base
                self._cache_at = time.time()
            return self._cache


def _static(name: str) -> bytes:
    return resources.files("bantime").joinpath("board_static", name).read_bytes()


TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


def serve(s: BoardSettings) -> None:
    data = BoardData(s)

    class H(BaseHTTPRequestHandler):
        server_version = "bantime-board"

        def _send(self, code: int, body: bytes, ctype: str, cache: str = "no-store") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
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
                if "/" in name or ".." in name:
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

    srv = ThreadingHTTPServer((s.bind, s.port), H)
    srv.daemon_threads = True
    print(f"board on http://{'localhost' if s.bind in ('0.0.0.0', '') else s.bind}:{s.port}  (data source: {s.label})", flush=True)
    srv.serve_forever()
