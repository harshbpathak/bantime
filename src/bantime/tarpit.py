"""An endlessh-style SSH tarpit on asyncio.

SSH (RFC 4253, section 4.2) lets a server send other lines before its version string. The
tarpit never sends a version string: it sends one short random line every `delay` seconds,
for as long as the client stays connected. A client that waits for the banner is stuck.

Safety limits so it cannot exhaust the host:
  max_clients     total open connections; above it new connections are closed at once
  max_per_source  open connections per source address
  the file-descriptor limit: max_clients is lowered to fit under RLIMIT_NOFILE
  a small socket send buffer per connection, as endlessh does

It writes counters (never addresses) to a JSON status file for the watcher and the board.

The listener is bound to all addresses (nft's redirect delivers to the address the packet came
in on), so only the `inet bantime` table keeps ordinary clients off it. A guard checks every
`guard_interval` seconds that the table exists, closes the listener while it is absent and
reopens it when it is back; held connections are left alone.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import socket
import string
import time
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("bantime.tarpit")

_ALPHABET = string.ascii_letters + string.digits + " .-_/"


def banner_line(rng: random.Random, line_max: int) -> bytes:
    """A random pre-banner line that can never be mistaken for the SSH version string."""
    n = rng.randint(3, max(3, line_max - 2))
    text = "".join(rng.choice(_ALPHABET) for _ in range(n))
    if text.startswith("SSH-"):
        text = "X" + text[1:]
    return (text + "\r\n").encode()


def fd_capped(max_clients: int, reserve: int = 64) -> int:
    try:
        import resource

        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != resource.RLIM_INFINITY:
            return max(1, min(max_clients, soft - reserve))
    except (ImportError, ValueError, OSError):
        pass
    return max_clients


@dataclass
class TarpitStats:
    started: float = field(default_factory=time.time)
    open: int = 0
    peak_open: int = 0
    accepted: int = 0
    rejected_full: int = 0
    rejected_per_source: int = 0
    closed: int = 0
    held_seconds_closed: float = 0.0
    bytes_sent: int = 0
    open_since: dict = field(default_factory=dict)  # conn id -> start time (no addresses)

    def snapshot(self, cap: int, per_source: int) -> dict:
        now = time.time()
        live = sum(now - t for t in self.open_since.values())
        longest = max((now - t for t in self.open_since.values()), default=0.0)
        return {
            "source": "host",
            "open_sockets": self.open,
            "peak_open_sockets": self.peak_open,
            "accepted": self.accepted,
            "rejected_full": self.rejected_full,
            "rejected_per_source": self.rejected_per_source,
            "closed": self.closed,
            "held_seconds_total": round(self.held_seconds_closed + live, 1),
            "longest_open_seconds": round(longest, 1),
            "bytes_sent": self.bytes_sent,
            "max_clients": cap,
            "max_per_source": per_source,
            "uptime_seconds": round(now - self.started, 1),
        }


class Tarpit:
    def __init__(self, *, bind: str = "0.0.0.0", port: int = 2222, max_clients: int = 1024,
                 max_per_source: int = 16, delay: float = 10.0, line_max: int = 32,
                 status_file: str | None = None, seed: int | None = None,
                 guard=None, guard_interval: float = 10.0):
        self.bind = bind
        self.port = port
        self.max_clients = fd_capped(max_clients)
        self.max_per_source = max_per_source
        self.delay = delay
        self.line_max = line_max
        self.status_file = status_file
        self.stats = TarpitStats()
        self._per_source: dict[str, int] = {}
        self._rng = random.Random(seed)
        self._next_id = 0
        self._server: asyncio.base_events.Server | None = None
        # guard() -> bool: True while the nft table that fronts the tarpit exists. None: no guard.
        self.guard = guard
        self.guard_interval = guard_interval
        self._stopped = asyncio.Event()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        src = peer[0] if peer else "?"
        if self.stats.open >= self.max_clients:
            self.stats.rejected_full += 1
            writer.transport.abort()
            return
        if self._per_source.get(src, 0) >= self.max_per_source:
            self.stats.rejected_per_source += 1
            writer.transport.abort()
            return
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1)
            except OSError:
                pass
        self._next_id += 1
        cid = self._next_id
        start = time.time()
        self._per_source[src] = self._per_source.get(src, 0) + 1
        self.stats.open += 1
        self.stats.accepted += 1
        self.stats.peak_open = max(self.stats.peak_open, self.stats.open)
        self.stats.open_since[cid] = start
        try:
            while True:
                await asyncio.sleep(self.delay)
                line = banner_line(self._rng, self.line_max)
                writer.write(line)
                await writer.drain()
                self.stats.bytes_sent += len(line)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            self.stats.open -= 1
            self.stats.closed += 1
            self.stats.held_seconds_closed += time.time() - start
            self.stats.open_since.pop(cid, None)
            left = self._per_source.get(src, 1) - 1
            if left <= 0:
                self._per_source.pop(src, None)
            else:
                self._per_source[src] = left
            try:
                writer.transport.abort()
            except Exception:  # noqa: BLE001 - closing a dead transport must never raise out
                pass

    @property
    def listening(self) -> bool:
        return self._server is not None and self._server.is_serving()

    def snapshot(self) -> dict:
        snap = self.stats.snapshot(self.max_clients, self.max_per_source)
        snap["listening"] = self.listening
        return snap

    def write_status(self) -> None:
        if not self.status_file:
            return
        p = Path(self.status_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.snapshot()))
        os.replace(tmp, p)

    async def _status_loop(self) -> None:
        while True:
            try:
                self.write_status()
            except OSError as exc:
                log.warning("could not write tarpit status: %s", exc)
            await asyncio.sleep(2)

    async def start(self) -> None:
        self._server = await asyncio.start_server(self.handle, self.bind, self.port, backlog=512,
                                                  reuse_address=True, limit=1024)

    async def check_guard(self) -> bool:
        """Run the guard once; close or reopen the listener to match. Returns the guard's answer.

        A guard that raises counts as the table being absent (fail closed)."""
        if self.guard is None:
            return True
        try:
            present = bool(await asyncio.to_thread(self.guard))
        except Exception as exc:  # noqa: BLE001
            log.warning("cannot check the nft table (%s); treating it as absent", exc)
            present = False
        if not present and self.listening:
            log.warning("table inet bantime is gone: the tarpit stops listening until it is back")
            assert self._server is not None
            self._server.close()   # stops accepting; held connections stay held
        elif present and not self.listening:
            await self.start()
            log.info("table inet bantime is present: the tarpit listens on %s:%d", self.bind, self.port)
        return present

    async def _guard_loop(self) -> None:
        while True:
            await asyncio.sleep(self.guard_interval)
            try:
                await self.check_guard()
            except OSError as exc:  # e.g. the port could not be bound again; retry next round
                log.warning("tarpit guard: %s", exc)

    async def serve_forever(self) -> None:
        if self.guard is None:
            await self.start()
        elif not await self.check_guard():
            log.warning("table inet bantime is not loaded: the tarpit waits for it before listening")
        if self.listening:
            log.info("tarpit listening on %s:%d (max %d clients, %d per source, a line every %.1fs)",
                     self.bind, self.port, self.max_clients, self.max_per_source, self.delay)
        tasks = [asyncio.create_task(self._status_loop())]
        if self.guard is not None:
            tasks.append(asyncio.create_task(self._guard_loop()))
        try:
            await self._stopped.wait()
        finally:
            for t in tasks:
                t.cancel()
            if self._server:
                self._server.close()

    async def stop(self) -> None:
        self._stopped.set()
        if self._server:
            self._server.close()


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def table_guard(bind: str):
    """The guard for a real host: whether `inet bantime` exists. None for a loopback bind,
    which nothing outside the host can reach anyway."""
    if bind in _LOOPBACK:
        return None
    from bantime.nft import Nft

    return Nft().table_exists


def run(cfg) -> None:
    t = Tarpit(bind=cfg.tarpit.bind, port=cfg.tarpit.port, max_clients=cfg.tarpit.max_clients,
               max_per_source=cfg.tarpit.max_per_source, delay=cfg.tarpit.delay,
               line_max=cfg.tarpit.line_max,
               status_file=str(Path(cfg.watcher.status_file).with_name("tarpit.json")),
               guard=table_guard(cfg.tarpit.bind))
    asyncio.run(t.serve_forever())
