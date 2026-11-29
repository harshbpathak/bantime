"""The event recorder: `bantime watch`.

Reads connection attempts (NFLOG, or the kernel log as a fallback) and password guesses
(sshd's log), turns them into `knock`, `guess` and `returned` events for exposed identities,
and sends them through the Flagsmith SDK. It also polls the kill switch and serves a small
read-only status endpoint with host-side counters (never addresses).
"""

from __future__ import annotations

import errno
import json
import logging
import os
import queue
import socketserver
import subprocess
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from bantime import logparse
from bantime.config import Config
from bantime.hook import make_identity
from bantime.identity import Hasher, normalise
from bantime.outcomes import GUESS, KNOCK, RETURNED, Attempt, Deduper, PendingBuffer, events_for

log = logging.getLogger("bantime.watch")


@dataclass
class Counters:
    knocks_seen: int = 0
    knocks_unexposed: int = 0
    knocks_trusted: int = 0
    guesses_seen: int = 0
    sent: dict = field(default_factory=lambda: {KNOCK: 0, GUESS: 0, RETURNED: 0})
    suppressed_killswitch: int = 0
    replayed: int = 0
    send_errors: int = 0


class Processor:
    """Source-independent logic: attempts in, events out. Unit-tested without Linux."""

    def __init__(self, cfg: Config, hasher: Hasher, state, gateway, clock=time.time):
        self.cfg = cfg
        self.hasher = hasher
        self.state = state
        self.gateway = gateway
        self.clock = clock
        self.dedupe = Deduper(cfg.watcher.dedupe_seconds)
        self.pending = PendingBuffer(cfg.watcher.pending_seconds)
        self.counters = Counters()
        self.killed = False
        self._last_sync = 0.0
        self._lock = threading.Lock()

    @property
    def window(self) -> float:
        return self.cfg.return_window_host

    def _identity(self, ip: str) -> str:
        return make_identity(self.cfg, self.hasher, ip)[0]

    def knock(self, ip: str, sport: int, at: float | None = None) -> list[str]:
        at = self.clock() if at is None else at
        try:
            ip = normalise(ip)
        except ValueError:
            return []
        if self.cfg.is_trusted(ip):
            self.counters.knocks_trusted += 1
            return []
        identity = self._identity(ip)
        with self._lock:
            if not self.dedupe.first_time(identity, str(sport), at):
                return []
            self.counters.knocks_seen += 1
            return self._route(Attempt(identity, at, KNOCK, str(sport)))

    def guess(self, ip: str, count: int = 1, at: float | None = None) -> list[str]:
        at = self.clock() if at is None else at
        try:
            ip = normalise(ip)
        except ValueError:
            return []
        if self.cfg.is_trusted(ip):
            return []
        identity = self._identity(ip)
        out: list[str] = []
        with self._lock:
            for _ in range(count):
                self.counters.guesses_seen += 1
                out += self._route(Attempt(identity, at, GUESS))
        return out

    def _route(self, attempt: Attempt) -> list[str]:
        exp = self.state.get(attempt.identity)
        if exp is None:
            if attempt.kind == KNOCK:
                self.counters.knocks_unexposed += 1
            self.pending.add(attempt)
            return []
        return self._emit(exp, attempt)

    def _emit(self, exp, attempt: Attempt) -> list[str]:
        evs = events_for(attempt, exp.first_exposed, exp.returned_at is not None, self.window)
        if self.killed:
            # Suppressed attempts leave no trace in state: returned_at stays unset (so the
            # identity's first return after the switch goes off is still sent) and the local
            # per-arm counts only ever hold attempts whose events were sent.
            self.counters.suppressed_killswitch += len(evs)
            return []
        sent: list[str] = []
        for ev in evs:
            if ev == RETURNED:
                if not self.state.mark_returned(attempt.identity, attempt.at):
                    continue
                exp.returned_at = attempt.at
            try:
                self.gateway.track(ev, attempt.identity)
                self.counters.sent[ev] += 1
                sent.append(ev)
            except Exception as exc:  # noqa: BLE001
                self.counters.send_errors += 1
                log.warning("could not queue %s event: %s", ev, exc)
        if evs:
            self.state.add_counts(attempt.identity,
                                  knocks=1 if KNOCK in evs else 0,
                                  guesses=1 if GUESS in evs else 0)
        return sent

    def sync_exposures(self) -> int:
        """Replay held attempts for identities the hook has exposed since the last sync."""
        now = self.clock()
        replayed = 0
        with self._lock:
            changed = self.state.changed_since(self._last_sync - 1.0)
            self._last_sync = now
            for exp in changed:
                for attempt in self.pending.take(exp.identity, now):
                    self._emit(exp, attempt)
                    replayed += 1
            self.pending.expire(now)
        self.counters.replayed += replayed
        return replayed


# ---------------------------------------------------------------- sources
def tail_file(path: str, stop: threading.Event, from_start: bool = False):
    """Yield new lines from a file, following rotation."""
    fh = None
    inode = None
    while not stop.is_set():
        if fh is None:
            try:
                fh = open(path, "r", encoding="utf-8", errors="replace")
                st = os.fstat(fh.fileno())
                inode = st.st_ino
                if not from_start:
                    fh.seek(0, os.SEEK_END)
                from_start = True  # after a rotation, read the new file from its start
            except FileNotFoundError:
                stop.wait(1.0)
                continue
        line = fh.readline()
        if line:
            yield line
            continue
        stop.wait(0.2)
        try:
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < fh.tell():
                fh.close()
                fh = None
        except FileNotFoundError:
            pass
    if fh:
        fh.close()


def journal_lines(stop: threading.Event, unit_args: list[str]):
    proc = subprocess.Popen(["journalctl", "-f", "-n", "0", "-o", "cat", *unit_args],
                            stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if stop.is_set():
                break
            yield line
    finally:
        proc.terminate()


HOOK_READ_TIMEOUT = 5.0  # seconds a hook client may take to send its request line


class HookHandler(socketserver.StreamRequestHandler):
    """One hook request on the Unix socket: a JSON line in, a JSON line out.

    `timeout` makes StreamRequestHandler.setup() put a timeout on the connection, so a client
    that connects and sends nothing is dropped after HOOK_READ_TIMEOUT instead of holding this
    handler thread for good."""

    timeout = HOOK_READ_TIMEOUT

    def handle(self):
        from bantime import hook

        agent = self.server.agent
        try:
            line = self.rfile.readline()
        except (TimeoutError, OSError) as exc:
            log.warning("hook client sent no request within %.0fs; closing (%s)", self.timeout, exc)
            return
        try:
            req = json.loads(line.decode())
            # the processor's own State: one connection, serialised across threads
            d = hook.handle_ban(agent.cfg, req["ip"], hasher=agent.p.hasher, nft=agent.nft,
                                state=agent.p.state, gateway_factory=lambda: agent.p.gateway,
                                close_gateway=False)
            reply = {"ok": True, **json.loads(hook.summary_json(d))}
        except Exception as exc:  # noqa: BLE001 - the hook falls back to in-process handling
            reply = {"ok": False, "error": f"{exc.__class__.__name__}: {exc}"}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


class Agent:
    def __init__(self, cfg: Config, processor: Processor, nft=None):
        self.cfg = cfg
        self.p = processor
        self.nft = nft
        self.stop = threading.Event()
        self.q: queue.Queue = queue.Queue(maxsize=100_000)
        self.started = time.time()
        self.knock_source = "none"
        self.killswitch_checked: float | None = None
        self.killswitch_error: str | None = None
        self.killswitch_stale_seconds: float | None = None

    # sources push (kind, ip, extra) tuples onto the queue
    def _nflog_thread(self) -> None:
        from bantime.nflog import NflogReader

        try:
            reader = NflogReader(self.cfg.watcher.nflog_group)
        except Exception as exc:  # noqa: BLE001 - surfaced in status and doctor
            self.knock_source = f"FAILED: {exc.__class__.__name__}: {exc}"
            log.exception("cannot read NFLOG group %d; set watcher.kernel_log to use the kernel log instead",
                          self.cfg.watcher.nflog_group)
            return
        self.knock_source = f"nflog group {self.cfg.watcher.nflog_group}"
        log.info("reading connection attempts from NFLOG group %d", self.cfg.watcher.nflog_group)
        while not self.stop.is_set():
            try:
                packets = reader.read()
            except OSError as exc:
                if exc.errno == errno.ENOBUFS:  # the kernel dropped messages in a burst; keep reading
                    log.warning("NFLOG receive buffer overran; some connection attempts were not seen")
                    continue
                # anything else ends the source: say so in the status file, which doctor checks
                self.knock_source = f"FAILED: {exc.__class__.__name__}: {exc}"
                log.exception("NFLOG read failed; connection attempts are no longer recorded")
                return
            for pkt in packets:
                if pkt.dport == self.cfg.ssh_port:
                    self.q.put(("knock", pkt.src, pkt.sport, time.time()))

    def _kernel_thread(self) -> None:
        self.knock_source = f"kernel log {self.cfg.watcher.kernel_log}"
        for line in tail_file(self.cfg.watcher.kernel_log, self.stop):
            k = logparse.parse_kernel(line)
            if k and k.dport == self.cfg.ssh_port:
                self.q.put(("knock", k.ip, k.sport, time.time()))

    def _auth_thread(self) -> None:
        src = self.cfg.watcher.auth_log
        lines = journal_lines(self.stop, ["-u", "ssh", "-u", "sshd"]) if src == "journal" else tail_file(src, self.stop)
        for line in lines:
            g = logparse.parse_sshd(line)
            if g:
                self.q.put(("guess", g.ip, g.count, time.time()))

    def _killswitch_loop(self) -> None:
        while not self.stop.is_set():
            try:
                on = self.p.gateway.environment_flag_enabled(self.cfg.experiment.kill_switch_flag)
                self.killswitch_checked = time.time()
                self.killswitch_error = None
                self.killswitch_stale_seconds = None
                # In local mode the read above is from the cached environment document, so it
                # succeeds even while Flagsmith is down; say so once the document is old.
                refreshed = getattr(self.p.gateway, "document_refreshed_at", None)
                if isinstance(refreshed, (int, float)):
                    age = self.killswitch_checked - refreshed
                    if age > 3 * max(self.cfg.flagsmith.environment_refresh, 1.0):
                        self.killswitch_stale_seconds = round(age, 1)
                        self.killswitch_error = (f"environment document not refreshed for {age:.0f}s "
                                                 "(Flagsmith unreachable?); the kill switch state may be stale")
                        log.warning("kill switch check: %s", self.killswitch_error)
                if on and not self.p.killed:
                    log.warning("kill switch is ON: reverting every address to the stock %ss ban",
                                int(self.cfg.policy.default_seconds))
                    if self.nft is not None:
                        changed = self.nft.revert_to_default(self.cfg.default_ban_host)
                        log.warning("kill switch reverted %d set elements", changed)
                elif not on and self.p.killed:
                    log.warning("kill switch is OFF: experiment resumes")
                self.p.killed = on
            except Exception as exc:  # noqa: BLE001 - keep the last known state
                self.killswitch_error = f"{exc.__class__.__name__}: {exc}"
                log.warning("kill switch check failed: %s", exc)
            self.stop.wait(self.cfg.watcher.killswitch_poll)

    def _housekeeping_loop(self) -> None:
        last_purge = 0.0
        while not self.stop.is_set():
            try:
                self.p.sync_exposures()
                if time.time() - last_purge > 600:
                    n = self.p.state.purge(self.cfg.privacy.retention)
                    if n:
                        log.info("purged %d expired identities from local state", n)
                    last_purge = time.time()
                self.write_status()
            except Exception as exc:  # noqa: BLE001
                log.exception("housekeeping failed: %s", exc)
            self.stop.wait(1.0)

    def status(self) -> dict:
        from bantime.board_data import host_status

        out = host_status(self.cfg, self)
        if isinstance(out.get("killswitch"), dict):
            out["killswitch"]["stale_seconds"] = self.killswitch_stale_seconds
        return out

    def write_status(self) -> None:
        p = Path(self.cfg.watcher.status_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.status()))
        os.replace(tmp, p)

    def _serve_stats(self) -> None:
        bind = self.cfg.watcher.stats_bind
        if not bind:
            return
        host, _, port = bind.rpartition(":")
        agent = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path.rstrip("/") not in ("", "/stats"):
                    self.send_error(404)
                    return
                body = json.dumps(agent.status()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer((host or "127.0.0.1", int(port)), H)
        srv.daemon_threads = True
        log.info("status endpoint on http://%s/stats", bind)
        srv.serve_forever()

    def _bind_hook_socket(self):
        """Create the hook's Unix socket server, or None when there is no socket to serve.

        The socket file is created under a 0177 umask, so it is 0600 from the moment it exists
        (no window between bind and chmod). run() calls this before it starts any other thread,
        because the umask is process-wide."""
        import socket as _s

        path = self.cfg.watcher.hook_socket
        if not path or not hasattr(_s, "AF_UNIX"):
            return None
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        old = os.umask(0o177)
        try:
            srv = Server(path, HookHandler)
        finally:
            os.umask(old)
        srv.agent = self
        log.info("hook socket on %s", path)
        return srv

    def _hook_server(self, srv=None) -> None:
        """Serve fail2ban's hook over a Unix socket so each ban reuses this process's warm
        Flagsmith client instead of starting Python and the SDK per ban."""
        srv = srv or self._bind_hook_socket()
        if srv is not None:
            srv.serve_forever()

    def run(self) -> None:
        try:
            hook_srv = self._bind_hook_socket()   # before the other threads: it sets the umask
        except Exception:  # noqa: BLE001 - the hook falls back to in-process handling
            log.exception("cannot open the hook socket; each ban is decided in-process")
            hook_srv = None
        threads = []
        if hook_srv is not None:
            threads.append(threading.Thread(target=self._hook_server, args=(hook_srv,), name="hook", daemon=True))
        if self.cfg.watcher.kernel_log:
            threads.append(threading.Thread(target=self._kernel_thread, name="kernel", daemon=True))
        else:
            threads.append(threading.Thread(target=self._nflog_thread, name="nflog", daemon=True))
        threads += [
            threading.Thread(target=self._auth_thread, name="auth", daemon=True),
            threading.Thread(target=self._killswitch_loop, name="killswitch", daemon=True),
            threading.Thread(target=self._housekeeping_loop, name="housekeeping", daemon=True),
            threading.Thread(target=self._serve_stats, name="stats", daemon=True),
        ]
        for t in threads:
            t.start()
        log.info("watching: return window %.0fs on this host (time_scale %g)",
                 self.cfg.return_window_host, self.cfg.policy.time_scale)
        try:
            while not self.stop.is_set():
                try:
                    kind, ip, extra, at = self.q.get(timeout=1.0)
                except queue.Empty:
                    continue
                try:
                    if kind == "knock":
                        self.p.knock(ip, extra, at)
                    else:
                        self.p.guess(ip, extra, at)
                except Exception:  # noqa: BLE001 - one bad event must never stop the recorder
                    self.p.counters.send_errors += 1
                    log.exception("could not process a %s", kind)
        finally:
            self.stop.set()
            try:
                self.p.gateway.close()
            except Exception:  # noqa: BLE001
                pass
