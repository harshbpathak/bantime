"""The host pipeline end to end, in one process, without Docker or Flagsmith.

    ban (hook) -> SDK assigns an arm -> nft set element with the arm's timeout -> state.db
    knock / guess (watcher Processor, controllable clock) -> knock / guess / returned events
    EventSender -> a local HTTP server standing in for Flagsmith's /api/v1/events
    Flagsmith-shaped results payload -> results.fetch -> report.markdown

The real SdkGateway, Nft, State, Processor and EventSender run unchanged. Only three things
are replaced: the Flagsmith SDK client (a fake that assigns arms), nft's subprocess runner
(captures the scripts), and the Flagsmith server (http.server on 127.0.0.1, ephemeral port).
Addresses come from documentation ranges (RFC 5737).
"""

from __future__ import annotations

import copy
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import flagsmith
import pytest
from flagsmith.models import ExperimentMetadata, Flag, Flags

from bantime import config as C
from bantime import gateway as G
from bantime import hook, report, results
from bantime.events import EventSender
from bantime.identity import Hasher
from bantime.nft import Nft
from bantime.outcomes import GUESS, KNOCK, RETURNED
from bantime.policy import ARMS
from bantime.state import State
from bantime.watcher import Processor

from .conftest import SALT

FIX = Path(__file__).parent / "fixtures"
FLAG = "bantime_ssh_offender_policy"
KILL = "bantime_kill_switch"
DAY = 86400.0
T0 = 1_800_000_000.0
IDENT_RE = re.compile(r"^ip:[0-9a-f]{32}$")

# attackers (documentation ranges) and the arm the fake Flagsmith assigns each one
ATTACKERS = {
    "203.0.113.10": "control",    # ban_10m: comes back after 1 h  -> no `returned`
    "203.0.113.20": "ban_24h",    # comes back after 24 h + 1 min  -> exactly one `returned`
    "203.0.113.30": "tarpit",     # stays and guesses
    "198.51.100.200": "ban_24h",  # never comes back
}
TRUSTED_IP = "198.51.100.5"       # inside the owner's trusted 198.51.100.0/28
ARM_VALUES = {"control": ARMS["ban_10m"], "ban_24h": ARMS["ban_24h"], "tarpit": ARMS["tarpit"]}
RAW_MARKERS = ("203.0.113.", "198.51.100.")


# ---------------------------------------------------------------- fake Flagsmith events endpoint
class FakeEventsServer:
    """Stands in for Flagsmith's POST /api/v1/events.

    `script` is a list of behaviours consumed one per request (then "ok"):
      "ok"        store the batch, answer 202
      "slow"      store the batch, then answer only after `slow_seconds` (client read-times out)
      503 etc.    do not store, answer that status
    `stored` holds what Flagsmith would have stored; `requests` every request received."""

    def __init__(self, slow_seconds: float = 0.6):
        self.script: list = []
        self.slow_seconds = slow_seconds
        self.requests: list[dict] = []
        self.stored: list[dict] = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                with outer.lock:
                    behaviour = outer.script.pop(0) if outer.script else "ok"
                    outer.requests.append({"path": self.path, "headers": dict(self.headers),
                                           "raw": body.decode("utf-8"), "behaviour": behaviour})
                    if behaviour in ("ok", "slow") and self.path == "/api/v1/events":
                        outer.stored.extend(json.loads(body)["events"])
                if behaviour == "slow":
                    time.sleep(outer.slow_seconds)
                status = behaviour if isinstance(behaviour, int) else 202
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")
                except OSError:
                    pass  # the client gave up (read timeout)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}/api/"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def events_server(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    srv = FakeEventsServer()
    yield srv
    srv.close()


# ---------------------------------------------------------------- fake Flagsmith SDK client
class FakeSdk:
    """Stands in for flagsmith.Flagsmith in local-evaluation mode. Assigns each identity the arm
    `arm_for[identity]` (as Flagsmith's experiment split would) and records every exposure."""

    arm_for: dict[str, str] = {}
    instances: list = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.request_timeout_seconds = kwargs.get("request_timeout_seconds")
        self._local_evaluation = object()   # environment document loaded
        self.exposures: list[tuple[str, str, dict]] = []
        self.closed_with = None
        FakeSdk.instances.append(self)

    def get_environment_flags(self):
        return Flags(flags={KILL: Flag(enabled=False, value=None, feature_id=2, feature_name=KILL)})

    def get_experiment_flag(self, name, identifier, traits=None):
        self.exposures.append((name, identifier, dict(traits or {})))
        arm = FakeSdk.arm_for[identifier]
        return Flag(enabled=True, value=json.dumps(ARM_VALUES[arm]), feature_id=1, feature_name=name,
                    variant=arm, experiment=ExperimentMetadata(id=7, name="bantime main", in_experiment=True))

    def flush_events(self):
        pass

    def close(self, timeout_seconds=0):
        self.closed_with = timeout_seconds


@pytest.fixture
def fake_sdk(monkeypatch):
    FakeSdk.instances = []
    FakeSdk.arm_for = {}
    monkeypatch.setattr(flagsmith, "Flagsmith", FakeSdk)
    return FakeSdk


# ---------------------------------------------------------------- nft capture
class CapturingRunner:
    def __init__(self):
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(self, args, stdin=None):
        self.calls.append((list(args), stdin))
        return ""

    def scripts(self) -> str:
        return "".join(s or "" for _, s in self.calls)


def _cfg(events_base: str) -> C.Config:
    c = C.Config()
    c.trusted_networks = ["127.0.0.0/8", "198.51.100.0/28"]
    c.flagsmith.api_url = "http://flagsmith.invalid/api/v1/"
    c.flagsmith.environment_key = "ser.e2e-test-key"
    c.flagsmith.events_url = events_base
    return c


class Clock:
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        return self.t


def _no_raw_address(text: str) -> None:
    for m in RAW_MARKERS:
        assert m not in text, f"raw address fragment {m!r} leaked: {text[:200]}"


# ---------------------------------------------------------------- the pipeline
def test_ban_to_events_pipeline(events_server, fake_sdk):
    cfg = _cfg(events_server.base)
    hasher = Hasher(SALT, "ip")
    ident = {ip: hasher.identity(ip) for ip in [*ATTACKERS, TRUSTED_IP]}
    fake_sdk.arm_for = {ident[ip]: arm for ip, arm in ATTACKERS.items()}

    runner = CapturingRunner()
    nft = Nft(runner)
    state = State(":memory:")
    # the watcher's warm gateway: real SdkGateway + EventSender, flushed by hand for determinism
    gw = G.SdkGateway(cfg.flagsmith.api_url, cfg.flagsmith.environment_key, cfg.flagsmith.resolved_events_url(),
                      timeout=3.0, flush_interval=3600.0, enable_events=True)
    clock = Clock(T0 - 30)
    proc = Processor(cfg, hasher, state, gw, clock=clock)
    try:
        # a knock from the tarpit attacker before any ban: held, produces nothing
        assert proc.knock("203.0.113.30", 40000) == []
        assert proc.counters.knocks_unexposed == 1

        # ---- bans arrive the way the watcher's hook socket handles them
        clock.t = T0
        decisions = {}
        for ip in [*ATTACKERS, TRUSTED_IP]:
            runner.calls.clear()
            decisions[ip] = hook.handle_ban(cfg, ip, hasher=hasher, nft=nft, state=state,
                                            gateway_factory=lambda: gw, now=T0, close_gateway=False)
            script = runner.scripts()
            assert len(runner.calls) == 1 and runner.calls[0][0] == ["-f", "-"]
            if ip == TRUSTED_IP:
                assert "timeout" not in script   # released from both sets, never added
                continue
            arm = ATTACKERS[ip]
            want = {"control": f"add element inet bantime ban4 {{ {ip} timeout 600000ms }}",
                    "ban_24h": f"add element inet bantime ban4 {{ {ip} timeout 86400000ms }}",
                    "tarpit": f"add element inet bantime tarpit4 {{ {ip} timeout 86400000ms }}"}[arm]
            assert want in script
            # the add-with-timeout is the last line: any earlier membership was cleared first
            assert script.strip().splitlines()[-1] == want
            assert script.count("timeout") == 1

        for ip, arm in ATTACKERS.items():
            d = decisions[ip]
            assert d.enrolled and d.policy.variant == arm and d.policy.source == "flagsmith"
            assert d.identity == ident[ip] and IDENT_RE.match(d.identity)
            _no_raw_address(hook.summary_json(d))
        t = decisions[TRUSTED_IP]
        assert t.policy.mode == "allow" and t.policy.source == "trusted" and not t.enrolled

        # one exposure per attacker; the trusted address never reached Flagsmith
        sdk = gw.client
        assert [e[1] for e in sdk.exposures] == [ident[ip] for ip in ATTACKERS]
        assert ident[TRUSTED_IP] not in fake_sdk.arm_for
        for _, identifier, traits in sdk.exposures:
            assert IDENT_RE.match(identifier)
            _no_raw_address(json.dumps(traits))
        assert state.get(ident[TRUSTED_IP]) is None
        assert {e.identity: e.variant for e in state.all()} == {ident[ip]: arm for ip, arm in ATTACKERS.items()}

        # the held pre-ban knock is replayed but predates the exposure: still nothing
        assert proc.sync_exposures() == 1
        assert proc.counters.sent == {KNOCK: 0, GUESS: 0, RETURNED: 0}

        # ---- attempts after the bans
        clock.t = T0 + 10
        assert proc.guess("203.0.113.30", count=3) == [GUESS] * 3
        assert proc.knock("203.0.113.30", 40001) == [KNOCK]
        assert proc.knock("203.0.113.30", 40001) == []        # SYN retransmit, same port: counted once
        assert proc.knock(TRUSTED_IP, 50000) == [] and proc.guess(TRUSTED_IP) == []
        assert proc.counters.knocks_trusted == 1

        clock.t = T0 + 3600                                    # control returns before 24 h
        assert proc.knock("203.0.113.10", 41000) == [KNOCK]

        clock.t = T0 + DAY + 60                                # ban_24h returns after 24 h
        assert proc.knock("203.0.113.20", 42000) == [KNOCK, RETURNED]
        clock.t = T0 + DAY + 600
        assert proc.knock("203.0.113.20", 42001) == [KNOCK]   # `returned` is sent once
        assert proc.counters.sent == {KNOCK: 4, GUESS: 3, RETURNED: 1}

        per_arm = state.per_arm()
        assert per_arm["control"] == {"identities": 1, "knocks": 1, "guesses": 0, "returned": 0}
        assert per_arm["ban_24h"] == {"identities": 2, "knocks": 2, "guesses": 0, "returned": 1}
        assert per_arm["tarpit"] == {"identities": 1, "knocks": 1, "guesses": 3, "returned": 0}

        # ---- delivery to the fake Flagsmith
        gw.flush()
        assert gw.sender.stats.delivered == 8 and gw.sender.stats.by_event == {KNOCK: 4, GUESS: 3, RETURNED: 1}
    finally:
        gw.close()
        state.close()

    assert sdk.closed_with is not None
    reqs = events_server.requests
    assert len(reqs) == 1 and reqs[0]["path"] == "/api/v1/events"
    assert reqs[0]["headers"].get("X-Environment-Key") == "ser.e2e-test-key"
    for r in reqs:
        _no_raw_address(r["raw"])
    events = events_server.stored
    assert len(events) == 8
    assert all(IDENT_RE.match(e["identifier"]) for e in events)
    ids = [e["metadata"]["bantime_event_id"] for e in events]
    assert len(set(ids)) == len(ids) and all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids)
    returned = [e for e in events if e["event"] == RETURNED]
    assert [e["identifier"] for e in returned] == [ident["203.0.113.20"]]
    by_ident = {}
    for e in events:
        by_ident.setdefault(e["identifier"], []).append(e["event"])
    assert sorted(by_ident[ident["203.0.113.10"]]) == [KNOCK]
    assert sorted(by_ident[ident["203.0.113.30"]]) == [GUESS, GUESS, GUESS, KNOCK]
    assert ident["198.51.100.200"] not in by_ident and ident[TRUSTED_IP] not in by_ident


def test_in_process_hook_builds_and_closes_its_own_gateway(events_server, fake_sdk):
    """No watcher running: the hook builds an SDK gateway from config, applies the ban, and closes
    the gateway before exiting so the exposure is delivered."""
    cfg = _cfg(events_server.base)
    hasher = Hasher(SALT, "ip")
    ip = "203.0.113.77"
    fake_sdk.arm_for = {hasher.identity(ip): "tarpit"}
    runner = CapturingRunner()
    state = State(":memory:")
    try:
        d = hook.handle_ban(cfg, ip, hasher=hasher, nft=Nft(runner), state=state,
                            gateway_factory=lambda: G.from_config(cfg), now=T0)
        assert d.enrolled and d.policy.mode == "tarpit" and d.policy.variant == "tarpit"
        assert f"add element inet bantime tarpit4 {{ {ip} timeout 86400000ms }}" in runner.scripts()
        assert len(fake_sdk.instances) == 1
        client = fake_sdk.instances[0]
        assert client.kwargs["enable_local_evaluation"] is True
        assert client.kwargs["event_processor_config"].events_api_url == events_server.base
        assert client.closed_with is not None           # closed, so the exposure was flushed
        assert state.get(d.identity).first_exposed == T0
    finally:
        state.close()
    assert events_server.requests == []                 # no custom events from a ban alone


def test_timed_out_batch_is_never_resent(events_server):
    """At-most-once: a read timeout drops the batch (it may be stored); 503 puts it back."""
    s = EventSender(events_server.base, "ser.e2e-test-key", timeout=0.2, start=False)
    who = [Hasher(SALT, "ip").identity(f"203.0.113.{i}") for i in (1, 2, 3)]

    events_server.script = ["slow"]
    for w in who:
        s.track(KNOCK, w)
    s.flush()
    assert s.stats.dropped_uncertain == 3 and s.stats.delivered == 0 and s.stats.retried_batches == 0
    s.flush()                                              # nothing left to send
    assert len(events_server.requests) == 1

    events_server.script = [503]
    s.track(GUESS, who[0])
    s.track(RETURNED, who[1])
    s.flush()
    assert s.stats.retried_batches == 1 and s.stats.delivered == 0
    s.flush()                                              # the next tick re-sends the same batch
    assert s.stats.delivered == 2 and s.stats.by_event == {GUESS: 1, RETURNED: 1}
    s.close(timeout=1)

    reqs = events_server.requests
    assert [r["behaviour"] for r in reqs] == ["slow", 503, "ok"]
    # the retried batch carries the same ids: a duplicate would be detectable
    assert json.loads(reqs[1]["raw"]) == json.loads(reqs[2]["raw"])
    stored = events_server.stored
    ids = [e["metadata"]["bantime_event_id"] for e in stored]
    assert len(stored) == 5 and len(set(ids)) == 5        # the slow batch stored once, never doubled
    assert all(IDENT_RE.match(e["identifier"]) for e in stored)
    for r in reqs:
        _no_raw_address(r["raw"])


# ---------------------------------------------------------------- results and report
class StubAdmin:
    """The four Admin reads results.fetch makes, answered from the recorded-shape fixture."""

    def __init__(self, fixture: dict):
        self.f = fixture
        self.calls: list[tuple] = []

    def find_feature(self, project_id, name):
        self.calls.append(("find_feature", name))
        return {"id": 11, "name": name} if name == FLAG else None

    def latest_experiment(self, env_key, fid):
        self.calls.append(("latest_experiment", fid))
        return {"id": self.f["experiment"]["id"], "feature": {"id": fid}, "status": self.f["experiment"]["status"]}

    def experiment(self, env_key, eid):
        self.calls.append(("experiment", eid))
        return self.f["experiment"]

    def computed(self, env_key, eid, what):
        self.calls.append(("computed", what))
        return self.f[what]


def _report(fixture: dict, hosts: list[dict]) -> tuple[dict, str]:
    shaped = results.fetch(StubAdmin(fixture), "env", 1)
    return shaped, report.markdown(shaped, "lab simulation", "", hosts, block="results-lab")


def test_results_and_report_copy_flagsmith_numbers():
    fixture = json.loads((FIX / "flagsmith_main.json").read_text())
    host = {"flag": FLAG, "reachable": True, "name": "host 1",
            "per_arm_local": {"control": {"identities": 60, "knocks": 600, "guesses": 120, "returned": 29}},
            "event_delivery": {"by_event": {"knock": 600, "guess": 120, "returned": 29}}}
    shaped, md = _report(fixture, [host])
    assert list(shaped["experiments"]) == ["main"]
    exp = shaped["experiments"]["main"]
    assert exp["metrics"][0]["name"] == "bantime_returned" and exp["metrics"][0]["role"] == "primary"

    # arm table: Flagsmith's n and sum, shown as sum/n
    assert "50.0% (30/60)" in md and "34.5% (20/58)" in md and "20.0% (11/55)" in md
    # inference copied verbatim; arms without inference say so instead of a home-made number
    assert "-60.0%" in md and "-80.0% to -30.0%" in md and "99.0%" in md
    assert re.search(r"bantime_returned \(primary\) \| ban_24h \| Flagsmith returned null\.", md)
    tarpit = exp["metrics"][0]["inference"]["tarpit"]
    assert (tarpit["lift"], tarpit["ci_low"], tarpit["ci_high"], tarpit["chance_to_win"]) == (-0.6, -0.8, -0.3, 0.99)
    # reconciliation is subtraction against the host's counts
    rec = {r["arm"]: r for r in exp["reconciliation"] if r["metric"] == "bantime_returned"}
    assert rec["control"]["host_sent"] == 29 and rec["control"]["diff"] == 1 and rec["control"]["within_tolerance"]

    # Change the raw sums but not Flagsmith's inference: lift, interval and chance to win must not
    # move, which shows nothing is recomputed from the sums.
    changed = copy.deepcopy(fixture)
    changed["results"]["payload"]["metrics"][0]["variants"]["tarpit"]["sum"] = 54.0
    changed["results"]["payload"]["metrics"][0]["variants"]["ban_24h"]["sum"] = 1.0
    shaped2, md2 = _report(changed, [host])
    t2 = shaped2["experiments"]["main"]["metrics"][0]["inference"]["tarpit"]
    assert t2 == tarpit
    assert shaped2["experiments"]["main"]["metrics"][0]["inference"]["ban_24h"] is None
    assert "98.2% (54/55)" in md2 and "-60.0%" in md2 and "99.0%" in md2
    assert re.search(r"bantime_returned \(primary\) \| ban_24h \| Flagsmith returned null\.", md2)
