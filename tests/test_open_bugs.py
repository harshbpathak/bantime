"""Regression tests for the bugs listed under "Known bugs and gaps": kill-switch suppression,
the hook socket's read timeout and file mode, stale kill-switch state in local mode, and the
tarpit listening while the nft table is gone."""
import asyncio
import json
import os
import socket
import stat
import threading
import time

import flagsmith
import pytest

from bantime import gateway as G
from bantime import tarpit as T
from bantime.state import State
from bantime.watcher import Agent, HookHandler, Processor

from .conftest import FakeGateway

DAY = 86400.0


# ---------------------------------------------------------------- 1. kill switch suppression
def _processor(cfg, hasher):
    st = State(":memory:")
    gw = FakeGateway()
    return Processor(cfg, hasher, st, gw, clock=lambda: 0.0), st, gw


def _expose(p, st, ip, at):
    ident = p._identity(ip)
    st.record_exposure(ident, net_identity="n", variant="tarpit", policy_json="{}", first_exposed=at, now=at)
    return ident


def test_return_during_kill_switch_is_still_sent_after_it_goes_off(cfg, hasher):
    p, st, gw = _processor(cfg, hasher)
    ident = _expose(p, st, "198.51.100.7", at=100.0)
    p.killed = True
    assert p.knock("198.51.100.7", 1, at=100.0 + DAY) == []
    assert gw.tracked == [] and p.counters.suppressed_killswitch == 2   # knock + returned
    assert st.get(ident).returned_at is None                            # not marked while suppressed
    p.killed = False
    assert p.knock("198.51.100.7", 2, at=100.0 + DAY + 60) == ["knock", "returned"]
    assert st.get(ident).returned_at == 100.0 + DAY + 60
    assert [e for e, _ in gw.tracked] == ["knock", "returned"]


def test_suppressed_attempts_stay_out_of_local_per_arm_counts(cfg, hasher):
    p, st, gw = _processor(cfg, hasher)
    _expose(p, st, "198.51.100.7", at=100.0)
    p.killed = True
    p.knock("198.51.100.7", 1, at=200.0)
    p.guess("198.51.100.7", count=2, at=200.0)
    assert st.per_arm()["tarpit"] == {"identities": 1, "knocks": 0, "guesses": 0, "returned": 0}
    p.killed = False
    p.knock("198.51.100.7", 2, at=300.0)
    p.guess("198.51.100.7", at=300.0)
    assert st.per_arm()["tarpit"] == {"identities": 1, "knocks": 1, "guesses": 1, "returned": 0}


# ---------------------------------------------------------------- 2. hook socket
class _FakeServer:
    def __init__(self, agent):
        self.agent = agent


class _QuickHandler(HookHandler):
    timeout = 0.2


def _serve_one(agent, conn):
    t = threading.Thread(target=_QuickHandler, args=(conn, "peer", _FakeServer(agent)), daemon=True)
    t.start()
    return t


def _agent(cfg, hasher, tmp_path, gw=None):
    cfg.watcher.status_file = str(tmp_path / "agent.json")
    cfg.watcher.hook_socket = str(tmp_path / "hook.sock")
    return Agent(cfg, Processor(cfg, hasher, State(":memory:"), gw or FakeGateway()))


def test_hook_handler_drops_a_silent_client_after_its_timeout(cfg, hasher, tmp_path):
    agent = _agent(cfg, hasher, tmp_path)
    server_end, client_end = socket.socketpair()
    try:
        start = time.monotonic()
        t = _serve_one(agent, server_end)
        t.join(3)
        assert not t.is_alive() and time.monotonic() - start < 2   # before the fix: blocked for ever
        server_end.close()                                        # what the server does after handle()
        client_end.settimeout(2)
        assert client_end.recv(64) == b""                         # closed with no reply
    finally:
        server_end.close()
        client_end.close()


def test_hook_handler_still_answers_a_prompt_request(cfg, hasher, tmp_path):
    agent = _agent(cfg, hasher, tmp_path)
    server_end, client_end = socket.socketpair()
    try:
        client_end.sendall(b"not json\n")
        t = _serve_one(agent, server_end)
        t.join(3)
        client_end.settimeout(2)
        assert json.loads(client_end.makefile("rb").readline())["ok"] is False
    finally:
        server_end.close()
        client_end.close()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or not hasattr(os, "umask"),
                    reason="the hook socket is a Unix socket (Linux host)")
def test_hook_socket_is_created_0600_and_umask_restored(cfg, hasher, tmp_path):
    agent = _agent(cfg, hasher, tmp_path)
    before = os.umask(0o022)
    try:
        srv = agent._bind_hook_socket()
        try:
            assert stat.S_IMODE(os.stat(cfg.watcher.hook_socket).st_mode) == 0o600
            assert os.umask(0o022) == 0o022                        # put back after bind
        finally:
            srv.server_close()
    finally:
        os.umask(before)


# ---------------------------------------------------------------- 3. stale kill switch
class _DocGateway(FakeGateway):
    def __init__(self, refreshed_at):
        super().__init__()
        self.document_refreshed_at = refreshed_at


def _poll_once(agent):
    agent.stop.wait = lambda _s: agent.stop.set()
    agent._killswitch_loop()


def test_kill_switch_reports_a_stale_environment_document(cfg, hasher, tmp_path):
    cfg.flagsmith.environment_refresh = 10.0
    agent = _agent(cfg, hasher, tmp_path, gw=_DocGateway(time.time() - 1000))
    _poll_once(agent)
    assert "not refreshed for" in agent.killswitch_error and agent.killswitch_stale_seconds >= 999
    ks = agent.status()["killswitch"]
    assert ks["stale_seconds"] >= 999 and "stale" in ks["error"]


def test_kill_switch_with_a_fresh_document_has_no_error(cfg, hasher, tmp_path):
    cfg.flagsmith.environment_refresh = 10.0
    agent = _agent(cfg, hasher, tmp_path, gw=_DocGateway(time.time() - 5))
    _poll_once(agent)
    assert agent.killswitch_error is None and agent.status()["killswitch"]["stale_seconds"] is None


class _RefreshingClient:
    """Stands in for flagsmith.Flagsmith: update_environment() swaps the document, or fails."""

    def __init__(self, **kwargs):
        self.request_timeout_seconds = kwargs.get("request_timeout_seconds")
        self._local_evaluation = object()
        self.fail = False

    def update_environment(self):
        if not self.fail:            # the SDK logs a failed fetch and keeps the old document
            self._local_evaluation = object()


def test_gateway_records_each_successful_document_refresh(monkeypatch):
    monkeypatch.setattr(flagsmith, "Flagsmith", _RefreshingClient)
    gw = G.SdkGateway("http://fs.example/api/v1", "ser.abc", "http://fs.example/api/", enable_events=False)
    assert gw.document_refreshed_at is not None
    gw.document_refreshed_at = 1.0
    gw.client.fail = True
    gw.client.update_environment()          # the SDK's polling thread calls it by attribute
    assert gw.document_refreshed_at == 1.0
    gw.client.fail = False
    gw.client.update_environment()
    assert gw.document_refreshed_at > 1.0


def test_gateway_remote_mode_has_no_document_time(monkeypatch):
    monkeypatch.setattr(flagsmith, "Flagsmith", _RefreshingClient)
    gw = G.SdkGateway("http://fs.example/api/v1", "env-key", "http://fs.example/api/", enable_events=False)
    assert gw.document_refreshed_at is None


# ---------------------------------------------------------------- 4. tarpit table guard
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _can_connect(port) -> bool:
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 5)
    except (OSError, asyncio.TimeoutError):
        return False
    w.close()
    return True


async def _guard_scenario():
    table = {"present": True}
    port = _free_port()
    t = T.Tarpit(bind="127.0.0.1", port=port, delay=0.05, guard=lambda: table["present"], guard_interval=0.05)
    run = asyncio.create_task(t.serve_forever())
    await asyncio.sleep(0.2)
    seen = {"up": t.listening}
    held = await asyncio.open_connection("127.0.0.1", port)
    seen["connect_up"] = await _can_connect(port)
    table["present"] = False
    await asyncio.sleep(0.3)
    seen["down"] = t.listening
    seen["snapshot_down"] = t.snapshot()["listening"]
    seen["connect_down"] = await _can_connect(port)
    seen["held_still_fed"] = bool(await asyncio.wait_for(held[0].read(64), 2))
    table["present"] = True
    await asyncio.sleep(0.3)
    seen["back"] = t.listening
    seen["connect_back"] = await _can_connect(port)
    held[1].close()
    await t.stop()
    await asyncio.wait_for(run, 2)
    return seen


def test_tarpit_stops_listening_while_the_table_is_gone():
    seen = asyncio.run(_guard_scenario())
    assert seen["up"] and seen["connect_up"]
    assert seen["down"] is False and seen["snapshot_down"] is False and seen["connect_down"] is False
    assert seen["held_still_fed"]                     # existing connections are left alone
    assert seen["back"] and seen["connect_back"]


async def _guard_raises():
    def broken():
        raise FileNotFoundError("nft")
    t = T.Tarpit(bind="127.0.0.1", port=_free_port(), guard=broken)
    await t.start()
    present = await t.check_guard()
    listening = t.listening
    if t._server:
        t._server.close()
    return present, listening


def test_tarpit_guard_that_fails_counts_as_table_absent():
    assert asyncio.run(_guard_raises()) == (False, False)


def test_table_guard_only_for_non_loopback_binds():
    assert T.table_guard("127.0.0.1") is None and T.table_guard("::1") is None
    assert callable(T.table_guard("0.0.0.0"))
