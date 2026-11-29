"""The watcher's threads with fakes: NFLOG source, kill-switch poll, status file, hook socket."""
import errno
import json
import socket
import threading
import time

import pytest

from bantime import nflog
from bantime.state import State
from bantime.watcher import Agent, Processor

from .conftest import FakeGateway


class RecordingNft:
    def __init__(self):
        self.reverted = []
        self.applied = []

    def revert_to_default(self, seconds):
        self.reverted.append(seconds)
        return 3

    def counts(self):
        return {"ban4": 1, "ban6": 0, "tarpit4": 0, "tarpit6": 0}

    def apply(self, ip, mode, seconds):
        self.applied.append((ip, mode, seconds))

    def release(self, ip):
        pass


def make_agent(cfg, hasher, tmp_path, gw=None, nft=None):
    cfg.watcher.status_file = str(tmp_path / "agent.json")
    cfg.watcher.hook_socket = str(tmp_path / "hook.sock")
    p = Processor(cfg, hasher, State(":memory:"), gw or FakeGateway())
    return Agent(cfg, p, nft=nft)


class ScriptedReader:
    def __init__(self, agent, script):
        self.agent, self.script = agent, list(script)

    def read(self):
        if not self.script:
            self.agent.stop.set()
            return []
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def test_nflog_thread_queues_ssh_knocks_and_survives_buffer_overrun(cfg, hasher, tmp_path, monkeypatch):
    agent = make_agent(cfg, hasher, tmp_path)
    script = [[nflog.Packet("198.51.100.7", 40000, 22), nflog.Packet("198.51.100.8", 1, 2222)],
              OSError(errno.ENOBUFS, "No buffer space available"),
              [nflog.Packet("198.51.100.9", 40001, 22)]]
    monkeypatch.setattr(nflog, "NflogReader", lambda group: ScriptedReader(agent, script))
    agent._nflog_thread()
    got = [agent.q.get_nowait()[:3] for _ in range(agent.q.qsize())]
    assert got == [("knock", "198.51.100.7", 40000), ("knock", "198.51.100.9", 40001)]
    assert agent.knock_source == "nflog group 7"


def test_nflog_read_failure_is_reported_in_status(cfg, hasher, tmp_path, monkeypatch):
    # before the fix the thread died with the exception and the status still said "nflog group 7",
    # so doctor reported a healthy recorder that no longer saw any attempt
    agent = make_agent(cfg, hasher, tmp_path)
    monkeypatch.setattr(nflog, "NflogReader",
                        lambda group: ScriptedReader(agent, [OSError(errno.EBADF, "Bad file descriptor")]))
    agent._nflog_thread()
    assert agent.knock_source.startswith("FAILED: OSError")
    agent.write_status()
    assert json.loads((tmp_path / "agent.json").read_text())["knock_source"].startswith("FAILED")


def test_nflog_open_failure_is_reported(cfg, hasher, tmp_path, monkeypatch):
    agent = make_agent(cfg, hasher, tmp_path)

    def refuse(group):
        raise PermissionError("needs CAP_NET_ADMIN")
    monkeypatch.setattr(nflog, "NflogReader", refuse)
    agent._nflog_thread()
    assert agent.knock_source == "FAILED: PermissionError: needs CAP_NET_ADMIN"


class SwitchGateway(FakeGateway):
    def __init__(self, states):
        super().__init__()
        self.states = list(states)

    def environment_flag_enabled(self, flag):
        s = self.states.pop(0)
        if isinstance(s, Exception):
            raise s
        return s


def run_killswitch(agent, polls):
    seen = []

    def wait(_):
        seen.append(agent.p.killed)
        if len(seen) >= polls:
            agent.stop.set()
    agent.stop.wait = wait
    agent._killswitch_loop()
    return seen


def test_kill_switch_transitions(cfg, hasher, tmp_path):
    nft = RecordingNft()
    gw = SwitchGateway([False, True, True, RuntimeError("Flagsmith down"), False])
    agent = make_agent(cfg, hasher, tmp_path, gw=gw, nft=nft)
    seen = run_killswitch(agent, 5)
    assert seen == [False, True, True, True, False]   # an error keeps the last known state
    assert nft.reverted == [600.0]                      # reverted once, on the off->on edge
    assert agent.killswitch_error is None and agent.killswitch_checked is not None


def test_kill_switch_error_is_recorded(cfg, hasher, tmp_path):
    agent = make_agent(cfg, hasher, tmp_path, gw=SwitchGateway([RuntimeError("timeout")]))
    run_killswitch(agent, 1)
    assert agent.killswitch_error == "RuntimeError: timeout" and agent.p.killed is False


def test_status_file_has_counters_and_no_addresses(cfg, hasher, tmp_path):
    agent = make_agent(cfg, hasher, tmp_path, nft=RecordingNft())
    ip = "198.51.100.77"
    ident = agent.p._identity(ip)
    agent.p.state.record_exposure(ident, net_identity="net24:x", variant="tarpit", policy_json="{}",
                                  first_exposed=time.time(), now=time.time())
    agent.p.knock(ip, 40000)
    agent.p.knock("203.0.113.66", 40001)       # unexposed: held, counted
    agent.p.guess(ip)
    agent.write_status()
    raw = (tmp_path / "agent.json").read_text()
    st = json.loads(raw)
    assert st["source"] == "host" and st["counters"]["knocks_seen"] == 2
    assert st["counters"]["events_sent"] == {"knock": 1, "guess": 1, "returned": 0}
    assert st["per_arm_local"]["tarpit"]["identities"] == 1 and st["nft"]["ban4"] == 1
    assert st["killswitch"] == {"on": False, "checked_at_age": None, "error": None, "stale_seconds": None}
    for a in (ip, "203.0.113.66", "198.51.100", "203.0.113"):
        assert a not in raw
    assert not (tmp_path / "agent.tmp").exists()


def test_stats_endpoint_serves_status(cfg, hasher, tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    agent = make_agent(cfg, hasher, tmp_path)
    cfg.watcher.stats_bind = f"127.0.0.1:{port}"
    threading.Thread(target=agent._serve_stats, daemon=True).start()
    import urllib.error
    import urllib.request
    for _ in range(50):
        try:
            body = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/stats", timeout=2).read())
            break
        except OSError:
            time.sleep(0.05)
    assert body["source"] == "host" and "counters" in body
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(f"http://127.0.0.1:{port}/other", timeout=2)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="the hook socket is a Unix socket (Linux host)")
def test_hook_socket_request_and_response(cfg, hasher, tmp_path):
    from bantime import hook

    nft = RecordingNft()
    agent = make_agent(cfg, hasher, tmp_path, nft=nft)
    threading.Thread(target=agent._hook_server, daemon=True).start()
    path = cfg.watcher.hook_socket
    for _ in range(50):
        reply = hook.via_agent(path, "198.51.100.7", timeout=2)
        if reply is not None:
            break
        time.sleep(0.05)
    assert reply["ok"] and reply["enrolled"] and reply["identity"].startswith("ip:")
    assert "198.51.100.7" not in json.dumps(reply)
    assert nft.applied == [("198.51.100.7", "ban", 86400.0)]
    assert agent.p.state.get(reply["identity"]) is not None
    # a bad request gets an error reply, so the hook falls back to deciding in-process
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        s.connect(path)
        s.sendall(b"not json\n")
        assert json.loads(s.makefile().readline())["ok"] is False
