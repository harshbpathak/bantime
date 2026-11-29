"""`bantime doctor`: every check passes on a healthy host, and each one fails on its own with exit 1."""
import contextlib
import json
import os
import time

import pytest
from flagsmith.models import Flag, Flags

from bantime import doctor
from bantime import gateway as G
from bantime.identity import write_salt

FLAG = "bantime_ssh_offender_policy"
KILL = "bantime_kill_switch"


def flag(name, value, enabled=True):
    return Flag(enabled=enabled, value=value, feature_id=1, feature_name=name)


class DoctorNft:
    exists = True

    def table_exists(self):
        return DoctorNft.exists

    def counts(self):
        return {"ban4": 2, "ban6": 0, "tarpit4": 1, "tarpit6": -1}


class FakeGw:
    def __init__(self, env):
        self.env = env
        self.closed = False
        outer = self

        class Client:
            calls = 0

            def get_environment_flags(self):
                Client.calls += 1
                if isinstance(outer.env, Exception):
                    raise outer.env
                return Flags(flags=dict(outer.env))
        self.client = Client()

    def close(self):
        self.closed = True


@pytest.fixture
def host(cfg, tmp_path, monkeypatch):
    """A host on which every doctor check passes; tests break one thing at a time."""
    cfg.path = str(tmp_path / "bantime.toml")
    cfg.privacy.salt_file = str(tmp_path / "salt")
    write_salt(cfg.privacy.salt_file)
    cfg.watcher.status_file = str(tmp_path / "agent.json")
    (tmp_path / "agent.json").write_text(json.dumps({"knock_source": "nflog group 7", "counters": {"events_sent": {}}}))
    DoctorNft.exists = True
    env = {FLAG: flag(FLAG, '{"mode":"ban","seconds":600}'), KILL: flag(KILL, None, enabled=False)}
    state = {"env": env, "run": (0, "The jail sshd has the following actions:\nbantime"), "tarpit": True,
             "which": {"nft", "fail2ban-client"}, "gw": None}
    monkeypatch.setattr(doctor, "ssh_client_ip", lambda: None)
    monkeypatch.setattr(doctor.shutil, "which", lambda n: f"/usr/sbin/{n}" if n in state["which"] else None)
    monkeypatch.setattr(doctor.nftmod, "Nft", DoctorNft)
    monkeypatch.setattr(doctor, "_run", lambda cmd: state["run"])
    monkeypatch.setattr(doctor.time, "sleep", lambda s: None)

    def connect(addr, timeout):
        if not state["tarpit"]:
            raise ConnectionRefusedError("refused")
        return contextlib.nullcontext()
    monkeypatch.setattr(doctor.socket, "create_connection", connect)

    def from_config(c, enable_events=True):
        assert enable_events is False   # doctor never sends events
        state["gw"] = FakeGw(state["env"])
        return state["gw"]
    monkeypatch.setattr(G, "from_config", from_config)
    return cfg, state, tmp_path


def run(cfg, capsys):
    rc = doctor.run(cfg)
    return rc, capsys.readouterr().out


def test_healthy_host_passes(host, capsys):
    cfg, state, _ = host
    rc, out = run(cfg, capsys)
    assert rc == 0, out
    assert "FAIL" not in out and "all checks passed" in out
    assert "banned 2, tarpitted 1" in out and "kill switch is off" in out
    assert state["gw"].closed


def test_invalid_config_fails(host, capsys):
    cfg, _, _ = host
    cfg.experiment.unit = "host"
    rc, out = run(cfg, capsys)
    assert rc == 1 and "experiment.unit" in out and "1 problem(s) found" in out


def test_missing_salt_fails(host, capsys):
    cfg, _, tmp = host
    os.remove(cfg.privacy.salt_file)
    rc, out = run(cfg, capsys)
    assert rc == 1 and "salt:" in out


def test_untrusted_ssh_client_fails_and_trusted_passes(host, capsys, monkeypatch):
    cfg, _, _ = host
    monkeypatch.setattr(doctor, "ssh_client_ip", lambda: "203.0.113.9")
    rc, out = run(cfg, capsys)
    assert rc == 1 and "NOT in the trusted list" in out
    monkeypatch.setattr(doctor, "ssh_client_ip", lambda: "10.1.2.3")
    rc, out = run(cfg, capsys)
    assert rc == 0 and "SSH client address is trusted" in out


@pytest.mark.parametrize("missing, text", [("nft", "nft not installed"), ("fail2ban-client", "fail2ban not installed")])
def test_missing_tools_fail(host, capsys, missing, text):
    cfg, state, _ = host
    state["which"].discard(missing)
    rc, out = run(cfg, capsys)
    assert rc == 1 and text in out


def test_table_not_loaded_fails(host, capsys):
    cfg, _, _ = host
    DoctorNft.exists = False
    rc, out = run(cfg, capsys)
    assert rc == 1 and "table inet bantime is not loaded" in out


@pytest.mark.parametrize("result, text", [
    ((255, "Sorry but the jail 'sshd' does not exist"), "sshd jail not running"),
    ((0, "iptables-multiport"), "does not use the bantime action"),
])
def test_fail2ban_jail_problems_fail(host, capsys, result, text):
    cfg, state, _ = host
    state["run"] = result
    rc, out = run(cfg, capsys)
    assert rc == 1 and text in out


def test_tarpit_not_listening_fails(host, capsys):
    cfg, state, _ = host
    state["tarpit"] = False
    rc, out = run(cfg, capsys)
    assert rc == 1 and "tarpit not reachable on 127.0.0.1:2222" in out


def test_watcher_missing_stale_or_blind_fails(host, capsys):
    cfg, _, tmp = host
    status = tmp / "agent.json"
    os.remove(status)
    rc, out = run(cfg, capsys)
    assert rc == 1 and "watcher not running" in out

    status.write_text(json.dumps({"knock_source": "nflog group 7"}))
    old = time.time() - 120
    os.utime(status, (old, old))
    rc, out = run(cfg, capsys)
    assert rc == 1 and "watcher status is 120s old" in out

    status.write_text(json.dumps({"knock_source": "FAILED: OSError: no netlink"}))
    rc, out = run(cfg, capsys)
    assert rc == 1 and "not being recorded" in out


def test_flagsmith_unreachable_retries_then_fails(host, capsys):
    cfg, state, _ = host
    state["env"] = ConnectionError("refused")
    rc, out = run(cfg, capsys)
    assert rc == 1 and "cannot reach Flagsmith" in out
    assert state["gw"].client.calls == 3


def test_missing_experiment_flag_is_reported_as_missing_not_unreachable(host, capsys):
    # The SDK raises FlagsmithFeatureDoesNotExistError for an unknown flag; doctor used to report
    # that as "cannot reach Flagsmith".
    cfg, state, _ = host
    del state["env"][FLAG]
    rc, out = run(cfg, capsys)
    assert rc == 1 and f"flag {FLAG!r} not found" in out and "cannot reach" not in out
    assert "kill switch is off" in out


def test_missing_kill_switch_flag_fails(host, capsys):
    cfg, state, _ = host
    del state["env"][KILL]
    rc, out = run(cfg, capsys)
    assert rc == 1 and "kill switch flag" in out and "cannot reach" not in out


def test_invalid_flag_value_fails(host, capsys):
    cfg, state, _ = host
    state["env"][FLAG] = flag(FLAG, "ten minutes")
    rc, out = run(cfg, capsys)
    assert rc == 1 and "invalid value" in out


def test_kill_switch_on_is_a_warning_not_a_failure(host, capsys):
    cfg, state, _ = host
    state["env"][KILL] = flag(KILL, None, enabled=True)
    rc, out = run(cfg, capsys)
    assert rc == 0 and "kill switch is ON" in out


def test_every_failure_is_counted(host, capsys):
    cfg, state, tmp = host
    DoctorNft.exists = False
    state["tarpit"] = False
    os.remove(tmp / "agent.json")
    rc, out = run(cfg, capsys)
    assert rc == 1 and "3 problem(s) found" in out


def test_flagsmith_client_is_closed_even_when_the_check_fails(host, capsys):
    cfg, state, _ = host
    state["env"] = ConnectionError("refused")
    rc, _out = run(cfg, capsys)
    assert rc == 1 and state["gw"].closed is True     # was skipped when the check raised


def test_tarpit_on_all_addresses_without_the_table_warns(host, capsys):
    cfg, _, _ = host
    DoctorNft.exists = False
    cfg.tarpit.bind = "0.0.0.0"
    _rc, out = run(cfg, capsys)
    assert "anyone can connect to it" in out
    DoctorNft.exists = True
    _rc, out = run(cfg, capsys)
    assert "anyone can connect to it" not in out
