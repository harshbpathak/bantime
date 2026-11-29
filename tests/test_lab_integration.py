"""Integration test against the running docker lab and its Flagsmith.

    uv run python lab/run.py up            # servers + fresh experiments
    BANTIME_LAB=1 uv run pytest -m lab     # this file

It drives real sshd, fail2ban and nftables inside the lab containers, with the hook asking the
real Flagsmith. LAB SIMULATION: compressed time, scripted traffic.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

pytestmark = [pytest.mark.lab, pytest.mark.skipif(not os.environ.get("BANTIME_LAB"), reason="set BANTIME_LAB=1 with the lab up")]

LAB = Path(__file__).resolve().parents[1] / "lab"


def dc(*args, timeout=90):
    return subprocess.run(["docker", "compose", "-p", "bantime", "-f", str(LAB / "docker-compose.yml"), *args],
                          capture_output=True, text=True, timeout=timeout)


def ex(service, *cmd, timeout=90):
    return dc("exec", "-T", service, *cmd, timeout=timeout)


def stats(service):
    r = ex(service, "curl", "-s", "--max-time", "3", "http://127.0.0.1:9922/stats")
    return json.loads(r.stdout)


def nft_set(service, name):
    r = ex(service, "nft", "-j", "list", "set", "inet", "bantime", name)
    data = json.loads(r.stdout)
    out = {}
    for item in data["nftables"]:
        for el in (item.get("set") or {}).get("elem", []) or []:
            e = el["elem"] if isinstance(el, dict) and "elem" in el else {"val": el}
            out[e["val"]] = e.get("expires")
    return out


def test_doctor_passes_on_every_lab_host():
    for s in ("edge-1", "edge-2", "edge-aa", "edge-net"):
        r = ex(s, "bantime", "doctor")
        assert r.returncode == 0, s + "\n" + r.stdout + r.stderr


def test_real_fail2ban_trip_enrols_and_applies_policy():
    """Five wrong passwords from a fresh address trip the real jail; the real hook asks Flagsmith."""
    src = "172.29.251.10"   # build_pool("172.29.251.0/24x1:1") puts the only address at .10
    dc("run", "--rm", "--no-deps", "-T", "scanners", "--behaviour", "scanner", "--pool", "172.29.251.0/24x1:1",
       "--targets", "172.29.0.11", "--spread", "0", "--guesses", "6", "--duration", "40", timeout=180)
    time.sleep(3)
    ban, tarpit = nft_set("edge-1", "ban4"), nft_set("edge-1", "tarpit4")
    assert src in ban or src in tarpit, (ban, tarpit)
    log = ex("edge-1", "sh", "-c", f"grep -c 'Ban {src}' /var/log/fail2ban.log || true").stdout.strip()
    assert int(log or 0) >= 1
    st = stats("edge-1")
    assert sum(v["identities"] for v in st["per_arm_local"].values()) >= 1
    assert src not in json.dumps(st)  # the status endpoint never shows addresses


def test_flagsmith_unreachable_gives_stock_ban_without_enrolment():
    r = ex("edge-2", "bantime", "hook", "ban", "172.29.252.9", "--flagsmith-url", "http://10.255.255.1:9/api/v1/", timeout=180)
    d = json.loads(r.stdout.strip().splitlines()[-1])
    assert d["source"] == "fallback" and d["mode"] == "ban" and d["seconds"] == 600 and d["enrolled"] is False
    assert "172.29.252.9" in nft_set("edge-2", "ban4")


def test_trusted_operator_never_banned():
    for s in ("edge-1", "edge-2", "edge-aa", "edge-net"):
        assert "172.29.0.50" not in nft_set(s, "ban4") and "172.29.0.50" not in nft_set(s, "tarpit4")
        r = ex(s, "bantime", "hook", "ban", "172.29.0.50")
        assert json.loads(r.stdout.strip().splitlines()[-1])["source"] == "trusted"


def test_tarpit_holds_and_caps():
    probe = r"""
import json, socket, time, tomllib
cfg = tomllib.load(open('/etc/bantime/bantime.toml', 'rb'))
cap = cfg['tarpit']['max_per_source']; port = cfg['tarpit']['port']
socks = [socket.create_connection(('127.0.0.1', port), timeout=2) for _ in range(cap + 4)]
time.sleep(0.5)
cut = 0
for s in socks:
    s.setblocking(False)
    try:
        cut += s.recv(1) == b''
    except BlockingIOError:
        pass
print(json.dumps({'held': len(socks) - cut, 'cut': cut, 'cap': cap}))
"""
    r = ex("edge-1", "/opt/bantime/bin/python", "-c", probe)
    res = json.loads(r.stdout.strip().splitlines()[-1])
    assert res["held"] == res["cap"] and res["cut"] == 4


def test_kill_switch_reverts_every_host():
    key = os.environ.get("BANTIME_ADMIN_KEY")
    if not key:
        pytest.skip("BANTIME_ADMIN_KEY not set")
    base = ["uv", "run", "bantime", "killswitch", "--project", "bantime-lab", "--environment", "Lab"]  # key comes from BANTIME_ADMIN_KEY
    # put one address in the tarpit set on edge-1 first
    ex("edge-1", "nft", "add", "element", "inet", "bantime", "tarpit4", "{ 172.29.253.3 timeout 600s }")
    subprocess.run(base + ["on"], check=True, capture_output=True, timeout=60)
    try:
        deadline = time.time() + 45
        while time.time() < deadline:
            if stats("edge-1")["killswitch"]["on"]:
                break
            time.sleep(2)
        assert stats("edge-1")["killswitch"]["on"]
        assert "172.29.253.3" not in nft_set("edge-1", "tarpit4")
        expires = nft_set("edge-1", "ban4").get("172.29.253.3")
        assert expires is not None and expires <= 600 / 360 + 2   # stock ban, lab-scaled
        r = ex("edge-1", "bantime", "hook", "ban", "172.29.253.4")
        assert json.loads(r.stdout.strip().splitlines()[-1])["source"] == "killswitch"
    finally:
        subprocess.run(base + ["off"], check=True, capture_output=True, timeout=60)
