"""One command for the Bantime lab. LAB SIMULATION: scripted bots, compressed time.

    uv run python lab/run.py demo            # fresh experiments, servers up, attack, report
    uv run python lab/run.py up              # fresh experiments + servers + board (no attack)
    uv run python lab/run.py attack          # run the attacker populations to completion
    uv run python lab/run.py report          # numbers from Flagsmith + host-side counts
    uv run python lab/run.py failsafe        # Flagsmith-down, trusted, tarpit-cap checks
    uv run python lab/run.py killswitch on|off
    uv run python lab/run.py ship --variant ban_24h   # complete main experiment, ship on edge-1
    uv run python lab/run.py status
    uv run python lab/run.py down            # remove every lab container and the network

Needs: Docker, a self-hosted Flagsmith with Experimentation on (default http://localhost:8000),
and an organisation API key in BANTIME_ADMIN_KEY.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import subprocess
import sys
import time
from pathlib import Path

print = functools.partial(print, flush=True)  # progress shows up when output is redirected
LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(ROOT / "src"))

from bantime import provision, results, ui  # noqa: E402
from bantime.admin import Admin  # noqa: E402
from bantime.identity import load_salt, write_salt  # noqa: E402

RUN = ROOT / ".run" / "lab"
SALT = RUN / "salt"
PROJECT = os.environ.get("BT_PROJECT", "bantime-lab")
ENVIRONMENT = os.environ.get("BT_ENVIRONMENT", "Lab")
TRUSTED = "172.29.0.0/24"
SERVERS = ["edge-1", "edge-2", "edge-aa", "edge-net"]
BOTS = ["scanners", "returners", "workers", "admin"]
LAB_NOTE = ("Scripted bots in docker on one machine; time compressed so one real hour = {h:g} s. "
            "These numbers show the pipeline works; they say nothing about real attackers.")


def sh(*args: str, check: bool = True, capture: bool = False, timeout: float | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), check=check, text=True, capture_output=capture, timeout=timeout)


def compose(*args: str, **kw) -> subprocess.CompletedProcess:
    return sh("docker", "compose", "-p", "bantime", "-f", str(LAB / "docker-compose.yml"), *args, **kw)


def admin_from_env(a) -> Admin:
    key = a.admin_key or os.environ.get("BANTIME_ADMIN_KEY")
    if not key:
        raise SystemExit(ui.error("set BANTIME_ADMIN_KEY to a Flagsmith organisation API key",
                                  "Flagsmith > Organisation settings > API keys > create (admin)"))
    return Admin(a.flagsmith, key)


def host_stats(name: str) -> dict | None:
    try:
        r = compose("exec", "-T", name, "curl", "-s", "--max-time", "5", "http://127.0.0.1:9922/stats",
                    check=False, capture=True, timeout=60)
        return json.loads(r.stdout)
    except (ValueError, subprocess.TimeoutExpired):
        return None


# ---------------------------------------------------------------- steps
def prepare(a) -> dict:
    """Fresh experiments in Flagsmith and the env files the containers read."""
    admin = admin_from_env(a)
    RUN.mkdir(parents=True, exist_ok=True)
    if not SALT.exists():
        write_salt(SALT)
    salt = SALT.read_text().strip()
    ui.heading("Flagsmith: fresh lab experiments")
    proj = admin.find_project(PROJECT)
    env = None
    if proj is not None:
        env = next((e for e in admin.environments(proj["id"]) if e["name"] == ENVIRONMENT), None)
        if env is not None:
            for flag in (provision.FLAG_MAIN, provision.FLAG_AA, provision.FLAG_NET):
                feat = admin.find_feature(proj["id"], flag)
                if feat and (done := provision.complete_active(admin, env["api_key"], feat["id"])):
                    ui.info(f"completed previous {done['name']!r} (rolled back to control)")
            kill = admin.find_feature(proj["id"], provision.FLAG_KILL)
            if kill:
                admin.set_enabled(env["api_key"], kill["id"], False)
    n = 1 + len([e for e in (admin.experiments(env["api_key"]) if proj and env else [])
                 if e["feature"]["name"] == provision.FLAG_MAIN])
    res = provision.run_setup(admin, project_name=PROJECT, environment_name=ENVIRONMENT,
                              trusted_hashes=provision.trusted_net_hashes(load_salt(SALT), [TRUSTED]),
                              start=True, run_label=f"lab run {n}", say=ui.ok)
    hosts_env = {
        "BT_FLAGSMITH_URL": "http://host.docker.internal:8000" if "localhost" in a.flagsmith or "127.0.0.1" in a.flagsmith else a.flagsmith,
        "BT_ENV_KEY": res.server_key,
        "BT_SALT": salt,
        "BT_TIME_SCALE": str(a.time_scale),
        "BT_TRUSTED": TRUSTED,
    }
    compose_env = {
        "BT_ADMIN_KEY": admin.api_key,
        "BT_TIME_SCALE": str(a.time_scale),
        "BT_ATTACK_SECONDS": str(a.attack_seconds),
        "BT_PROJECT": PROJECT,
        "BT_ENVIRONMENT": ENVIRONMENT,
    }
    (LAB / "hosts.env").write_text("".join(f"{k}={v}\n" for k, v in hosts_env.items()))
    (LAB / ".env").write_text("".join(f"{k}={v}\n" for k, v in compose_env.items()))
    (RUN / "run.json").write_text(json.dumps({"experiments": res.experiments, "time_scale": a.time_scale,
                                              "started_epoch": int(time.time())}, indent=2))
    return res.experiments


def build() -> None:
    for tag, dockerfile in (("bantime-lab-server:dev", "lab/server/Dockerfile"),
                            ("bantime-lab-attacker:dev", "lab/attacker/Dockerfile")):
        for attempt in (1, 2):
            r = sh("docker", "build", "-q", "-t", tag, "-f", str(ROOT / dockerfile), str(ROOT), capture=True, check=False)
            if r.returncode == 0:
                break
            print(r.stderr[-2000:], file=sys.stderr)
            if attempt == 2:
                raise SystemExit(ui.error(f"docker build of {tag} failed", "see the output above"))
        ui.ok(f"built {tag}")


def up(a) -> None:
    prepare(a)
    ui.heading("lab servers (sshd + fail2ban + nftables + Bantime via `bantime init`)")
    build()
    compose("up", "-d", "--force-recreate", *SERVERS, "board")
    deadline = time.time() + 400
    while time.time() < deadline:
        r = compose("ps", "--format", "json", *SERVERS, capture=True)
        rows = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
        if rows and all(x.get("Health") == "healthy" for x in rows):
            break
        bad = [x["Service"] for x in rows if x.get("State") != "running"]
        if bad:
            for b in bad:
                print(compose("logs", "--tail", "40", b, capture=True, check=False).stdout)
            raise SystemExit(ui.error(f"lab server(s) stopped: {', '.join(bad)}"))
        time.sleep(3)
    else:
        raise SystemExit(ui.error("lab servers did not become healthy in 400 s (is Flagsmith answering?)", "python lab/run.py status"))
    for s in SERVERS:
        ui.ok(f"{s} ready")
    ui.ok("board on http://localhost:8150 (lab simulation)")


def attack(a) -> None:
    hour = 3600 / a.time_scale
    ui.heading(f"attack: {a.attack_seconds:g} s of scripted bots (LAB: one real hour = {hour:g} s, "
               f"24 h return window = {86400 / a.time_scale:g} s)")
    os.environ["BT_HOST_OFFSET"] = str(a.wave * 50)  # each wave: fresh addresses in the same /24s
    compose("--profile", "attack", "up", "-d", "--force-recreate", *BOTS)
    t0 = time.time()
    while True:
        time.sleep(20)
        r = compose("ps", "--format", "json", "--status", "running", *BOTS, capture=True, check=False)
        running = [json.loads(line)["Service"] for line in r.stdout.splitlines() if line.strip()]
        st = host_stats("edge-1") or {}
        arms = st.get("per_arm_local") or {}
        ev = (st.get("counters") or {}).get("events_sent") or {}
        print(f"  t+{time.time() - t0:4.0f}s  edge-1 enrolled {sum(v['identities'] for v in arms.values()):3d} "
              f"{ {k: v['identities'] for k, v in arms.items()} }  events {ev}  bots running: {', '.join(running) or 'none'}",
              flush=True)
        if not running:
            break
        if time.time() - t0 > a.attack_seconds + 240:
            compose("--profile", "attack", "stop", *BOTS, check=False)
            break
    for b in BOTS:
        tail = compose("logs", "--no-log-prefix", "--tail", "1", b, capture=True, check=False).stdout.strip()
        ui.info(f"{b}: {tail}")
    ui.info("letting watchers flush their last events ...")
    time.sleep(12)


def collect_hosts() -> list[dict]:
    out = []
    for s in SERVERS:
        st = host_stats(s)
        if st:
            st["name"] = s
            out.append(st)
    return out


def report(a) -> None:
    admin = admin_from_env(a)
    hosts = collect_hosts()
    RUN.mkdir(parents=True, exist_ok=True)
    (RUN / "hosts.json").write_text(json.dumps(hosts, indent=2))
    note = LAB_NOTE.format(h=3600 / a.time_scale)
    cmd = [sys.executable, "-m", "bantime", "report", "--flagsmith-url", a.flagsmith, "--api-key", admin.api_key,
           "--project", PROJECT, "--environment", ENVIRONMENT, "--label", "lab simulation", "--note", note,
           "--hosts-file", str(RUN / "hosts.json"), "--out", str(RUN / "report"), "--wait", "900"]
    if not a.no_refresh:
        cmd.append("--refresh")
    if a.update_readme:
        cmd += ["--update-readme", str(ROOT / "README.md")]
    sh(*cmd, check=True)
    proj = admin.find_project(PROJECT)
    env = next(e for e in admin.environments(proj["id"]) if e["name"] == ENVIRONMENT)
    run = json.loads((RUN / "run.json").read_text())
    eid = run["experiments"]["main"]["id"]
    raw = {"results": admin.computed(env["api_key"], eid, "results"),
           "exposures": admin.computed(env["api_key"], eid, "exposures")}
    (RUN / "flagsmith-main-raw.json").write_text(json.dumps(raw, indent=2))
    ui.heading(f"LAB SIMULATION: Flagsmith's results endpoint for the main experiment (id {eid}), verbatim")
    print(json.dumps(raw["results"], indent=2))


def failsafe(a) -> None:
    """Fail-safe checks against the running lab (also run by tests/test_lab_integration.py)."""
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        (ui.ok if cond else ui.fail)(msg)
        ok = ok and cond

    ui.heading("fail-safe: Flagsmith unreachable -> stock ban, nobody enrolled")
    r = compose("exec", "-T", "edge-1", "bantime", "hook", "ban", "172.29.250.9",
                "--flagsmith-url", "http://10.255.255.1:9/api/v1/", capture=True, check=False, timeout=180)
    d = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    check(d.get("source") == "fallback" and d.get("mode") == "ban" and d.get("seconds") == 600 and d.get("enrolled") is False,
          f"decision: {d.get('source')} {d.get('mode')} {d.get('seconds')}s enrolled={d.get('enrolled')}")
    r = compose("exec", "-T", "edge-1", "nft", "-j", "list", "set", "inet", "bantime", "ban4", capture=True, check=False)
    check("172.29.250.9" in r.stdout, "172.29.250.9 is in the ban set (stock ban applied with nft alone)")

    ui.heading("fail-safe: trusted network (172.29.0.50, the operator) never banned or enrolled")
    for s in SERVERS:
        r = compose("exec", "-T", s, "sh", "-c",
                    "nft list set inet bantime ban4; nft list set inet bantime tarpit4; "
                    "fail2ban-client status sshd", capture=True, check=False)
        st = host_stats(s) or {}
        trusted_knocks = (st.get("counters") or {}).get("knocks_trusted", 0)
        check("172.29.0.50" not in r.stdout,
              f"{s}: operator absent from ban/tarpit sets and fail2ban's banned list; trusted knocks ignored: {trusted_knocks}")

    ui.heading("fail-safe: tarpit cannot exhaust the host")
    r = compose("exec", "-T", "edge-1", "/opt/bantime/bin/python", "-c", TARPIT_CAP_PROBE, capture=True, check=False, timeout=60)
    print(r.stdout.strip() or r.stderr.strip())
    try:
        probe = json.loads(r.stdout.strip().splitlines()[-1])
        check(probe["held"] <= probe["per_source_cap"] and probe["cut"] > 0,
              f"one source opened {probe['opened']} connections: {probe['held']} held (cap {probe['per_source_cap']}), {probe['cut']} cut at once")
    except (ValueError, IndexError, KeyError):
        check(False, "tarpit cap probe did not run")
    if not ok:
        raise SystemExit(1)


TARPIT_CAP_PROBE = r"""
import json, socket, time, tomllib
cfg = tomllib.load(open('/etc/bantime/bantime.toml', 'rb'))
cap = cfg['tarpit']['max_per_source']; port = cfg['tarpit']['port']
socks = []
for _ in range(cap + 8):
    s = socket.create_connection(('127.0.0.1', port), timeout=2); socks.append(s)
time.sleep(0.5)
cut = 0
for s in socks:
    s.setblocking(False)
    try:
        if s.recv(1) == b'':
            cut += 1
    except BlockingIOError:
        pass
    except OSError:
        cut += 1
print(json.dumps({'opened': len(socks), 'held': len(socks) - cut, 'cut': cut, 'per_source_cap': cap}))
"""


def killswitch(a) -> None:
    sh(sys.executable, "-m", "bantime", "killswitch", a.state, "--flagsmith-url", a.flagsmith,
       "--api-key", admin_from_env(a).api_key, "--project", PROJECT, "--environment", ENVIRONMENT)


def ship(a) -> None:
    admin = admin_from_env(a)
    proj = admin.find_project(PROJECT)
    env = next(e for e in admin.environments(proj["id"]) if e["name"] == ENVIRONMENT)
    feat = admin.find_feature(proj["id"], provision.FLAG_MAIN)
    _feat, opts = admin.ensure_mv_flag(proj["id"], provision.FLAG_MAIN, provision.CONTROL_JSON, {})
    active = admin.active_experiment(env["api_key"], feat["id"])
    if active:
        body = {"rollout_decision": "control"} if a.variant == "control" else \
            {"rollout_decision": "variant", "rollout_variant": opts[a.variant]}
        done = admin.transition(env["api_key"], active["id"], "complete", body)
        ui.ok(f"the person's decision: completed {done['name']!r}, rolled out {a.variant} on {provision.FLAG_MAIN}")
        time.sleep(3)
    else:
        ui.info("no running experiment on the main flag; shipping what the flag serves now")
    r = compose("exec", "-T", "edge-1", "bantime", "ship", check=False, capture=True, timeout=60)
    print(r.stdout, r.stderr)
    log = compose("exec", "-T", "edge-1", "git", "-C", "/etc/fail2ban", "log", "--oneline", "-n", "3",
                  check=False, capture=True)
    ui.heading("git log in edge-1:/etc/fail2ban")
    print(log.stdout)


def status(a) -> None:
    compose("ps", check=False)
    for s in SERVERS:
        st = host_stats(s)
        if st:
            print(s, json.dumps({k: st.get(k) for k in ("per_arm_local", "decisions", "killswitch")}))


def down(a) -> None:
    compose("--profile", "attack", "down", "--remove-orphans", "-t", "3", check=False)


def demo(a) -> None:
    up(a)
    for wave in range(a.waves):
        a.wave = wave
        attack(a)
    report(a)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["demo", "up", "attack", "report", "failsafe", "killswitch", "ship", "status", "down"])
    ap.add_argument("state", nargs="?", choices=["on", "off", "status"])
    ap.add_argument("--flagsmith", default=os.environ.get("BANTIME_FLAGSMITH_URL", "http://localhost:8000"))
    ap.add_argument("--admin-key")
    ap.add_argument("--time-scale", type=float, default=float(os.environ.get("BT_TIME_SCALE", 360)))
    ap.add_argument("--attack-seconds", type=float, default=float(os.environ.get("BT_ATTACK_SECONDS", 480)))
    ap.add_argument("--variant", default="ban_24h", help="for ship: control, ban_24h or tarpit")
    ap.add_argument("--no-refresh", action="store_true")
    ap.add_argument("--wave", type=int, default=0, help="attack: 1, 2, ... uses new source addresses")
    ap.add_argument("--waves", type=int, default=2, help="demo: how many attack waves (each adds fresh addresses)")
    ap.add_argument("--update-readme", action="store_true", help="write the lab results block into README.md")
    a = ap.parse_args()
    if a.step == "killswitch" and not a.state:
        ap.error("killswitch needs on, off or status")
    globals()[a.step](a)


if __name__ == "__main__":
    main()
