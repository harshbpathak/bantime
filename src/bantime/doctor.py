"""`bantime doctor`: check one host end to end and say exactly what to fix."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
from pathlib import Path

from bantime import nft as nftmod
from bantime import policy as pol
from bantime import ui
from bantime.install import ssh_client_ip


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def run(cfg) -> int:
    failures = 0

    def bad(msg, hint=""):
        nonlocal failures
        failures += 1
        ui.fail(msg + (f"\n        fix: {hint}" if hint else ""))

    ui.heading("configuration")
    problems = cfg.validate()
    if problems:
        for p in problems:
            bad(p, f"edit {cfg.path}")
    else:
        ui.ok(f"{cfg.path} is valid")
    if cfg.policy.time_scale != 1:
        ui.warn(f"LAB time_scale = {cfg.policy.time_scale:g}: durations are compressed; never use this on a real host")
    try:
        from bantime.identity import load_salt

        load_salt(cfg.privacy.salt_file)
        ui.ok("fleet salt present (identities are salted hashes; raw addresses never leave this host)")
    except Exception as exc:  # noqa: BLE001
        bad(f"salt: {exc}", "copy /etc/bantime/salt from your first host, or re-run `bantime init --salt ...`")

    client = ssh_client_ip()
    if client:
        if cfg.is_trusted(client):
            ui.ok("your current SSH client address is trusted (cannot be banned)")
        else:
            bad("your current SSH client address is NOT in the trusted list",
                f"add it under [trusted] in {cfg.path}, then `bantime firewall apply` and restart fail2ban")

    ui.heading("nftables")
    n = nftmod.Nft()
    table_ok = False
    if shutil.which("nft") is None:
        bad("nft not installed", "apt install nftables")
    elif not n.table_exists():
        bad("table inet bantime is not loaded", "bantime firewall apply")
    else:
        table_ok = True
        counts = n.counts()
        ui.ok(f"table inet bantime loaded; banned {counts['ban4'] + max(counts['ban6'], 0)}, "
              f"tarpitted {counts['tarpit4'] + max(counts['tarpit6'], 0)}")

    ui.heading("fail2ban")
    if shutil.which("fail2ban-client") is None:
        bad("fail2ban not installed", "apt install fail2ban")
    else:
        rc, out = _run(["fail2ban-client", "get", "sshd", "actions"])
        if rc != 0:
            bad(f"sshd jail not running: {out[:200]}", "systemctl restart fail2ban; check /etc/fail2ban/jail.d/bantime.local")
        elif "bantime" not in out:
            bad("the sshd jail does not use the bantime action", "re-run `bantime init`")
        else:
            ui.ok("sshd jail uses the bantime action")

    ui.heading("tarpit")
    try:
        with socket.create_connection(("127.0.0.1", cfg.tarpit.port), timeout=2):
            ui.ok(f"listening on port {cfg.tarpit.port}")
            if not table_ok and cfg.tarpit.bind in ("0.0.0.0", "::", ""):
                ui.warn(f"the tarpit listens on all addresses ({cfg.tarpit.bind or '*'}:{cfg.tarpit.port}) but table "
                        "inet bantime is not loaded, so anyone can connect to it (it stops listening within "
                        "10 s of the table going away); run `bantime firewall apply`")
    except OSError as exc:
        bad(f"tarpit not reachable on 127.0.0.1:{cfg.tarpit.port} ({exc})", "systemctl restart bantime-tarpit")

    ui.heading("watcher")
    status_path = Path(cfg.watcher.status_file)
    try:
        st = json.loads(status_path.read_text())
        age = time.time() - status_path.stat().st_mtime
        src = str(st.get("knock_source") or "none")
        if age > 30:
            bad(f"watcher status is {age:.0f}s old", "systemctl restart bantime-watch")
        elif src == "none" or src.startswith("FAILED"):
            bad(f"connection attempts are not being recorded (source: {src})",
                "check `journalctl -u bantime-watch`; or set watcher.kernel_log = \"/var/log/kern.log\" and re-run `bantime firewall apply`")
        else:
            c = st.get("counters", {})
            ui.ok(f"running; knocks from {st.get('knock_source')}; events sent {c.get('events_sent')}")
            if c.get("send_errors"):
                ui.warn(f"{c['send_errors']} events could not be queued")
    except (OSError, ValueError):
        bad("watcher not running (no status file)", "systemctl start bantime-watch")

    ui.heading("Flagsmith")
    gw = None
    try:
        from bantime.gateway import from_config

        gw = from_config(cfg, enable_events=False)
        for attempt in range(3):  # tolerate a momentary stall before declaring Flagsmith unreachable
            try:
                flags = gw.client.get_environment_flags()
                break
            except Exception:  # noqa: BLE001
                if attempt == 2:
                    raise
                time.sleep(2)
        from flagsmith.exceptions import FlagsmithFeatureDoesNotExistError

        try:
            f = flags.get_flag(cfg.experiment.flag)
        except FlagsmithFeatureDoesNotExistError:  # the SDK raises for a missing flag
            f = None
        if f is None or getattr(f, "is_default", False):
            bad(f"flag {cfg.experiment.flag!r} not found in this environment", "run `bantime setup` with the owner key")
        else:
            try:
                p = pol.parse(f.value)
                ui.ok(f"reachable; flag {cfg.experiment.flag!r} default = {p.describe()}")
            except pol.PolicyError as exc:
                bad(f"flag {cfg.experiment.flag!r} has an invalid value: {exc}", 'use JSON like {"mode":"ban","seconds":600}')
        try:
            kill_on = flags.is_feature_enabled(cfg.experiment.kill_switch_flag)
        except FlagsmithFeatureDoesNotExistError:
            kill_on = None
        if kill_on is None:
            bad(f"kill switch flag {cfg.experiment.kill_switch_flag!r} not found in this environment",
                "run `bantime setup` with the owner key")
        elif kill_on:
            ui.warn("kill switch is ON: this host applies the stock ban and enrols nobody")
        else:
            ui.ok("kill switch is off")
    except Exception as exc:  # noqa: BLE001
        bad(f"cannot reach Flagsmith at {cfg.flagsmith.api_url}: {exc.__class__.__name__}: {exc}",
            "check the URL and the server-side environment key; until then every offender gets the stock ban")
    finally:
        if gw is not None:
            try:
                gw.close()
            except Exception:  # noqa: BLE001 - a failed close must not hide the result
                pass

    print()
    if failures:
        ui.fail(f"{failures} problem(s) found")
        return 1
    ui.ok("all checks passed")
    return 0
