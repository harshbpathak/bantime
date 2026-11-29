"""`bantime ship`: mirror the policy Flagsmith now serves into the host's fail2ban config.

A person ends the experiment in Flagsmith and rolls the winner out on the same flag (the
experiment's Complete action, or a segment override on production-servers for a staged
rollout). `bantime ship` then evaluates that flag for this host (a transient probe identity
carrying this host's traits, so a staged override applies), and writes the result into
/etc/fail2ban/jail.d/bantime.local and /etc/bantime/bantime.toml as one reviewable diff. If
/etc/fail2ban is a git repository the change is committed there.

After shipping, a ban winner also becomes the fallback ban (what applies when Flagsmith is
unreachable). With --fixed the host stops asking Flagsmith at all.
"""

from __future__ import annotations

import copy
import difflib
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from bantime import config as C
from bantime import install
from bantime import policy as pol

PROBE_IDENTITY = "bantime/ship-probe"


@dataclass
class ShipResult:
    policy: pol.Policy
    diff: str
    committed: bool
    commit_message: str
    changed: bool


def evaluate_shipped(cfg: C.Config) -> pol.Policy:
    """The policy the flag serves now to an ordinary identity seen by this host."""
    from bantime.gateway import _from_sdk_flag
    from flagsmith import Flagsmith

    fs = Flagsmith(environment_key=cfg.flagsmith.environment_key, api_url=cfg.flagsmith.api_url,
                   request_timeout_seconds=max(1, int(cfg.flagsmith.request_timeout)))
    try:
        flags = fs.get_identity_flags(PROBE_IDENTITY, {"bt_host_group": cfg.experiment.host_group}, transient=True)
        res = _from_sdk_flag(flags.get_flag(cfg.experiment.flag))
    finally:
        fs.close()
    if not res.exists:
        raise SystemExit(f"flag {cfg.experiment.flag!r} not found in this environment")
    if res.in_experiment:
        raise SystemExit("the experiment is still running for this flag: complete it in Flagsmith "
                         "(roll out the winner) before shipping")
    if not res.enabled:
        raise SystemExit(f"flag {cfg.experiment.flag!r} is disabled: nothing to ship")
    return pol.parse(res.value, source="flagsmith", variant=res.variant)


def plan_ship(cfg: C.Config, p: pol.Policy, *, root: Path, fixed: bool) -> tuple[dict[Path, str], C.Config]:
    new = copy.deepcopy(cfg)
    if p.mode == "ban":
        new.policy.default_seconds = p.seconds
    if fixed:
        new.experiment.mode = "fixed"
        new.experiment.fixed_policy = p.to_json()
    jail_path = root / "etc/fail2ban/jail.d/bantime.local"
    current = jail_path.read_text() if jail_path.exists() else ""
    backend = "systemd"
    logpath = None
    for line in current.splitlines():
        if line.startswith("backend"):
            backend = line.split("=", 1)[1].strip()
        if line.startswith("logpath"):
            logpath = line.split("=", 1)[1].strip()
    note = (f"shipped: {p.variant or 'value'} {p.to_json()} from flag {cfg.experiment.flag}"
            + (" (fixed: Flagsmith no longer consulted)" if fixed else ""))
    ban_seconds = p.seconds if p.mode == "ban" else cfg.policy.default_seconds
    files = {
        jail_path: install.jail_local(new, backend=backend, logpath=logpath, shipped_note=note, ban_seconds=ban_seconds),
        root / C.DEFAULT_CONFIG_PATH.as_posix().lstrip("/"): C.dumps(new),
    }
    return files, new


def unified(files: dict[Path, str], root: Path) -> str:
    out = []
    for path, text in files.items():
        old = path.read_text() if path.exists() else ""
        rel = "/" + path.relative_to(root).as_posix()
        out += difflib.unified_diff(old.splitlines(keepends=True), text.splitlines(keepends=True),
                                    fromfile=f"a{rel}", tofile=f"b{rel}")
    return "".join(out)


def apply_ship(cfg: C.Config, p: pol.Policy, *, root: Path = Path("/"), fixed: bool = False,
               commit: bool = True, reload: bool = True) -> ShipResult:
    files, _new = plan_ship(cfg, p, root=root, fixed=fixed)
    diff = unified(files, root)
    msg = f"bantime: ship {p.variant or p.mode} ({p.describe()}) from flag {cfg.experiment.flag}"
    if not diff:
        return ShipResult(p, "", False, msg, False)
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    committed = False
    etc_f2b = root / "etc/fail2ban"
    if commit and (etc_f2b / ".git").exists() and shutil.which("git"):
        subprocess.run(["git", "-C", str(etc_f2b), "add", "-A"], check=True)
        r = subprocess.run(["git", "-C", str(etc_f2b), "-c", "user.name=bantime", "-c", "user.email=bantime@localhost",
                            "commit", "-q", "-m", msg], capture_output=True, text=True)
        committed = r.returncode == 0
    if reload and shutil.which("fail2ban-client"):
        subprocess.run(["fail2ban-client", "reload", "sshd"], capture_output=True, text=True)
    return ShipResult(p, diff, committed, msg, True)
