"""`bantime ship`: mirror the policy Flagsmith now serves into the host's fail2ban config.

A person ends the experiment in Flagsmith and rolls the winner out on the same flag (the
experiment's Complete action, or a segment override on production-servers for a staged
rollout). `bantime ship` then evaluates that flag for this host (a transient probe identity
carrying this host's traits, so a staged override applies), and writes the result into
/etc/fail2ban/jail.d/bantime.local and the host's config file (the --config / $BANTIME_CONFIG
in use, /etc/bantime/bantime.toml by default) as one reviewable diff. If the jail file is inside
a git repository (/etc/fail2ban/.git, or etckeeper's /etc/.git) the files ship wrote are
committed there; the config file is committed too when it lives in the same repository. Nothing
else in the repository is staged or committed.

After shipping, a ban winner also becomes the fallback ban (what applies when Flagsmith is
unreachable). With --fixed the host stops asking Flagsmith at all.
"""

from __future__ import annotations

import copy
import difflib
import os
import shutil
import subprocess
import tomllib
from dataclasses import dataclass, field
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
    repo: Path | None = None              # repository the commit went into (or would have)
    committed_files: list[Path] = field(default_factory=list)
    commit_error: str = ""


def config_target(cfg: C.Config, root: Path) -> Path:
    """Where this host's config lives: cfg.path (set from --config / $BANTIME_CONFIG by
    config.load), else the default path. Under --root unless the path is already inside it."""
    root = Path(root)
    p = Path(cfg.path) if cfg.path else C.DEFAULT_CONFIG_PATH
    if root == Path("/"):
        return p if p.is_absolute() else Path(os.path.abspath(p))
    try:
        Path(os.path.abspath(p)).relative_to(os.path.abspath(root))
        return Path(os.path.abspath(p))
    except ValueError:
        return root / p.as_posix().lstrip("/")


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
    conf_path = config_target(cfg, root)
    # Start from what is on disk, not from cfg: config.load lets $BANTIME_ENV_KEY and
    # $BANTIME_FLAGSMITH_URL override the file, and those must not be written into it.
    if conf_path.exists():
        with conf_path.open("rb") as fh:
            new = C.from_dict(tomllib.load(fh), str(conf_path))
    else:
        new = copy.deepcopy(cfg)
    if p.mode == "ban":
        new.policy.default_seconds = int(p.seconds) if float(p.seconds).is_integer() else p.seconds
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
        conf_path: C.dumps(new),
    }
    return files, new


def _shown(path: Path, root: Path) -> str:
    try:
        return "/" + Path(os.path.abspath(path)).relative_to(os.path.abspath(root)).as_posix()
    except ValueError:
        return path.as_posix()


def unified(files: dict[Path, str], root: Path) -> str:
    out = []
    for path, text in files.items():
        old = path.read_text() if path.exists() else ""
        rel = _shown(path, root)
        out += difflib.unified_diff(old.splitlines(keepends=True), text.splitlines(keepends=True),
                                    fromfile=f"a{rel}", tofile=f"b{rel}")
    return "".join(out)


def find_repo(path: Path, root: Path) -> Path | None:
    """Top level of the git repository holding `path` (walking up from its directory), if it
    is inside `root`. Finds /etc/fail2ban/.git and etckeeper's /etc/.git alike."""
    if not shutil.which("git"):
        return None
    d = Path(path).parent
    while not d.exists() and d != d.parent:
        d = d.parent
    r = subprocess.run(["git", "-C", str(d), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if r.returncode != 0 or not r.stdout.strip():
        return None
    top = Path(os.path.realpath(r.stdout.strip()))
    try:
        top.relative_to(os.path.realpath(root))
    except ValueError:
        return None
    return top


def _rel_in(path: Path, repo: Path) -> str | None:
    try:
        return Path(os.path.realpath(path)).relative_to(repo).as_posix()
    except ValueError:
        return None


def commit_files(repo: Path, paths: list[Path], msg: str) -> tuple[bool, list[Path], str]:
    """Stage and commit exactly `paths` in `repo` (other pending changes are left alone)."""
    rels = [(p, _rel_in(p, repo)) for p in paths]
    rels = [(p, r) for p, r in rels if r is not None]
    if not rels:
        return False, [], "no written file is inside the repository"
    names = [r for _p, r in rels]
    add = subprocess.run(["git", "-C", str(repo), "add", "--", *names], capture_output=True, text=True)
    if add.returncode != 0:
        return False, [], (add.stderr or add.stdout).strip()
    r = subprocess.run(["git", "-C", str(repo), "-c", "user.name=bantime", "-c", "user.email=bantime@localhost",
                        "commit", "-q", "-m", msg, "--only", "--", *names], capture_output=True, text=True)
    if r.returncode != 0:
        return False, [], (r.stderr or r.stdout).strip()
    return True, [p for p, _r in rels], ""


def reload_fail2ban() -> None:
    if shutil.which("fail2ban-client"):
        subprocess.run(["fail2ban-client", "reload", "sshd"], capture_output=True, text=True)


def _write(path: Path, text: str, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)  # an existing file keeps its mode
    if private:
        os.chmod(path, 0o600)  # the config holds the environment key


def apply_ship(cfg: C.Config, p: pol.Policy, *, root: Path = Path("/"), fixed: bool = False,
               commit: bool = True, reload: bool = True) -> ShipResult:
    root = Path(root)
    files, _new = plan_ship(cfg, p, root=root, fixed=fixed)
    diff = unified(files, root)
    msg = f"bantime: ship {p.variant or p.mode} ({p.describe()}) from flag {cfg.experiment.flag}"
    if not diff:
        return ShipResult(p, "", False, msg, False)
    jail_path, conf_path = list(files)
    for path, text in files.items():
        _write(path, text, private=path == conf_path)
    res = ShipResult(p, diff, False, msg, True)
    if commit:
        repo = find_repo(jail_path, root)
        if repo is not None:
            # The config is committed only when it lives in the jail's repository.
            res.repo = repo
            res.committed, res.committed_files, res.commit_error = commit_files(repo, [jail_path, conf_path], msg)
    if reload:
        reload_fail2ban()
    return res
