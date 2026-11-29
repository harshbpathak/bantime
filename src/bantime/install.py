"""`bantime init`: install Bantime on a host that already runs sshd and fail2ban.

Writes (all paths relative to --root, "/" on a real host):

  /etc/bantime/bantime.toml               host configuration
  /etc/bantime/salt                       fleet salt for identity hashing (0600)
  /etc/bantime/bantime.nft                the nftables table, for reference and boot
  /etc/fail2ban/action.d/bantime.conf     the fail2ban action: calls `bantime hook ban <ip>`
  /etc/fail2ban/jail.d/bantime.local      sshd jail using that action, trusted networks ignored
  /etc/fail2ban/fail2ban.d/bantime.local  dbpurgeage, so raw addresses age out of fail2ban's db
  /etc/systemd/system/bantime-*.service   firewall (boot), tarpit and watcher units

and then (on a real host) loads the nftables table and starts the units.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from bantime import config as C
from bantime import identity, nft


def bantime_bin() -> str:
    found = shutil.which("bantime")
    if found:
        return str(Path(found).resolve()) if not os.path.islink(found) else found
    return str(Path(sys.argv[0]).resolve())


def ssh_client_ip() -> str | None:
    """The address the installing operator is connected from, so it can be trusted."""
    for var in ("SSH_CLIENT", "SSH_CONNECTION"):
        v = os.environ.get(var)
        if v:
            return v.split()[0]
    return None


def action_conf(bin_path: str) -> str:
    return f"""# fail2ban action installed by `bantime init`.
# fail2ban detects offenders; Bantime asks Flagsmith which response each one gets and
# applies it with nftables (table inet bantime). Bans expire through nftables timeouts,
# so actionunban does nothing: use `bantime release <ip>` to lift one by hand.
[Definition]
actionstart =
actionstop =
actioncheck =
actionban = {bin_path} hook ban <ip> --jail <name>
actionunban =

[Init]
timeout = 60
"""


FINDTIME_SECONDS = 600  # fail2ban's sshd default, 10m
# Lab only: the lab bots' guesses are full SSH connections a fraction of a second apart, a pace
# that is not time-scaled, so a scaled findtime of about 2 s would let a burst slip through.
# This floor still catches a burst while slow workers (one guess every few lab minutes) stay under it.
LAB_FINDTIME_FLOOR = 30


def findtime_value(cfg: C.Config) -> str:
    if cfg.policy.time_scale == 1:
        return "10m"
    return str(max(LAB_FINDTIME_FLOOR, int(round(cfg.scaled(FINDTIME_SECONDS)))))


def jail_local(cfg: C.Config, *, backend: str, logpath: str | None, shipped_note: str = "",
               ban_seconds: float | None = None) -> str:
    ban = int(round(cfg.scaled(ban_seconds if ban_seconds is not None else cfg.policy.default_seconds)))
    ignore = " ".join(cfg.trusted_networks)
    lines = [
        "# sshd jail written by `bantime init`. Re-run `bantime init` or `bantime ship` to change it.",
    ]
    if shipped_note:
        lines.append(f"# {shipped_note}")
    if cfg.policy.time_scale != 1:
        lines.append(f"# LAB: durations divided by time_scale = {cfg.policy.time_scale:g}")
    lines += [
        "[sshd]",
        "enabled  = true",
        f"port     = {cfg.ssh_port}",
        f"backend  = {backend}",
    ]
    if logpath:
        lines.append(f"logpath  = {logpath}")
    lines += [
        "maxretry = 5",
        f"findtime = {findtime_value(cfg)}",
        f"bantime  = {ban}",
        "action   = bantime",
        f"ignoreip = {ignore}",
        "",
    ]
    return "\n".join(lines)


def fail2ban_local(cfg: C.Config) -> str:
    return f"""# Written by `bantime init`: raw addresses age out of fail2ban's database.
[Definition]
dbpurgeage = {int(cfg.privacy.retention)}
"""


def unit_files(bin_path: str, config_path: str) -> dict[str, str]:
    env = f"Environment=BANTIME_CONFIG={config_path}"
    return {
        "bantime-firewall.service": f"""[Unit]
Description=Bantime nftables table (ban sets, knock log, tarpit redirect)
Before=fail2ban.service
After=network-pre.target nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
{env}
ExecStart={bin_path} firewall apply
ExecStop={bin_path} firewall remove

[Install]
WantedBy=multi-user.target
""",
        "bantime-tarpit.service": f"""[Unit]
Description=Bantime SSH tarpit
After=network.target bantime-firewall.service

[Service]
{env}
ExecStart={bin_path} tarpit
Restart=always
RestartSec=2
LimitNOFILE=8192
MemoryMax=256M
TasksMax=64
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
RuntimeDirectory=bantime
RuntimeDirectoryPreserve=yes

[Install]
WantedBy=multi-user.target
""",
        "bantime-watch.service": f"""[Unit]
Description=Bantime event recorder (knock, guess, returned) and kill-switch watcher
After=network-online.target bantime-firewall.service fail2ban.service
Wants=network-online.target

[Service]
{env}
ExecStart={bin_path} watch
Restart=always
RestartSec=2
MemoryMax=256M
RuntimeDirectory=bantime
RuntimeDirectoryPreserve=yes
StateDirectory=bantime

[Install]
WantedBy=multi-user.target
""",
    }


@dataclass
class InitPlan:
    root: Path
    cfg: C.Config
    salt: str
    backend: str
    logpath: str | None
    files: dict[str, str] = field(default_factory=dict)
    added_trusted: list[str] = field(default_factory=list)
    replaced_salt: bool = False  # a different salt was already installed and is overwritten


def salt_mode_problem(mode: int) -> tuple[str, str] | None:
    """('refuse' | 'warn', reason) for a salt file's permission bits, or None if private."""
    if mode & 0o006:
        return "refuse", f"is readable or writable by every user (mode {mode & 0o777:04o}); run `chmod 600` on it first"
    if mode & 0o060:
        return "warn", f"is accessible to its group (mode {mode & 0o777:04o}); `chmod 600` is safer"
    return None


def read_salt_file(path: str | os.PathLike) -> tuple[str, list[str]]:
    """Read the fleet salt from a file for `bantime init --salt-file`, so it never appears on a
    command line. Refuses a world-accessible file. Returns (salt, warnings)."""
    p = Path(path)
    warnings: list[str] = []
    if os.name == "posix":
        problem = salt_mode_problem(p.stat().st_mode)
        if problem and problem[0] == "refuse":
            raise ValueError(f"salt file {p} {problem[1]}")
        if problem:
            warnings.append(f"salt file {p} {problem[1]}")
    return identity.load_salt(p).decode("ascii"), warnings


def detect_backend(root: Path, auth_log: str | None) -> tuple[str, str | None, str]:
    """(fail2ban backend, logpath, watcher auth source)."""
    if auth_log == "journal":
        return "systemd", None, "journal"
    if auth_log:
        return "auto", auth_log, auth_log
    if (root / "var/log/auth.log").exists():
        return "auto", "/var/log/auth.log", "/var/log/auth.log"
    if (root / "var/log/secure").exists():
        return "auto", "/var/log/secure", "/var/log/secure"
    return "systemd", None, "journal"


def plan(root: Path, cfg: C.Config, *, salt: str | None, auth_log: str | None, trust_ssh_client: bool = True) -> InitPlan:
    root = Path(root)
    added: list[str] = []
    client = ssh_client_ip() if trust_ssh_client else None
    if client and not cfg.is_trusted(client):
        net = f"{client}/32" if ":" not in client else f"{client}/128"
        cfg.trusted_networks.append(net)
        added.append(net)
    backend, logpath, auth_src = detect_backend(root, auth_log)
    cfg.watcher.auth_log = auth_src
    salt_path = root / cfg.privacy.salt_file.lstrip("/")
    existing = salt_path.read_text().strip() if salt_path.exists() else None
    replaced = salt is not None and existing is not None and salt != existing
    if salt is None:
        salt = existing
    p = InitPlan(root=root, cfg=cfg, salt=salt or identity.new_salt(), backend=backend, logpath=logpath,
                 added_trusted=added, replaced_salt=replaced)
    bin_path = bantime_bin()
    conf_path = C.DEFAULT_CONFIG_PATH.as_posix()
    p.files = {
        conf_path: C.dumps(cfg),
        "/etc/bantime/bantime.nft": nft.render_ruleset(
            ssh_port=cfg.ssh_port, tarpit_port=cfg.tarpit.port, trusted=cfg.trusted_networks,
            nflog_group=cfg.watcher.nflog_group,
            log_prefix="bantime-knock" if cfg.watcher.kernel_log else None),
        "/etc/fail2ban/action.d/bantime.conf": action_conf(bin_path),
        "/etc/fail2ban/jail.d/bantime.local": jail_local(cfg, backend=backend, logpath=logpath),
        "/etc/fail2ban/fail2ban.d/bantime.local": fail2ban_local(cfg),
    }
    for name, text in unit_files(bin_path, conf_path).items():
        p.files[f"/etc/systemd/system/{name}"] = text
    return p


def write(p: InitPlan) -> list[Path]:
    written = []
    for rel, text in p.files.items():
        dest = p.root / rel.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        written.append(dest)
    identity.write_salt(p.root / p.cfg.privacy.salt_file.lstrip("/"), p.salt)
    os.chmod(p.root / C.DEFAULT_CONFIG_PATH.as_posix().lstrip("/"), 0o600)  # holds the environment key
    for d in (p.cfg.privacy.state_db, p.cfg.watcher.status_file):
        (p.root / Path(d).parent.as_posix().lstrip("/")).mkdir(parents=True, exist_ok=True)
    return written


def has_systemd() -> bool:
    return Path("/run/systemd/system").exists() and shutil.which("systemctl") is not None


def activate(p: InitPlan, start_units: bool) -> list[str]:
    """Load nftables and (on systemd hosts) enable the units. Returns the steps taken."""
    steps = []
    n = nft.Nft()
    n.apply_ruleset(p.files["/etc/bantime/bantime.nft"])
    steps.append("loaded nftables table inet bantime")
    if start_units and has_systemd():
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "--now", "bantime-firewall", "bantime-tarpit", "bantime-watch"], check=True)
        steps.append("enabled bantime-firewall, bantime-tarpit, bantime-watch")
        if shutil.which("fail2ban-client"):
            subprocess.run(["systemctl", "restart", "fail2ban"], check=False)
            steps.append("restarted fail2ban")
    elif start_units:
        steps.append("no systemd: start `bantime tarpit` and `bantime watch` yourself")
    return steps
