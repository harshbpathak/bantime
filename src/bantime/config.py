"""Host configuration, read from /etc/bantime/bantime.toml (or $BANTIME_CONFIG).

Every time constant lives here so the lab can run with compressed time. Flag values in
Flagsmith always carry real durations (600 s, 86400 s); `time_scale` divides them on the
host, so a lab run with time_scale = 360 treats one real hour as ten seconds.
"""

from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG_PATH = Path("/etc/bantime/bantime.toml")

# fail2ban's shipped default for the sshd jail: bantime = 10m.
FAIL2BAN_DEFAULT_BAN_SECONDS = 600
DAY = 86400


@dataclass
class FlagsmithSettings:
    api_url: str = "http://localhost:8000/api/v1/"
    environment_key: str = ""
    request_timeout: float = 5.0
    # Evaluate flags in-process from the environment document (needs a server-side "ser." key).
    # Sub-millisecond per ban instead of a network round trip; exposures are still recorded.
    local_evaluation: bool = True
    environment_refresh: float = 10.0
    # Base URL the SDK's event processor posts to (it appends "v1/events"). Self-hosted
    # Flagsmith serves events at <host>/api/v1/events, so leave this empty to derive
    # "<host>/api/" from api_url.
    events_url: str = ""

    def resolved_events_url(self) -> str:
        if self.events_url:
            return self.events_url
        base = self.api_url.rstrip("/")
        if base.endswith("/v1"):
            base = base[: -len("/v1")]
        return base + "/"


@dataclass
class ExperimentSettings:
    flag: str = "bantime_ssh_offender_policy"
    unit: str = "ip"  # "ip" or "net24"
    # Prefix for identities, so one attacker seen by two different experiments (for example
    # the A/A host and the main fleet) is two separate identities and their events never mix.
    namespace: str = ""
    kill_switch_flag: str = "bantime_kill_switch"
    host_group: str = "production"
    return_window: float = DAY  # real seconds; divided by time_scale on the host
    # "experiment": ask Flagsmith per offender. "fixed": apply `fixed_policy` (set by `bantime ship`).
    mode: str = "experiment"
    fixed_policy: str = ""


@dataclass
class PolicySettings:
    default_seconds: float = FAIL2BAN_DEFAULT_BAN_SECONDS
    time_scale: float = 1.0
    min_seconds: float = 1.0


@dataclass
class TarpitSettings:
    port: int = 2222
    bind: str = "0.0.0.0"
    max_clients: int = 1024
    max_per_source: int = 16
    delay: float = 10.0
    line_max: int = 32


@dataclass
class WatcherSettings:
    nflog_group: int = 7
    auth_log: str = "/var/log/auth.log"
    kernel_log: str = ""  # optional fallback source if NFLOG is unavailable
    dedupe_seconds: float = 180.0
    pending_seconds: float = 900.0
    killswitch_poll: float = 5.0
    status_file: str = "/run/bantime/agent.json"
    # Read-only host counters for the results board (no addresses). Empty to disable.
    stats_bind: str = "127.0.0.1:9922"
    max_buffered_events: int = 50000
    # fail2ban's hook hands bans to the running watcher here (warm Flagsmith client).
    hook_socket: str = "/run/bantime/hook.sock"


@dataclass
class PrivacySettings:
    salt_file: str = "/etc/bantime/salt"
    state_db: str = "/var/lib/bantime/state.db"
    # Rows in the local state DB (hashes only) and fail2ban's database are purged after this.
    retention: float = 3 * DAY


@dataclass
class Config:
    flagsmith: FlagsmithSettings = field(default_factory=FlagsmithSettings)
    experiment: ExperimentSettings = field(default_factory=ExperimentSettings)
    policy: PolicySettings = field(default_factory=PolicySettings)
    tarpit: TarpitSettings = field(default_factory=TarpitSettings)
    watcher: WatcherSettings = field(default_factory=WatcherSettings)
    privacy: PrivacySettings = field(default_factory=PrivacySettings)
    trusted_networks: list[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    ssh_port: int = 22
    path: str = ""

    # ---- derived helpers -------------------------------------------------
    def scaled(self, real_seconds: float) -> float:
        """Real duration -> duration on this host (lab runs compress time)."""
        return max(self.policy.min_seconds, real_seconds / max(self.policy.time_scale, 1e-9))

    @property
    def return_window_host(self) -> float:
        return self.scaled(self.experiment.return_window)

    @property
    def default_ban_host(self) -> float:
        return self.scaled(self.policy.default_seconds)

    def trusted(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(n, strict=False) for n in self.trusted_networks]

    def is_trusted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.trusted() if net.version == addr.version)

    def validate(self) -> list[str]:
        problems: list[str] = []
        if self.experiment.unit not in ("ip", "net24"):
            problems.append(f"experiment.unit must be 'ip' or 'net24', got {self.experiment.unit!r}")
        if self.experiment.mode not in ("experiment", "fixed"):
            problems.append(f"experiment.mode must be 'experiment' or 'fixed', got {self.experiment.mode!r}")
        if self.policy.time_scale <= 0:
            problems.append("policy.time_scale must be > 0")
        for n in self.trusted_networks:
            try:
                ipaddress.ip_network(n, strict=False)
            except ValueError:
                problems.append(f"trusted network {n!r} is not a valid CIDR")
        if self.tarpit.max_clients < 1 or self.tarpit.max_per_source < 1:
            problems.append("tarpit.max_clients and tarpit.max_per_source must be >= 1")
        return problems


_SECTIONS = {
    "flagsmith": FlagsmithSettings,
    "experiment": ExperimentSettings,
    "policy": PolicySettings,
    "tarpit": TarpitSettings,
    "watcher": WatcherSettings,
    "privacy": PrivacySettings,
}


def _apply(obj, values: dict) -> None:
    for key, val in values.items():
        if not hasattr(obj, key):
            raise ValueError(f"unknown setting {type(obj).__name__}.{key}")
        current = getattr(obj, key)
        if isinstance(current, float) and isinstance(val, int):
            val = float(val)
        setattr(obj, key, val)


def from_dict(data: dict, path: str = "") -> Config:
    cfg = Config(path=path)
    for key, val in data.items():
        if key in _SECTIONS:
            _apply(getattr(cfg, key), val)
        elif key == "trusted":
            cfg.trusted_networks = list(val.get("networks", cfg.trusted_networks))
        elif key == "ssh":
            cfg.ssh_port = int(val.get("port", cfg.ssh_port))
        else:
            raise ValueError(f"unknown config section [{key}]")
    return cfg


def config_path() -> Path:
    return Path(os.environ.get("BANTIME_CONFIG", str(DEFAULT_CONFIG_PATH)))


def load(path: str | os.PathLike | None = None) -> Config:
    p = Path(path) if path else config_path()
    if not p.exists():
        raise FileNotFoundError(f"no config at {p}; run `sudo bantime init` first or set BANTIME_CONFIG")
    with p.open("rb") as fh:
        data = tomllib.load(fh)
    cfg = from_dict(data, str(p))
    # Secrets can come from the environment instead of the file.
    if os.environ.get("BANTIME_ENV_KEY"):
        cfg.flagsmith.environment_key = os.environ["BANTIME_ENV_KEY"]
    if os.environ.get("BANTIME_FLAGSMITH_URL"):
        cfg.flagsmith.api_url = os.environ["BANTIME_FLAGSMITH_URL"]
    return cfg


def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    s = str(v).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def dumps(cfg: Config) -> str:
    """Render a Config as TOML (used by `bantime init`)."""
    out = ["# Bantime host configuration. See `bantime doctor` to check it.", ""]
    for name in _SECTIONS:
        section = getattr(cfg, name)
        out.append(f"[{name}]")
        for key, val in vars(section).items():
            out.append(f"{key} = {_toml_value(val)}")
        out.append("")
    out.append("[trusted]")
    out.append("# Your own IPs, bastions and CI runners. Never banned, never enrolled.")
    out.append(f"networks = {_toml_value(cfg.trusted_networks)}")
    out.append("")
    out.append("[ssh]")
    out.append(f"port = {cfg.ssh_port}")
    out.append("")
    return "\n".join(out)
