"""Offender policies: what a flag value means, and how it is applied.

A flag value is a small JSON object:

    {"mode": "ban",    "seconds": 600}     drop the address on the SSH port for 600 s
    {"mode": "ban",    "seconds": 86400}   the same for a day
    {"mode": "tarpit", "seconds": 86400}   redirect the address to the tarpit for a day
    {"mode": "allow"}                       do nothing (used by the trusted-networks override)

Durations in the flag are always real seconds; the host divides them by time_scale.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

MODES = ("ban", "tarpit", "allow")
MAX_SECONDS = 30 * 86400


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    mode: str
    seconds: float = 0.0
    # Where the decision came from: "flagsmith", "fallback", "trusted", "killswitch", "fixed".
    source: str = "flagsmith"
    variant: str | None = None

    def to_json(self) -> str:
        if self.mode == "allow":
            return json.dumps({"mode": "allow"})
        return json.dumps({"mode": self.mode, "seconds": int(self.seconds)})

    def describe(self) -> str:
        if self.mode == "allow":
            return "allow"
        return f"{self.mode} {human_seconds(self.seconds)}"


def default_policy(seconds: float, source: str = "fallback") -> Policy:
    """fail2ban's stock behaviour: a plain ban of the default length."""
    return Policy("ban", float(seconds), source=source)


def parse(value, *, source: str = "flagsmith", variant: str | None = None) -> Policy:
    """Parse a flag value (JSON text or an already-decoded dict) into a Policy."""
    if value is None or value == "":
        raise PolicyError("flag has no value")
    if isinstance(value, (bytes, bytearray)):
        value = value.decode()
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"flag value is not JSON: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise PolicyError("flag value must be a JSON object")
    mode = value.get("mode")
    if mode not in MODES:
        raise PolicyError(f"mode must be one of {', '.join(MODES)}; got {mode!r}")
    if mode == "allow":
        return Policy("allow", 0.0, source=source, variant=variant)
    seconds = value.get("seconds")
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise PolicyError("seconds must be a number")
    if not 1 <= seconds <= MAX_SECONDS:
        raise PolicyError(f"seconds must be between 1 and {MAX_SECONDS}")
    return Policy(mode, float(seconds), source=source, variant=variant)


def human_seconds(seconds: float) -> str:
    s = int(round(seconds))
    if s % 86400 == 0 and s:
        return f"{s // 86400}d"
    if s % 3600 == 0 and s:
        return f"{s // 3600}h"
    if s % 60 == 0 and s:
        return f"{s // 60}m"
    return f"{s}s"


# The arms of the main experiment, as created by `bantime setup`.
ARMS = {
    "ban_10m": {"mode": "ban", "seconds": 600},
    "ban_24h": {"mode": "ban", "seconds": 86400},
    "tarpit": {"mode": "tarpit", "seconds": 86400},
}
CONTROL = "ban_10m"
