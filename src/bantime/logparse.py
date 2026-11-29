"""Parse the two text sources the watcher reads.

sshd lines in auth.log / the journal give password guesses. Kernel log lines written by the
nftables `log prefix "bantime-knock "` rule are the fallback source for connection attempts
when NFLOG is not available (the default source is NFLOG, see nflog.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# "Failed password for root from 203.0.113.7 port 51234 ssh2"
# "Failed password for invalid user admin from 2001:db8::1 port 51234 ssh2"
# "Failed keyboard-interactive/pam for invalid user x from ..."
# rsyslog may fold repeats: "message repeated 3 times: [ Failed password for root from ... ]"
_FAILED = re.compile(
    r"Failed (?P<method>password|keyboard-interactive/pam) for (?:invalid user )?(?P<user>.*?) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_REPEATED = re.compile(r"message repeated (?P<n>\d+) times")
_SSHD = re.compile(r"\bsshd(?:-session)?(?:\[\d+\])?:")

_KNOCK_PREFIX = "bantime-knock"
_KV = re.compile(r"\b(SRC|DST|SPT|DPT|PROTO)=(\S+)")


@dataclass(frozen=True)
class Guess:
    ip: str
    port: int
    user: str
    count: int = 1


@dataclass(frozen=True)
class Knock:
    ip: str
    sport: int
    dport: int


def parse_sshd(line: str) -> Guess | None:
    """A password guess from one sshd log line, or None."""
    if "Failed " not in line:
        return None
    if not _SSHD.search(line) and "message repeated" not in line:
        # journalctl -o cat strips the program name; accept bare lines too
        if not line.lstrip().startswith(("Failed ", "message repeated")):
            return None
    m = _FAILED.search(line)
    if not m:
        return None
    count = 1
    r = _REPEATED.search(line)
    if r:
        count = int(r.group("n"))
    return Guess(ip=m.group("ip"), port=int(m.group("port")), user=m.group("user"), count=count)


def parse_kernel(line: str, prefix: str = _KNOCK_PREFIX) -> Knock | None:
    """A connection attempt from one kernel log line written by the nftables log rule."""
    if prefix not in line:
        return None
    kv = dict(_KV.findall(line))
    if kv.get("PROTO") != "TCP" or "SRC" not in kv or "SPT" not in kv:
        return None
    try:
        return Knock(ip=kv["SRC"], sport=int(kv["SPT"]), dport=int(kv.get("DPT", 0)))
    except ValueError:
        return None
