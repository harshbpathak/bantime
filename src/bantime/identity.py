"""Identity and privacy layer.

Raw IP addresses never leave the host. Flagsmith only sees a keyed hash:

    ip:<32 hex>     one attacker address        (unit = "ip")
    net24:<32 hex>  the attacker's /24 (IPv4) or /64 (IPv6) network   (unit = "net24")

The key (salt) is a fleet secret: every host in one experiment must use the same salt so
that one attacker maps to one identity on every host. Without the salt the hashes cannot
be reversed by enumerating the IPv4 space, which a plain SHA-256 of the address would allow.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import secrets
from pathlib import Path

DIGEST_HEX = 32  # 128 bits is plenty to avoid collisions across a few million addresses


def new_salt() -> str:
    return secrets.token_hex(32)


def load_salt(path: str | os.PathLike) -> bytes:
    data = Path(path).read_text(encoding="ascii").strip()
    if len(data) < 32:
        raise ValueError(f"salt in {path} is too short; generate one with `bantime init`")
    return data.encode("ascii")


def write_salt(path: str | os.PathLike, salt: str | None = None) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    value = salt or new_salt()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(value + "\n")
    return value


def normalise(ip: str) -> str:
    """Canonical text form; IPv4-mapped IPv6 (::ffff:1.2.3.4) becomes plain IPv4."""
    addr = ipaddress.ip_address(ip.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def network_of(ip: str) -> str:
    """The /24 for IPv4 or the /64 for IPv6, as CIDR text."""
    addr = ipaddress.ip_address(normalise(ip))
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def _digest(salt: bytes, label: str, value: str) -> str:
    mac = hmac.new(salt, f"{label}:{value}".encode(), hashlib.sha256)
    return mac.hexdigest()[:DIGEST_HEX]


def ip_identity(salt: bytes, ip: str) -> str:
    return "ip:" + _digest(salt, "ip", normalise(ip))


def net_identity(salt: bytes, ip: str) -> str:
    return "net24:" + _digest(salt, "net", network_of(ip))


def identity_for(salt: bytes, ip: str, unit: str) -> str:
    if unit == "ip":
        return ip_identity(salt, ip)
    if unit == "net24":
        return net_identity(salt, ip)
    raise ValueError(f"unknown unit {unit!r}")


class Hasher:
    """Holds the salt and computes both identities for an address."""

    def __init__(self, salt: bytes, unit: str = "ip"):
        self.salt = salt
        self.unit = unit

    @classmethod
    def from_file(cls, path: str, unit: str = "ip") -> "Hasher":
        return cls(load_salt(path), unit)

    def identity(self, ip: str) -> str:
        return identity_for(self.salt, ip, self.unit)

    def ip(self, ip: str) -> str:
        return ip_identity(self.salt, ip)

    def net(self, ip: str) -> str:
        return net_identity(self.salt, ip)
