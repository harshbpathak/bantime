"""nftables: the ruleset Bantime installs, and the set operations that apply a policy.

Everything lives in its own table, `inet bantime`, so it never edits or depends on the
host's other firewall rules, and `nft delete table inet bantime` removes it completely.

    chain bt_knock  prerouting, priority -160 (before NAT): log every new SSH connection
                    attempt to NFLOG group N. Runs before the ban and the redirect, so an
                    attempt is recorded wherever it lands. Trusted sources are not logged.
    chain bt_tarpit nat prerouting: sources in @tarpit4/@tarpit6 go to the tarpit port.
    chain bt_filter filter input: sources in @ban4/@ban6 are dropped on the SSH port;
                    trusted sources are accepted first; the tarpit port only accepts
                    redirected connections.

Ban and tarpit sets use per-element timeouts, so the kernel lifts each policy on time even
if every Bantime process is stopped.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Sequence

TABLE = "bantime"
FAMILY = "inet"


@dataclass
class Element:
    addr: str
    expires: float | None  # seconds left, None for no timeout


def _fmt_timeout(seconds: float) -> str:
    ms = max(1000, int(round(seconds * 1000)))
    return f"{ms}ms"


def render_ruleset(
    *,
    ssh_port: int = 22,
    tarpit_port: int = 2222,
    trusted: Sequence[str] = (),
    nflog_group: int | None = 7,
    log_prefix: str | None = None,
) -> str:
    """The full `table inet bantime` definition, idempotent when applied with apply_ruleset."""
    v4 = [str(ipaddress.ip_network(n, strict=False)) for n in trusted if ipaddress.ip_network(n, strict=False).version == 4]
    v6 = [str(ipaddress.ip_network(n, strict=False)) for n in trusted if ipaddress.ip_network(n, strict=False).version == 6]

    def elems(items: list[str]) -> str:
        return f"\n\t\telements = {{ {', '.join(items)} }}" if items else ""

    if log_prefix:
        log = f'log prefix "{log_prefix} " level info'
    else:
        log = f"log group {nflog_group if nflog_group is not None else 7}"
    syn = "tcp flags & (syn | ack) == syn"
    return f"""table {FAMILY} {TABLE} {{
\tset trusted4 {{
\t\ttype ipv4_addr
\t\tflags interval{elems(v4)}
\t}}
\tset trusted6 {{
\t\ttype ipv6_addr
\t\tflags interval{elems(v6)}
\t}}
\tset ban4 {{
\t\ttype ipv4_addr
\t\tflags timeout
\t}}
\tset ban6 {{
\t\ttype ipv6_addr
\t\tflags timeout
\t}}
\tset tarpit4 {{
\t\ttype ipv4_addr
\t\tflags timeout
\t}}
\tset tarpit6 {{
\t\ttype ipv6_addr
\t\tflags timeout
\t}}
\tchain bt_knock {{
\t\ttype filter hook prerouting priority -160; policy accept;
\t\tmeta nfproto ipv4 tcp dport {ssh_port} {syn} ip saddr != @trusted4 {log}
\t\tmeta nfproto ipv6 tcp dport {ssh_port} {syn} ip6 saddr != @trusted6 {log}
\t}}
\tchain bt_tarpit {{
\t\ttype nat hook prerouting priority dstnat - 1; policy accept;
\t\tip saddr @trusted4 return
\t\tip6 saddr @trusted6 return
\t\tip saddr @tarpit4 tcp dport {ssh_port} redirect to :{tarpit_port}
\t\tip6 saddr @tarpit6 tcp dport {ssh_port} redirect to :{tarpit_port}
\t}}
\tchain bt_filter {{
\t\ttype filter hook input priority filter - 1; policy accept;
\t\tip saddr @trusted4 tcp dport {ssh_port} accept
\t\tip6 saddr @trusted6 tcp dport {ssh_port} accept
\t\tip saddr @ban4 tcp dport {ssh_port} drop
\t\tip6 saddr @ban6 tcp dport {ssh_port} drop
\t\ttcp dport {tarpit_port} ct status dnat accept
\t\tiif "lo" tcp dport {tarpit_port} accept
\t\ttcp dport {tarpit_port} drop
\t}}
}}
"""


Runner = Callable[[list[str], str | None], str]


def subprocess_runner(args: list[str], stdin: str | None = None) -> str:
    exe = shutil.which("nft") or "/usr/sbin/nft"
    proc = subprocess.run([exe, *args], input=stdin, capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise NftError(proc.stderr.strip() or f"nft {' '.join(args)} failed with {proc.returncode}")
    return proc.stdout


class NftError(RuntimeError):
    pass


def _family_sets(addr: str) -> tuple[str, str, str]:
    v = ipaddress.ip_address(addr).version
    suffix = "4" if v == 4 else "6"
    return f"ban{suffix}", f"tarpit{suffix}", f"trusted{suffix}"


class Nft:
    def __init__(self, runner: Runner = subprocess_runner):
        self.run = runner

    # ---- ruleset ---------------------------------------------------------
    def apply_ruleset(self, ruleset: str, preserve: bool = True) -> None:
        """Replace the bantime table atomically, carrying over live ban/tarpit elements."""
        carried: dict[str, list[Element]] = {}
        if preserve and self.table_exists():
            for name in ("ban4", "ban6", "tarpit4", "tarpit6"):
                carried[name] = self.elements(name)
        script = f"table {FAMILY} {TABLE} {{}}\ndelete table {FAMILY} {TABLE}\n{ruleset}"
        for name, items in carried.items():
            for e in items:
                if e.expires and e.expires > 0:
                    script += f"add element {FAMILY} {TABLE} {name} {{ {e.addr} timeout {_fmt_timeout(e.expires)} }}\n"
        self.run(["-f", "-"], script)

    def remove_table(self) -> None:
        if self.table_exists():
            self.run(["delete", "table", FAMILY, TABLE], None)

    def table_exists(self) -> bool:
        try:
            self.run(["list", "table", FAMILY, TABLE], None)
            return True
        except NftError:
            return False

    # ---- elements --------------------------------------------------------
    def apply(self, addr: str, mode: str, seconds: float) -> str:
        """Put addr into the ban or tarpit set for `seconds`, removing it from the other set.

        Returns the nft script that was run (useful in logs and tests)."""
        ban, tarpit, _ = _family_sets(addr)
        lines = []
        # add-then-delete makes the delete safe when the element is absent, all in one transaction
        for s in (ban, tarpit):
            lines.append(f"add element {FAMILY} {TABLE} {s} {{ {addr} }}")
            lines.append(f"delete element {FAMILY} {TABLE} {s} {{ {addr} }}")
        if mode in ("ban", "tarpit"):
            target = ban if mode == "ban" else tarpit
            lines.append(f"add element {FAMILY} {TABLE} {target} {{ {addr} timeout {_fmt_timeout(seconds)} }}")
        script = "\n".join(lines) + "\n"
        self.run(["-f", "-"], script)
        return script

    def release(self, addr: str) -> None:
        self.apply(addr, "allow", 0)

    def elements(self, set_name: str) -> list[Element]:
        out = self.run(["-j", "list", "set", FAMILY, TABLE, set_name], None)
        return parse_set_json(out)

    def counts(self) -> dict[str, int]:
        result = {}
        for name in ("ban4", "ban6", "tarpit4", "tarpit6"):
            try:
                result[name] = len(self.elements(name))
            except NftError:
                result[name] = -1
        return result

    def revert_to_default(self, default_seconds: float) -> int:
        """Kill switch: every tarpitted address becomes a default ban, and no ban outlasts the default.

        Returns how many elements were changed."""
        changed = 0
        for fam in ("4", "6"):
            for e in self.elements(f"tarpit{fam}"):
                left = min(e.expires or default_seconds, default_seconds)
                self.apply(e.addr, "ban", left)
                changed += 1
            for e in self.elements(f"ban{fam}"):
                if e.expires is None or e.expires > default_seconds + 1:
                    self.apply(e.addr, "ban", default_seconds)
                    changed += 1
        return changed


def parse_set_json(text: str) -> list[Element]:
    data = json.loads(text)
    out: list[Element] = []
    for item in data.get("nftables", []):
        s = item.get("set")
        if not s:
            continue
        for el in s.get("elem", []) or []:
            if isinstance(el, dict) and "elem" in el:
                inner = el["elem"]
                val = inner.get("val")
                expires = inner.get("expires")
                if isinstance(val, dict) and "prefix" in val:
                    val = f"{val['prefix']['addr']}/{val['prefix']['len']}"
                out.append(Element(str(val), float(expires) if expires is not None else None))
            elif isinstance(el, dict) and "prefix" in el:
                out.append(Element(f"{el['prefix']['addr']}/{el['prefix']['len']}", None))
            else:
                out.append(Element(str(el), None))
    return out
