"""The ban hook: fail2ban's action calls `bantime hook ban <ip>` when an address trips the jail.

Order of decisions (the first that applies wins):

  trusted      the address is in the local trusted list: nothing is banned, nobody enrolled
  fixed        the host runs a shipped policy (`bantime ship`): apply it, nobody enrolled
  fallback     Flagsmith unreachable or erroring: fail2ban's stock ban, nobody enrolled
  killswitch   the kill-switch flag is on: fail2ban's stock ban, nobody enrolled
  flagsmith    the experiment flag's value for this identity; the SDK records the exposure

Whatever happens, the address ends up with a valid policy: the last resort is the stock ban,
applied with nothing but nft.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Callable

from bantime import policy as pol
from bantime.config import Config
from bantime.gateway import Gateway
from bantime.identity import Hasher, normalise

log = logging.getLogger("bantime.hook")

TRAIT_HOST_GROUP = "bt_host_group"
TRAIT_NET = "bt_net_plain"


def first_exposed_trait(flag: str) -> str:
    return f"bt_first_{flag}"[:150]


@dataclass
class Decision:
    identity: str
    net_identity: str
    policy: pol.Policy
    enrolled: bool
    first_exposed: float | None
    note: str = ""


def make_identity(cfg: Config, hasher: Hasher, ip: str) -> tuple[str, str]:
    ns = cfg.experiment.namespace
    ident = hasher.identity(ip)
    net = hasher.net(ip)
    if ns:
        ident, net = f"{ns}/{ident}", f"{ns}/{net}"
    return ident, net


def decide(cfg: Config, hasher: Hasher, ip: str, gateway_factory: Callable[[], Gateway] | None,
           now: float | None = None) -> tuple[Decision, Gateway | None]:
    """Pure decision logic. Returns the decision and the gateway (so the caller can flush it)."""
    now = time.time() if now is None else now
    ip = normalise(ip)
    identity, net_identity = make_identity(cfg, hasher, ip)
    default = pol.default_policy(cfg.policy.default_seconds)

    if cfg.is_trusted(ip):
        return Decision(identity, net_identity, pol.Policy("allow", 0, source="trusted"), False, None,
                        "address is in the trusted list"), None

    if cfg.experiment.mode == "fixed":
        try:
            p = pol.parse(cfg.experiment.fixed_policy, source="fixed")
            return Decision(identity, net_identity, p, False, None, "shipped policy"), None
        except pol.PolicyError as exc:
            return Decision(identity, net_identity, default, False, None, f"shipped policy invalid: {exc}"), None

    if gateway_factory is None:
        return Decision(identity, net_identity, default, False, None, "no Flagsmith configured"), None

    gw: Gateway | None = None
    try:
        gw = gateway_factory()
        snap = gw.identify(identity)
    except Exception as exc:  # noqa: BLE001 - any failure means the stock ban
        return Decision(identity, net_identity, default, False, None, f"Flagsmith unreachable: {exc.__class__.__name__}: {exc}"), gw

    if snap.enabled(cfg.experiment.kill_switch_flag):
        p = pol.default_policy(cfg.policy.default_seconds, source="killswitch")
        return Decision(identity, net_identity, p, False, None, "kill switch is on"), gw

    trait_key = first_exposed_trait(cfg.experiment.flag)
    prior = snap.traits.get(trait_key)
    try:
        first = float(prior) if prior not in (None, "") else now
    except (TypeError, ValueError):
        first = now
    traits = {
        TRAIT_HOST_GROUP: cfg.experiment.host_group,
        # The /24 hash without namespace, matched by the trusted-networks segment.
        TRAIT_NET: hasher.net(ip),
    }
    if prior in (None, ""):
        traits[trait_key] = int(now)

    try:
        flag = gw.experiment_flag(cfg.experiment.flag, identity, traits)
    except Exception as exc:  # noqa: BLE001
        return Decision(identity, net_identity, default, False, None, f"Flagsmith error: {exc.__class__.__name__}: {exc}"), gw

    if not flag.exists:
        return Decision(identity, net_identity, default, False, None, f"flag {cfg.experiment.flag!r} not found"), gw
    if not flag.enabled:
        return Decision(identity, net_identity, default, False, None, f"flag {cfg.experiment.flag!r} is disabled"), gw
    try:
        p = pol.parse(flag.value, source="flagsmith", variant=flag.variant if flag.in_experiment else None)
    except pol.PolicyError as exc:
        # The SDK may already have sent the exposure; the doctor validates every variation up front.
        return Decision(identity, net_identity, default, False, None, f"flag value invalid: {exc}"), gw
    enrolled = flag.in_experiment
    note = f"experiment {flag.experiment_name!r}, variant {flag.variant}" if enrolled else "flag value (no running experiment)"
    return Decision(identity, net_identity, p, enrolled, first if enrolled else None, note), gw


def apply(cfg: Config, nft, ip: str, p: pol.Policy) -> float:
    """Apply a policy with nft. Returns the host-side duration used."""
    if p.mode == "allow":
        nft.release(ip)
        return 0.0
    seconds = cfg.scaled(p.seconds)
    nft.apply(ip, p.mode, seconds)
    return seconds


def handle_ban(cfg: Config, ip: str, *, hasher: Hasher, nft, state, gateway_factory,
               now: float | None = None, close_gateway: bool = True) -> Decision:
    """Decide, apply, record. Never raises for Flagsmith problems; falls back to the stock ban."""
    now = time.time() if now is None else now
    decision, gw = decide(cfg, hasher, ip, gateway_factory, now)
    try:
        apply(cfg, nft, normalise(ip), decision.policy)
    except Exception as exc:  # noqa: BLE001
        if decision.policy.mode != "ban" or decision.policy.seconds != cfg.policy.default_seconds:
            log.error("applying %s failed (%s); applying the stock ban instead", decision.policy.describe(), exc)
            decision = Decision(decision.identity, decision.net_identity,
                                pol.default_policy(cfg.policy.default_seconds), False, None,
                                f"apply failed: {exc}")
            apply(cfg, nft, normalise(ip), decision.policy)
        else:
            raise
    if state is not None:
        if decision.enrolled and decision.first_exposed is not None:
            state.record_exposure(decision.identity, net_identity=decision.net_identity,
                                  variant=decision.policy.variant, policy_json=decision.policy.to_json(),
                                  first_exposed=decision.first_exposed, now=now)
        state.log_decision(decision.identity, decision.policy.source, decision.policy.mode,
                           decision.policy.seconds, decision.policy.variant, decision.enrolled, at=now)
    if gw is not None and close_gateway:
        try:
            gw.close()  # delivers the exposure event before this short-lived process exits
        except Exception as exc:  # noqa: BLE001
            log.warning("could not flush events: %s", exc)
    return decision


def via_agent(socket_path: str, ip: str, timeout: float) -> dict | None:
    """Ask the running watcher to handle the ban (warm Flagsmith client). None if it is not there."""
    import socket as _s

    try:
        with _s.socket(_s.AF_UNIX, _s.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(socket_path)
            sock.sendall(json.dumps({"action": "ban", "ip": ip}).encode() + b"\n")
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        reply = json.loads(buf.decode())
        return reply if reply.get("ok") else None
    except (OSError, ValueError, AttributeError):
        return None


def summary_json(d: Decision) -> str:
    """One log line per decision. Contains the hashed identity only, never the address."""
    return json.dumps({
        "identity": d.identity,
        "source": d.policy.source,
        "mode": d.policy.mode,
        "seconds": d.policy.seconds,
        "variant": d.policy.variant,
        "enrolled": d.enrolled,
        "note": d.note,
    })
