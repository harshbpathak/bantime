"""Host-side status: what one protected server reports about itself (never addresses).

Everything here is labelled `"source": "host"`; the experiment's statistics come only from
Flagsmith's results endpoint (see results.py).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from bantime import __version__


def read_tarpit(cfg) -> dict | None:
    p = Path(cfg.watcher.status_file).with_name("tarpit.json")
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def independence(state) -> dict:
    """How many exposed identities share a /24 (IPv4) or /64 (IPv6) on this host."""
    groups = state.net_groups()
    sizes = [n for _net, n in groups]
    total = sum(sizes)
    return {
        "identities": total,
        "networks": len(sizes),
        "largest_network": max(sizes, default=0),
        "identities_sharing_a_network": sum(n for n in sizes if n > 1),
        "share_sharing": (sum(n for n in sizes if n > 1) / total) if total else None,
        "histogram": {str(k): sizes.count(k) for k in sorted(set(sizes))},
    }


def host_status(cfg, agent=None) -> dict:
    now = time.time()
    hour = 3600.0 / cfg.policy.time_scale
    out: dict = {
        "source": "host",
        "version": __version__,
        "host_group": cfg.experiment.host_group,
        "flag": cfg.experiment.flag,
        "unit": cfg.experiment.unit,
        "namespace": cfg.experiment.namespace,
        "mode": cfg.experiment.mode,
        "time_scale": cfg.policy.time_scale,
        "host_seconds_per_hour": hour,
        "return_window_host_seconds": cfg.return_window_host,
        "tarpit": read_tarpit(cfg),
    }
    if agent is not None:
        p = agent.p
        out.update({
            "uptime_seconds": round(now - agent.started, 1),
            "knock_source": agent.knock_source,
            "flagsmith_document_loaded": getattr(p.gateway, "document_loaded", None),
            "event_delivery": (vars(p.gateway.sender.stats) if getattr(p.gateway, "sender", None) else None),
            "killswitch": {"on": p.killed, "checked_at_age": None if agent.killswitch_checked is None
                           else round(now - agent.killswitch_checked, 1), "error": agent.killswitch_error},
            "counters": {
                "knocks_seen": p.counters.knocks_seen,
                "knocks_unexposed": p.counters.knocks_unexposed,
                "knocks_trusted": p.counters.knocks_trusted,
                "guesses_seen": p.counters.guesses_seen,
                "events_sent": dict(p.counters.sent),
                "suppressed_killswitch": p.counters.suppressed_killswitch,
                "replayed": p.counters.replayed,
                "send_errors": p.counters.send_errors,
                "pending_identities": len(p.pending),
            },
            "per_arm_local": p.state.per_arm(),
            "decisions": p.state.decision_counts(),
            "arrivals_per_hour": [n for _b, n in p.state.arrivals_per_bucket(hour)],
            "independence": independence(p.state),
            "nft": agent.nft.counts() if agent.nft is not None else None,
        })
    return out
