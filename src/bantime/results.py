"""Read Flagsmith's own experiment results and reshape them for the report and the board.

Nothing here computes statistics. Lift, interval and chance to win are copied from
Flagsmith's results endpoint; the only arithmetic is sum / n to show a per-arm mean, which
is the same number Flagsmith's dashboard shows next to each arm.
"""

from __future__ import annotations

import time
from typing import Any

from bantime.admin import Admin
from bantime.provision import FLAG_AA, FLAG_MAIN, FLAG_NET, METRIC_GUESSES, METRIC_KNOCKS, METRIC_RETURNED

ORDER = ("main", "aa", "net24")
FLAGS = {"main": FLAG_MAIN, "aa": FLAG_AA, "net24": FLAG_NET}
TITLES = {
    "main": "Main experiment (unit: one IP)",
    "aa": "A/A run (two identical 10-minute bans)",
    "net24": "Independence check (unit: one /24)",
}
ARM_LABELS = {
    "main": {"control": "ban_10m (control)", "ban_24h": "ban_24h", "tarpit": "tarpit"},
    "net24": {"control": "ban_10m (control)", "ban_24h": "ban_24h", "tarpit": "tarpit"},
    "aa": {"control": "ban_10m (A, control)", "ban_10m_b": "ban_10m (B)"},
}
METRIC_ROLES = {METRIC_RETURNED: "primary", METRIC_KNOCKS: "secondary", METRIC_GUESSES: "secondary"}
MIN_IDENTITIES = 50     # Flagsmith shows no inference below this many identities per arm
MIN_CONVERSIONS = 5     # ... or below this many converters, for Occurrence metrics
def verdict(inference: dict | None) -> str:
    """Whether Flagsmith has computed inference. No winner label is derived: Flagsmith's API has
    no "winning" field, so the report and board quote chance to win, lift and interval only."""
    if inference is None or inference.get("chance_to_win") is None:
        return "collecting data"
    return "computed"

def _metric_meta(exp: dict) -> dict[int, dict]:
    return {m["metric"]: m for m in exp.get("metrics", [])}


def rollout_arm(exp: dict, option_keys: dict[int, str] | None = None) -> str | None:
    """The arm a completed experiment rolled out: "control", the variant's key when its option id
    is in option_keys, else None."""
    decision = exp.get("rollout_decision")
    if decision == "control":
        return "control"
    if decision == "variant" and exp.get("rollout_variant") is not None:
        return (option_keys or {}).get(exp["rollout_variant"])
    return None


def shape_experiment(key: str, exp: dict, results: dict | None, exposures: dict | None,
                     option_keys: dict[int, str] | None = None) -> dict:
    meta = _metric_meta(exp)
    labels = ARM_LABELS.get(key, {})
    out: dict[str, Any] = {
        "key": key,
        "title": TITLES.get(key, key),
        "flag": exp["feature"]["name"],
        "experiment_id": exp["id"],
        "name": exp["name"],
        "status": exp["status"],
        "started_at": exp.get("started_at"),
        "ended_at": exp.get("ended_at"),
        "rollout_decision": exp.get("rollout_decision"),
        "rollout_variant": exp.get("rollout_variant"),
        "rollout_arm": rollout_arm(exp, option_keys),
        "arm_labels": labels,
        "results_as_of": results.get("as_of") if results else None,
        "results_is_final": results.get("is_final") if results else None,
        "results_last_error_at": results.get("last_error_at") if results else None,
        "exposures_as_of": exposures.get("as_of") if exposures else None,
        "excluded_identities": None,
        "exposures_timeseries": [],
        "identities": {},
        "srm_p_value": None,
        "metrics": [],
    }
    if exposures and exposures.get("payload"):
        p = exposures["payload"]
        out["excluded_identities"] = p.get("excluded_identities")
        ts = (p.get("timeseries") or {}).get("points") or []
        out["exposures_timeseries"] = [{"bucket": pt["bucket"], "new_identities": pt["new_identities"]} for pt in ts]
    if results and results.get("payload"):
        p = results["payload"]
        out["srm_p_value"] = p.get("srm_p_value")
        if not out["exposures_timeseries"]:
            ts = (p.get("exposures_timeseries") or {}).get("points") or []
            out["exposures_timeseries"] = [{"bucket": pt["bucket"], "new_identities": pt["new_identities"]} for pt in ts]
        for m in p.get("metrics", []):
            mm = meta.get(m["metric_id"], {})
            name = mm.get("metric_name", str(m["metric_id"]))
            variants = {}
            for v, st in (m.get("variants") or {}).items():
                n = st.get("n") or 0
                variants[v] = {"n": n, "sum": st.get("sum"), "mean": (st.get("sum") or 0) / n if n else None}
                out["identities"][v] = max(out["identities"].get(v, 0), n)
            inference = {}
            for v, inf in (m.get("inference") or {}).items():
                inference[v] = None if inf is None else {
                    "lift": inf.get("lift"), "ci_low": inf.get("ci_low"), "ci_high": inf.get("ci_high"),
                    "chance_to_win": inf.get("chance_to_win"), "verdict": verdict(inf)}
            for v in variants:
                if v != "control" and v not in inference:
                    inference[v] = None
            ts = m.get("conversions_timeseries")
            out["metrics"].append({
                "metric_id": m["metric_id"],
                "name": name,
                "role": METRIC_ROLES.get(name, "secondary"),
                "aggregation": mm.get("aggregation"),
                "direction": mm.get("direction"),
                "expected_direction": mm.get("expected_direction"),
                "variants": variants,
                "inference": inference,
                "conversions_timeseries": (ts or {}).get("points") if ts else None,
            })
        out["metrics"].sort(key=lambda m: (m["role"] != "primary", m["name"]))
    return out


def fetch(admin: Admin, env_key: str, project_id: int, *, refresh: bool = False, wait: float = 90,
          say=lambda *_: None) -> dict:
    """Everything the report and the board show, straight from Flagsmith."""
    out: dict[str, Any] = {"source": "flagsmith", "fetched_at_epoch": int(time.time()), "experiments": {},
                           "refresh": {}}
    for key in ORDER:
        feat = admin.find_feature(project_id, FLAGS[key])
        if feat is None:
            continue
        exp = admin.latest_experiment(env_key, feat["id"])
        if exp is None:
            continue
        exp = admin.experiment(env_key, exp["id"])
        if refresh and exp["status"] != "created":
            before_r = admin.computed(env_key, exp["id"], "results")
            before_e = admin.computed(env_key, exp["id"], "exposures")
            acc_e, msg_e = admin.refresh(env_key, exp["id"], "exposures")
            acc_r, msg_r = admin.refresh(env_key, exp["id"], "results")
            out["refresh"][key] = {"exposures": msg_e, "results": msg_r}
            say(f"{key}: exposures {msg_e}; results {msg_r}")
            # The shared task queue can lag or drop a refresh: only trust numbers whose as_of moved.
            for what, acc, before in (("exposures", acc_e, before_e), ("results", acc_r, before_r)):
                prev = (before or {}).get("as_of")
                if acc:
                    now = admin.wait_computed(env_key, exp["id"], what, prev, wait)
                    moved = bool(now and now.get("as_of") and now.get("as_of") != prev)
                else:
                    moved = False
                out["refresh"][key][f"{what}_as_of_moved"] = moved
                if acc and not moved:
                    say(f"{key}: {what} as_of did not move within {wait:.0f}s; numbers may be stale")
        results = admin.computed(env_key, exp["id"], "results") if exp["status"] != "created" else None
        exposures = admin.computed(env_key, exp["id"], "exposures") if exp["status"] != "created" else None
        keys = admin.mv_option_keys(project_id, feat["id"]) if exp.get("rollout_variant") is not None else None
        out["experiments"][key] = shape_experiment(key, exp, results, exposures, keys)
    return out


def aa_status(shaped: dict) -> dict:
    """The A/A run, quoted from Flagsmith. Both arms apply the same ban, so any difference is
    noise; the numbers are shown without a verdict."""
    aa = shaped.get("experiments", {}).get("aa")
    if not aa:
        return {"state": "missing", "text": "No A/A experiment found.", "values": []}
    values = []
    for m in aa["metrics"]:
        for v, inf in m["inference"].items():
            if inf is not None:
                values.append({"metric": m["name"], "arm": v, "chance_to_win": inf["chance_to_win"],
                               "lift": inf["lift"], "ci_low": inf["ci_low"], "ci_high": inf["ci_high"]})
    if not values:
        return {"state": "collecting", "text": "Collecting data: Flagsmith has not computed inference for the A/A arms yet.",
                "values": []}
    parts = [f"{x['metric']}: chance to win {x['chance_to_win'] * 100:.1f}%, lift {x['lift'] * 100:+.1f}% "
             f"({x['ci_low'] * 100:+.1f}% to {x['ci_high'] * 100:+.1f}%)" for x in values]
    return {"state": "computed",
            "text": "Two identical 10-minute-ban arms, as Flagsmith reports them: " + "; ".join(parts) + ".",
            "values": values}

# ---------------------------------------------------------------- provenance, policies, reconciliation
def provenance(label: str | None) -> str:
    """"planted" if the label says so, else "lab" if it says lab, else "live"."""
    low = (label or "").lower()
    if "planted" in low:
        return "planted"
    if "lab" in low:
        return "lab"
    return "live"


def arm_policies(key: str) -> dict[str, str]:
    """The flag value each arm serves, as `bantime setup` creates it (configured, not read back)."""
    from bantime.provision import CONTROL_JSON, SPECS

    spec = SPECS.get(key)
    if spec is None:
        return {}
    return {"control": CONTROL_JSON, **spec.options}


RECON_ABSOLUTE = 2
RECON_RELATIVE = 0.01
RECONCILIATION_TOLERANCE = {"absolute": RECON_ABSOLUTE, "relative": RECON_RELATIVE,
                            "rule": "abs(diff) <= max(absolute, relative * host_sent)"}
METRIC_EVENTS = {METRIC_RETURNED: ("returned", "returned"), METRIC_KNOCKS: ("knock", "knocks"),
                 METRIC_GUESSES: ("guess", "guesses")}
HOST_ARM_ALIASES = {"ban_10m": "control"}


def _within(diff: float | None, host_sent: int | None, complete: bool) -> bool | None:
    if diff is None or host_sent is None or not complete:
        return None
    return abs(diff) <= max(RECON_ABSOLUTE, RECON_RELATIVE * host_sent)


def _row(metric: str, event: str, arm: str, basis: str, fs: float | None, host: int | None,
         source: str | None, n_hosts: int, complete: bool, comparable: bool = True) -> dict:
    """comparable=False: the two numbers do not count the same thing, so no tolerance verdict."""
    diff = None if fs is None or host is None else fs - host
    return {"metric": metric, "event": event, "arm": arm, "basis": basis, "flagsmith_sum": fs,
            "host_sent": host, "host_source": source, "hosts_reporting": n_hosts, "host_complete": complete,
            "comparable": comparable, "diff": diff,
            "within_tolerance": _within(diff, host, complete) if comparable else None}


def _dropped_uncertain(hosts: list[dict]) -> int | None:
    """Events the hosts' at-most-once sender gave up on (event_delivery.dropped_uncertain), or
    None when no host reports it."""
    vals = [(h.get("event_delivery") or {}).get("dropped_uncertain") for h in hosts]
    vals = [int(v) for v in vals if isinstance(v, (int, float))]
    return sum(vals) if vals else None


def _explain(row: dict, dropped: int | None) -> str | None:
    """A per-arm NO where Flagsmith is low by no more than the events the hosts dropped. The
    verdict stays NO (those events are lost); this only says where they went."""
    if row["within_tolerance"] is not False or row["diff"] is None or row["diff"] >= 0 or not dropped:
        return None
    if -row["diff"] > dropped:
        return None
    return (f"explained: {dropped} events dropped by the at-most-once sender "
            "(never sent twice, so Flagsmith can only be low)")


def reconcile(exp: dict, hosts: list[dict]) -> list[dict]:
    """Flagsmith's event sums beside the host-side counts, per metric and arm, plus one row per
    metric across arms from the hosts' delivery counters. Subtraction only.

    An Occurrence sum counts each converting identity once, but every host sends its own
    `returned` for an identity it saw return. With more than one host on the flag the host count
    can exceed Flagsmith's sum by design, so those rows are marked comparable=False and get no
    tolerance verdict. Count metrics, and Occurrence with one host, are compared as before."""
    complete = not any(h.get("reachable") is False for h in hosts)
    mine = [h for h in hosts if h.get("reachable", True) is not False and h.get("flag") == exp.get("flag")]
    rows: list[dict] = []
    for m in exp.get("metrics", []):
        if m["name"] not in METRIC_EVENTS:
            continue
        event, field = METRIC_EVENTS[m["name"]]
        occurrence = m.get("aggregation") == "occurrence"
        fs_arms = {v: st.get("sum") for v, st in m["variants"].items()}
        host_arms: dict[str, int] = {}
        per_arm_hosts = 0
        for h in mine:
            pal = h.get("per_arm_local")
            if not isinstance(pal, dict):
                continue
            per_arm_hosts += 1
            for v, counts in pal.items():
                arm = v if v in fs_arms else HOST_ARM_ALIASES.get(v, v)
                host_arms[arm] = host_arms.get(arm, 0) + int((counts or {}).get(field) or 0)
        arms = sorted(set(fs_arms) | set(host_arms), key=lambda v: (v != "control", v))
        dropped = _dropped_uncertain(mine)
        for v in arms:
            host = host_arms.get(v, 0) if per_arm_hosts else None
            row = _row(m["name"], event, v, "per_arm", fs_arms.get(v), host,
                       "per_arm_local" if per_arm_hosts else None, per_arm_hosts, complete,
                       comparable=not (occurrence and per_arm_hosts > 1))
            row["explanation"] = _explain(row, dropped)
            rows.append(row)
        total, sources, n = 0, set(), 0
        for h in mine:
            ed = h.get("event_delivery")
            if isinstance(ed, dict) and isinstance(ed.get("by_event"), dict):
                total += int(ed["by_event"].get(event) or 0)
                sources.add("event_delivery.by_event")
                n += 1
            elif isinstance((h.get("counters") or {}).get("events_sent"), dict):
                total += int(h["counters"]["events_sent"].get(event) or 0)
                sources.add("counters.events_sent")
                n += 1
        known = [s for s in fs_arms.values() if s is not None]
        fs_total = sum(known) if known else None
        rows.append(_row(m["name"], event, "all", "all_arms", fs_total, total if n else None,
                         "+".join(sorted(sources)) if sources else None, n, complete,
                         comparable=not (occurrence and n > 1)))
    return rows


def annotate(shaped: dict, hosts: list[dict], label: str) -> dict:
    """Add provenance, configured arm policies and reconciliation to each shaped experiment."""
    prov = provenance(label)
    for key, exp in shaped.get("experiments", {}).items():
        exp["provenance"] = prov
        exp["arm_policies"] = arm_policies(key)
        exp["reconciliation"] = reconcile(exp, hosts)
        exp["reconciliation_tolerance"] = dict(RECONCILIATION_TOLERANCE)
    return shaped
