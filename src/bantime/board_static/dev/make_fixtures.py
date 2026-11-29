"""Write the board's dev fixtures (board_static/dev/*.json). Dev only; board.py never serves them.

Every number here is synthetic and deliberately looks it (111, 222, 0.1111...). The shape follows
board.py BoardData.build() and results.shape_experiment(); the optional fields (mode,
snapshot_of, provenance, reconciliation, reconciliation_tolerance) follow the planned contract.
`_fixture` is read only by board.js in ?fixture mode, to place times relative to now.

    python src/bantime/board_static/dev/make_fixtures.py
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABELS3 = {"control": "ban_10m (control)", "ban_24h": "ban_24h", "tarpit": "tarpit"}
LABELS_AA = {"control": "ban_10m (A, control)", "ban_10m_b": "ban_10m (B)"}
TITLES = {"main": "Main experiment (unit: one IP)", "aa": "A/A run (two identical 10-minute bans)",
          "net24": "Independence check (unit: one /24)", "planted": "Planted positive control (lab, unit: one IP)"}
FLAGS = {"main": "bantime_ssh_offender_policy", "aa": "bantime_ssh_offender_policy_aa",
         "net24": "bantime_ssh_offender_policy_net24", "planted": "bantime_ssh_offender_policy_planted"}
AS_OF = "2000-01-01T00:00:00+00:00"   # rebased by _fixture.as_of_ago_s


def variants(ids: dict, sums: dict) -> dict:
    return {v: {"n": n, "sum": float(sums[v]), "mean": sums[v] / n if n else None} for v, n in ids.items()}


def inf(lift, lo, hi, ctw):
    return {"lift": lift, "ci_low": lo, "ci_high": hi, "chance_to_win": ctw, "verdict": "computed"}


def experiment(key, ids, returned, inference, *, status="running", knocks=None, provenance=None, hours=12, **extra):
    arms = list(ids)
    metrics = [{"metric_id": 1, "name": "bantime_returned", "role": "primary", "aggregation": "occurrence",
                "direction": "down", "expected_direction": "decrease", "variants": variants(ids, returned),
                "inference": inference, "conversions_timeseries": None}]
    if knocks:
        metrics.append({"metric_id": 2, "name": "bantime_knocks", "role": "secondary", "aggregation": "count",
                        "direction": "down", "expected_direction": "decrease", "variants": variants(ids, knocks),
                        "inference": {v: None for v in arms if v != "control"}, "conversions_timeseries": None})
    ts = []
    for hr in range(hours):
        ts.append({"bucket": hr, "new_identities": {v: (ids[v] // hours) + (1 if hr % 3 == i else 0) for i, v in enumerate(arms)}})
    e = {
        "key": key, "title": TITLES[key], "flag": FLAGS[key], "experiment_id": {"main": 101, "aa": 102, "net24": 103, "planted": 104}[key],
        "name": f"bantime {key} FIXTURE", "status": status, "started_at": AS_OF, "ended_at": None,
        "rollout_decision": None, "rollout_variant": None,
        "arm_labels": LABELS_AA if key == "aa" else LABELS3,
        "results_as_of": AS_OF, "results_is_final": False, "results_last_error_at": None, "exposures_as_of": AS_OF,
        "excluded_identities": 1, "exposures_timeseries": ts, "identities": dict(ids), "srm_p_value": None,
        "metrics": metrics,
    }
    if provenance:
        e["provenance"] = provenance
    e.update(extra)
    return e


def host(i, flag, unit, *, ident=111, nets=99, largest=3, tarpit_open=11, peak=22, kill=False, time_scale=1.0, group="production"):
    return {
        "source": "host", "version": "0.1.0", "host_group": group, "flag": flag, "unit": unit, "namespace": "",
        "mode": "local", "time_scale": time_scale, "host_seconds_per_hour": 3600.0 / time_scale,
        "return_window_host_seconds": 86400.0 / time_scale,
        "tarpit": {"source": "host", "open_sockets": tarpit_open, "peak_open_sockets": peak, "accepted": 333, "rejected_full": 0,
                   "rejected_per_source": 0, "closed": 322, "held_seconds_total": 4444.4, "longest_open_seconds": 555.5,
                   "bytes_sent": 66666, "max_clients": 1024, "max_per_source": 16, "uptime_seconds": 7777.7},
        "uptime_seconds": 7777.7, "knock_source": "nflog", "flagsmith_document_loaded": True,
        "event_delivery": {"queued": 999, "delivered": 999, "dropped_uncertain": 0, "dropped_rejected": 0, "dropped_overflow": 0,
                           "retried_batches": 1, "by_event": {}},
        "killswitch": {"on": kill, "checked_at_age": 1.1, "error": None},
        "counters": {"knocks_seen": 1111, "knocks_unexposed": 111, "knocks_trusted": 0, "guesses_seen": 2222,
                     "events_sent": {"knock": 999}, "suppressed_killswitch": 0, "replayed": 1, "send_errors": 0, "pending_identities": 1},
        "per_arm_local": {}, "decisions": {"flagsmith": ident}, "arrivals_per_hour": [11, 11, 11],
        "independence": {"identities": ident, "networks": nets, "largest_network": largest, "identities_sharing_a_network": 12,
                         "share_sharing": 0.1111, "histogram": {"1": 88, "2": 6}},
        "nft": {"ban4": 11, "ban6": 0, "tarpit4": 11, "tarpit6": 0},
        "reachable": True, "name": f"host {i}",
    }


def payload(experiments, *, label="live", hosts=None, error=None, note="FIXTURE: synthetic numbers for layout checks only.",
            ages=(20, 600), aa_state="collecting", **top):
    hosts = hosts if hosts is not None else [host(1, FLAGS["main"], "ip"), host(2, FLAGS["aa"], "ip", ident=105, nets=55),
                                              host(3, FLAGS["net24"], "net24", ident=33, nets=33, largest=1)]
    d = {
        "version": "0.1.0", "data_source": label, "note": note, "generated_epoch": 946684800,
        "thresholds": {"min_identities_per_arm": 50, "min_conversions": 5, "win_probability": 0.95},
        "experiments": {e["key"]: e for e in experiments},
        "aa": {"state": aa_state, "text": "FIXTURE A/A text.", "values": []},
        "hosts": hosts,
        "tarpit_open_sockets_total": sum(h["tarpit"]["open_sockets"] for h in hosts if h.get("reachable")),
        "tarpit_peak_open_sockets_max": max([h["tarpit"]["peak_open_sockets"] for h in hosts if h.get("reachable")] or [0]),
        "error": error, "mode": "live", "snapshot_of": None, "provenance": "lab" if "lab" in label else "live",
        "reconciliation_tolerance": TOL, "hosts_unreachable": sum(1 for h in hosts if not h.get("reachable")),
        "_fixture": {"generated_ago_s": ages[0], "as_of_ago_s": ages[1], "bucket_hours_ago": 12},
    }
    d.update(top)
    return d


TOL = {"absolute": 2, "relative": 0.01, "rule": "abs(diff) <= max(absolute, relative * host_sent)"}
EVENT = {"bantime_returned": "returned", "bantime_knocks": "knock", "bantime_guesses": "guess"}


def recon(rows, complete=True):
    out = []
    for m, a, f, h in rows:
        diff = None if f is None or h is None else f - h
        ok = None if diff is None or not complete else abs(diff) <= max(TOL["absolute"], TOL["relative"] * h)
        out.append({"metric": m, "event": EVENT[m], "arm": a, "basis": "all_arms" if a == "all" else "per_arm",
                    "flagsmith_sum": f, "host_sent": h,
                    "host_source": "event_delivery.by_event" if a == "all" else "per_arm_local",
                    "hosts_reporting": 1, "host_complete": complete, "diff": diff, "within_tolerance": ok})
    return out


IDS3 = {"control": 111, "ban_24h": 122, "tarpit": 133}
IDS3_SMALL = {"control": 33, "ban_24h": 44, "tarpit": 22}
COLLECT_MAIN = experiment("main", IDS3_SMALL, {"control": 3, "ban_24h": 2, "tarpit": 1}, {"ban_24h": None, "tarpit": None},
                          knocks={"control": 333, "ban_24h": 222, "tarpit": 111})
COMPUTED_MAIN = experiment("main", IDS3, {"control": 44, "ban_24h": 33, "tarpit": 11},
                           {"ban_24h": inf(-0.1111, -0.3333, 0.1111, 0.7777), "tarpit": inf(-0.6666, -0.8888, -0.4444, 0.9999)},
                           knocks={"control": 4444, "ban_24h": 3333, "tarpit": 1111},
                           reconciliation=recon([("bantime_returned", "control", 44, 44), ("bantime_returned", "ban_24h", 33, 33),
                                                 ("bantime_returned", "tarpit", 11, 11), ("bantime_returned", "all", 88, 88),
                                                 ("bantime_knocks", "all", 8888, 8887)]),
                           reconciliation_tolerance=TOL)
AA_COLLECT = experiment("aa", {"control": 44, "ban_10m_b": 55}, {"control": 2, "ban_10m_b": 3}, {"ban_10m_b": None})
AA_COMPUTED = experiment("aa", {"control": 111, "ban_10m_b": 111}, {"control": 22, "ban_10m_b": 22},
                         {"ban_10m_b": inf(0.0101, -0.2222, 0.2525, 0.4949)})
NET_COLLECT = experiment("net24", {"control": 11, "ban_24h": 11, "tarpit": 11}, {"control": 9, "ban_24h": 8, "tarpit": 9},
                         {"ban_24h": None, "tarpit": None})
NET_COMPUTED = experiment("net24", {"control": 55, "ban_24h": 66, "tarpit": 77}, {"control": 22, "ban_24h": 22, "tarpit": 11},
                          {"ban_24h": inf(-0.0909, -0.4444, 0.3333, 0.6666), "tarpit": inf(-0.5555, -0.7777, -0.1111, 0.9898)})
PLANTED = experiment("planted", {"control": 222, "ban_24h": 222, "tarpit": 222}, {"control": 111, "ban_24h": 111, "tarpit": 22},
                     {"ban_24h": inf(0.0, -0.1515, 0.1515, 0.5), "tarpit": inf(-0.8, -0.8787, -0.7070, 0.9999)}, provenance="planted")

c = copy.deepcopy
FIXTURES = {
    "collecting": payload([c(COLLECT_MAIN), c(AA_COLLECT), c(NET_COLLECT)]),
    "computed": payload([c(COMPUTED_MAIN), c(AA_COMPUTED), c(NET_COMPUTED)], mode="live", aa_state="computed"),
    "lab": payload([dict(c(COMPUTED_MAIN), provenance="lab"), dict(c(AA_COLLECT), provenance="lab"), dict(c(NET_COLLECT), provenance="lab")],
                   label="lab simulation", hosts=[host(1, FLAGS["main"], "ip", time_scale=360.0, group="staging")]),
    "planted": payload([dict(c(PLANTED), key="main", title=TITLES["main"], flag=FLAGS["main"])],
                       label="lab simulation, planted positive control", provenance="planted"),
    "snapshot": payload([c(COMPUTED_MAIN), c(AA_COMPUTED), c(NET_COMPUTED)], mode="snapshot",
                        snapshot_of={"label": "FIXTURE report", "results_as_of": {"main": AS_OF, "aa": AS_OF, "net24": AS_OF},
                                     "generated_epoch": 946684800}, ages=(86400 * 3, 86400 * 3), aa_state="computed"),
    "stale": payload([c(COLLECT_MAIN), c(AA_COLLECT)], ages=(1800, 3 * 3600)),
    "flagsmith-error": payload([c(COLLECT_MAIN), c(AA_COLLECT)], ages=(400, 7200),
                               error="Could not reach Flagsmith (ConnectionError). Showing the last good data, if any."),
    "flagsmith-error-empty": {"experiments": {}, "hosts": [], "aa": None, "data_source": "live", "mode": "live", "snapshot_of": None,
                              "provenance": "live", "reconciliation_tolerance": TOL,
                              "error": "Could not reach Flagsmith (ConnectionError). Showing the last good data, if any."},
    "no-experiment": payload([], aa_state="missing", hosts=[]),
    "not-started": payload([experiment("main", {}, {}, {}, status="created", results_as_of=None, exposures_as_of=None,
                                       exposures_timeseries=[], metrics=[])]),
    "no-identities": payload([experiment("main", {}, {}, {}, exposures_timeseries=[], metrics=[])]),
    "killswitch": payload([c(COLLECT_MAIN), c(AA_COLLECT)],
                          hosts=[host(1, FLAGS["main"], "ip", kill=True, tarpit_open=0), host(2, FLAGS["aa"], "ip", kill=True, tarpit_open=0)]),
    "completed": payload([dict(c(COMPUTED_MAIN), status="completed", results_is_final=True, ended_at=AS_OF,
                               rollout_decision="rolled_out", rollout_variant="tarpit"), c(AA_COMPUTED)], aa_state="computed"),
    "hosts-unreachable": payload([c(COLLECT_MAIN)], hosts=[host(1, FLAGS["main"], "ip"),
                                                          {"reachable": False, "error": "ConnectTimeout", "name": "host 2"},
                                                          {"reachable": False, "error": "ConnectionError", "name": "host 3"}]),
    "reconciliation-off": payload([dict(c(COMPUTED_MAIN), reconciliation=recon([
        ("bantime_returned", "control", 44, 44), ("bantime_returned", "tarpit", 11, 11),
        ("bantime_knocks", "control", 4444, 1111), ("bantime_knocks", "tarpit", 1111, 999), ("bantime_knocks", "all", 5555, None)]))],
        aa_state="missing"),
}
# not-started / no-identities: drop the per-metric data entirely, as shape_experiment does
for k in ("not-started", "no-identities"):
    for e in FIXTURES[k]["experiments"].values():
        e["identities"] = {}

if __name__ == "__main__":
    for name, d in FIXTURES.items():
        (HERE / f"{name}.json").write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
        print("wrote", name)
