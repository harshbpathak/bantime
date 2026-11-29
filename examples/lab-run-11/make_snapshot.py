"""Build board.json for lab run 11 from the numbers recorded in the README's lab block.

Lab run 11 is the one full lab report captured from Flagsmith (see README, "Lab simulation").
Its raw report.json was not kept with the repository (`.run/` held keys and the lab salt), so
this script re-enters only the figures the README quotes from that report:

- identities and `returned` per arm for the main, A/A and /24 experiments (Flagsmith),
- Flagsmith's inference, which was "collecting data" for every arm (so every inference is null),
- the host-side table (exposed identities, distinct /24s, largest /24, tarpit peak sockets).

Knock and guess sums from run 11 are left out on purpose: duplicate event rows inflated them.
Anything the README does not state (experiment ids, names, status, timestamps) is null.

    python examples/lab-run-11/make_snapshot.py      # writes examples/lab-run-11/board.json
    bantime board --snapshot examples/lab-run-11/board.json
"""

from __future__ import annotations

import json
from pathlib import Path

from bantime.board import payload

LABEL = "lab simulation, lab run 11"
NOTE = ("Scripted bots in Docker, time compressed (1 real hour = 10 s). Identities and returns as "
        "recorded in the README from Flagsmith's results; knock and guess sums omitted (inflated).")

POLICY_10M = json.dumps({"mode": "ban", "seconds": 600})
POLICY_24H = json.dumps({"mode": "ban", "seconds": 86400})
POLICY_TARPIT = json.dumps({"mode": "tarpit", "seconds": 86400})


def experiment(key: str, title: str, flag: str, arms: dict[str, tuple[str, int, int]]) -> dict:
    """arms: variant -> (label, identities, returned)."""
    variants = {v: {"n": n, "sum": r, "mean": r / n} for v, (_l, n, r) in arms.items()}
    return {
        "key": key, "title": title, "flag": flag,
        "experiment_id": None, "name": None, "status": None,
        "started_at": None, "ended_at": None,
        "rollout_decision": None, "rollout_variant": None,
        "arm_labels": {v: label for v, (label, _n, _r) in arms.items()},
        "results_as_of": None, "results_is_final": None, "results_last_error_at": None,
        "exposures_as_of": None, "excluded_identities": None, "exposures_timeseries": [],
        "identities": {v: n for v, (_l, n, _r) in arms.items()},
        "srm_p_value": None,
        "metrics": [{
            "metric_id": None, "name": "bantime_returned", "role": "primary",
            "aggregation": "occurrence", "direction": "lower_is_better", "expected_direction": "decrease",
            "variants": variants,
            "inference": {v: None for v in arms if v != "control"},
            "conversions_timeseries": None,
        }],
    }


def host(name: str, group: str | None, flag: str, unit: str, ids: int, nets: int, largest: int, peak: int) -> dict:
    return {
        "source": "host", "name": name, "reachable": True,
        "host_group": group, "flag": flag, "unit": unit, "time_scale": 360.0,
        "tarpit": {"peak_open_sockets": peak, "open_sockets": 0},
        "independence": {"identities": ids, "networks": nets, "largest_network": largest},
    }


def build() -> dict:
    main = experiment("main", "Main experiment (unit: one IP)", "bantime_ssh_offender_policy", {
        "control": ("ban_10m (control)", 115, 3),
        "ban_24h": ("ban_24h", 124, 2),
        "tarpit": ("tarpit", 113, 0),
    })
    main["arm_policies"] = {"control": POLICY_10M, "ban_24h": POLICY_24H, "tarpit": POLICY_TARPIT}
    aa = experiment("aa", "A/A check (two identical 10-minute bans)", "bantime_ssh_offender_policy_aa", {
        "control": ("ban_10m (A, control)", 47, 2),
        "ban_10m_b": ("ban_10m (B)", 58, 3),
    })
    aa["arm_policies"] = {"control": POLICY_10M, "ban_10m_b": POLICY_10M}
    net24 = experiment("net24", "/24 check (unit: one /24 network)", "bantime_ssh_offender_policy_net24", {
        "control": ("ban_10m (control)", 8, 7),
        "ban_24h": ("ban_24h", 7, 5),
        "tarpit": ("tarpit", 9, 8),
    })
    net24["arm_policies"] = dict(main["arm_policies"])
    shaped = {"experiments": {"main": main, "aa": aa, "net24": net24}}
    hosts = [
        # edge-1 is missing from the run 11 capture (README); only these three were recorded.
        host("edge-2 (staging)", "staging", "bantime_ssh_offender_policy", "ip", 187, 81, 5, 6),
        host("edge-aa", None, "bantime_ssh_offender_policy_aa", "ip", 105, 48, 5, 0),
        host("edge-net", None, "bantime_ssh_offender_policy_net24", "net24", 24, 24, 1, 5),
    ]
    return payload(shaped, hosts, LABEL, NOTE, mode="snapshot")


if __name__ == "__main__":
    from bantime.report import blog_table, share_card

    here = Path(__file__).parent
    board = build()
    (here / "board.json").write_text(json.dumps(board, indent=2) + "\n", encoding="utf-8")
    shaped = {"experiments": board["experiments"]}
    (here / "share-card.svg").write_text(share_card(shaped, LABEL), encoding="utf-8")
    (here / "results.md").write_text(blog_table(shaped) + "\n", encoding="utf-8")
    print(f"wrote board.json, share-card.svg and results.md in {here}")
