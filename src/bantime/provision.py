"""`bantime setup`: create everything Bantime needs in Flagsmith, from nothing, by API.

Idempotent: re-running finds what exists and adds only what is missing.

    project / environment / server-side key / "Flagsmith database" warehouse connection
    flags     bantime_ssh_offender_policy        main experiment, unit = one IP
              bantime_ssh_offender_policy_aa     A/A run: two identical 10-minute-ban arms
              bantime_ssh_offender_policy_net24  independence check, unit = one /24
              bantime_kill_switch                boolean; on = every host back to the stock ban
    metrics   bantime_returned  Occurrence, lower is better   (primary)
              bantime_knocks    Count, lower is better        (secondary)
              bantime_guesses   Count, lower is better        (secondary)
    segments  trusted-networks    identities whose /24 is on the owner's trusted list
              production-servers  identities first seen by hosts in the "production" group,
                                  which is every host on the default group
    overrides trusted-networks -> {"mode": "allow"} on every policy flag, created before the
              experiments start, so it outranks the experiment's own override
    experiments  one per policy flag, created (and optionally started)
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field

from bantime import policy as pol
from bantime.admin import Admin, AdminError
from bantime.identity import net_identity

FLAG_MAIN = "bantime_ssh_offender_policy"
FLAG_AA = "bantime_ssh_offender_policy_aa"
FLAG_NET = "bantime_ssh_offender_policy_net24"
FLAG_KILL = "bantime_kill_switch"

METRIC_RETURNED = "bantime_returned"
METRIC_KNOCKS = "bantime_knocks"
METRIC_GUESSES = "bantime_guesses"

SEG_TRUSTED = "trusted-networks"
SEG_PRODUCTION = "production-servers"

CONTROL_JSON = json.dumps(pol.ARMS["ban_10m"])
ALLOW_JSON = json.dumps({"mode": "allow"})
TRAIT_NET_PLAIN = "bt_net_plain"
IN_CHUNK = 20  # hashes per IN condition (Flagsmith caps a condition value's length)


@dataclass(frozen=True)
class ExperimentSpec:
    key: str
    flag: str
    title: str
    unit: str
    options: dict[str, str]
    weights: dict[str, float]
    hypothesis: str


SPECS = {
    "main": ExperimentSpec(
        "main", FLAG_MAIN, "Which ban makes SSH bots go away", "ip",
        {"ban_24h": json.dumps(pol.ARMS["ban_24h"]), "tarpit": json.dumps(pol.ARMS["tarpit"])},
        {"ban_24h": 33.33, "tarpit": 33.33},
        "Compared with fail2ban's stock 10-minute ban (control), a 24-hour ban or an endless "
        "tarpit lowers the share of attacking IPs that make a new SSH connection attempt to any "
        "host more than 24 hours after their first exposure (bantime_returned). Unit: one source "
        "IP, sent as a salted hash. Secondary: knocks and password guesses per IP.",
    ),
    "aa": ExperimentSpec(
        "aa", FLAG_AA, "A/A: two identical 10-minute bans", "ip",
        {"ban_10m_b": CONTROL_JSON},
        {"ban_10m_b": 50.0},
        "A/A run. Both arms apply the same 10-minute ban, so any 'winner' here is noise. Run on "
        "its own host and flag so its identities never enter the main experiment.",
    ),
    "net24": ExperimentSpec(
        "net24", FLAG_NET, "Independence check: one unit per /24", "net24",
        {"ban_24h": json.dumps(pol.ARMS["ban_24h"]), "tarpit": json.dumps(pol.ARMS["tarpit"])},
        {"ban_24h": 33.33, "tarpit": 33.33},
        "Same comparison as the main experiment, but every address in one /24 shares an "
        "identity and a policy, so co-located botnet addresses count once.",
    ),
}


@dataclass
class SetupResult:
    project_id: int
    environment_key: str
    environment_id: int
    server_key: str
    flags: dict[str, int] = field(default_factory=dict)
    options: dict[str, dict[str, int]] = field(default_factory=dict)
    metrics: dict[str, int] = field(default_factory=dict)
    segments: dict[str, int] = field(default_factory=dict)
    experiments: dict[str, dict] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)


def trusted_net_hashes(salt: bytes, cidrs: list[str]) -> list[str]:
    """Hashed /24 identities covering each trusted CIDR (no namespace). Capped at /16 per entry."""
    out: list[str] = []
    for c in cidrs:
        net = ipaddress.ip_network(c, strict=False)
        if net.version != 4:
            continue  # IPv6 trusted ranges are enforced on the host; the segment covers IPv4
        if net.prefixlen < 16:
            raise ValueError(f"{c}: trusted ranges wider than /16 are not synced to Flagsmith; split it")
        if net.prefixlen >= 24:
            out.append(net_identity(salt, str(net.network_address)))
        else:
            for sub in net.subnets(new_prefix=24):
                out.append(net_identity(salt, str(sub.network_address)))
    return sorted(set(out))


def trusted_rules(hashes: list[str]) -> list[dict]:
    """Segment rules: the identity's `bt_net_plain` trait (its hashed /24) is one of `hashes`.
    With no hashes it keeps one IN condition on an empty list, which matches no identity."""
    conditions = [{"property": TRAIT_NET_PLAIN, "operator": "IN", "value": ",".join(hashes[i:i + IN_CHUNK])}
                  for i in range(0, len(hashes), IN_CHUNK)]
    if not conditions:
        conditions = [{"property": TRAIT_NET_PLAIN, "operator": "IN", "value": ""}]
    return [{"type": "ALL", "rules": [{"type": "ANY", "conditions": conditions}]}]


def production_rules() -> list[dict]:
    """`bt_host_group == production`. Every host's default group is "production" (see
    `bantime init --host-group`), so this segment matches every host left on the default: an
    override here is only a staged rollout if some hosts were given another group."""
    return [{"type": "ALL", "rules": [{"type": "ANY", "conditions": [
        {"property": "bt_host_group", "operator": "EQUAL", "value": "production"}]}]}]


def run_setup(admin: Admin, *, project_name: str, environment_name: str, organisation_id: int | None = None,
              trusted_hashes: list[str] | None = None, start: bool = False, run_label: str = "",
              which: tuple[str, ...] = ("main", "aa", "net24"), say=print) -> SetupResult:
    orgs = admin.organisations()
    if not orgs:
        raise SystemExit("this API key sees no organisation")
    org_id = organisation_id or orgs[0]["id"]
    project = admin.ensure_project(org_id, project_name)
    env = admin.ensure_environment(project["id"], environment_name)
    env_key = env["api_key"]
    server_key = admin.ensure_server_key(env_key, "bantime-hosts")
    res = SetupResult(project["id"], env_key, env["id"], server_key)
    say(f"project {project_name!r} (id {project['id']}), environment {environment_name!r}")

    wh = admin.ensure_warehouse(env_key)
    say(f"events warehouse: {wh.get('name', wh.get('warehouse_type'))} ({wh.get('status')})")

    pid = project["id"]
    for key in which:
        spec = SPECS[key]
        feat, opts = admin.ensure_mv_flag(pid, spec.flag, CONTROL_JSON, spec.options,
                                          description=f"Bantime offender policy. {spec.title}. JSON: mode + seconds.")
        res.flags[spec.flag] = feat["id"]
        res.options[spec.flag] = opts
        say(f"flag {spec.flag}: control = ban_10m, variations = {', '.join(opts)}")
    kill = admin.ensure_bool_flag(pid, FLAG_KILL, "On: every Bantime host stops enrolling and returns to fail2ban's stock 10-minute ban.")
    res.flags[FLAG_KILL] = kill["id"]
    say(f"flag {FLAG_KILL}: boolean, off unless you turn it on")

    for name, agg, event, desc in (
        (METRIC_RETURNED, "occurrence", "returned", "IP made a new SSH connection attempt to any host 24h or more after first exposure (primary)"),
        (METRIC_KNOCKS, "count", "knock", "New SSH connection attempts after exposure, wherever they land"),
        (METRIC_GUESSES, "count", "guess", "Password attempts that reached sshd after exposure"),
    ):
        m = admin.ensure_metric(env_key, name, agg, "down", event, desc)
        res.metrics[name] = m["id"]
    say(f"metrics: {', '.join(res.metrics)} (lower is better)")

    seg_t = admin.ensure_segment(pid, SEG_TRUSTED, trusted_rules(trusted_hashes or []),
                                 "Owner's own networks and CI runners: never banned, never enrolled. Set before Start.")
    seg_p = admin.ensure_segment(pid, SEG_PRODUCTION, production_rules(),
                                 "Attackers seen by hosts in the production group, for staging a rollout.")
    res.segments = {SEG_TRUSTED: seg_t["id"], SEG_PRODUCTION: seg_p["id"]}
    say(f"segments: {SEG_TRUSTED} ({len(trusted_hashes or [])} trusted /24s), {SEG_PRODUCTION}")

    for key in which:
        spec = SPECS[key]
        fid = res.flags[spec.flag]
        admin.ensure_segment_override(env_key, fid, seg_t["id"], ALLOW_JSON, enabled=True, priority=0)

    say(f"override: {SEG_TRUSTED} -> allow on every policy flag (outranks the experiment)")

    for key in which:
        spec = SPECS[key]
        fid = res.flags[spec.flag]
        active = admin.active_experiment(env_key, fid)
        if active is None:
            body = {
                "feature": fid,
                "name": f"bantime {key}{(' ' + run_label) if run_label else ''}",
                "hypothesis": spec.hypothesis,
                "metrics": [
                    {"metric": res.metrics[METRIC_RETURNED], "expected_direction": "decrease"},
                    {"metric": res.metrics[METRIC_KNOCKS], "expected_direction": "decrease"},
                    {"metric": res.metrics[METRIC_GUESSES], "expected_direction": "decrease"},
                ],
                "experiment_rollout": {
                    "enabled": False,
                    "rollout_percentage": 100,
                    "feature_state_value": {"type": "string", "value": CONTROL_JSON},
                    "multivariate_feature_state_values": [
                        {"multivariate_feature_option": res.options[spec.flag][k], "percentage_allocation": w}
                        for k, w in spec.weights.items()
                    ],
                },
            }
            active = admin.create_experiment(env_key, body)
            say(f"experiment {active['name']!r} created (id {active['id']})")
        if start and active["status"] in ("created", "paused"):
            active = admin.transition(env_key, active["id"], "start")
            say(f"experiment {active['name']!r} started")
        res.experiments[key] = {"id": active["id"], "name": active["name"], "status": active["status"],
                                "flag": spec.flag, "feature_id": fid}
    return res


def complete_active(admin: Admin, env_key: str, feature_id: int, decision: str = "control",
                    variant_id: int | None = None) -> dict | None:
    """Close the running experiment on a flag (used to start a fresh lab run)."""
    active = admin.active_experiment(env_key, feature_id)
    if active is None:
        return None
    if active["status"] == "created":
        active = admin.transition(env_key, active["id"], "start")
    body: dict = {"rollout_decision": decision}
    if variant_id is not None:
        body["rollout_variant"] = variant_id
    try:
        return admin.transition(env_key, active["id"], "complete", body)
    except AdminError:
        raise
