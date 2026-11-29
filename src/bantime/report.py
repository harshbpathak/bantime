"""`bantime report`: every number in the README, regenerated from Flagsmith.

The README's results section sits between two markers and is replaced wholesale:

    <!-- bantime:results:start -->
    ...
    <!-- bantime:results:end -->

Each block states its data source (live traffic or lab simulation) on the same screen.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from bantime.results import ARM_LABELS, MIN_CONVERSIONS, MIN_IDENTITIES, ORDER, aa_status

START = "<!-- bantime:results:start -->"
END = "<!-- bantime:results:end -->"


def markers(block: str) -> tuple[str, str]:
    """Marker pair for a named block: "results-live" (real traffic) or "results-lab"."""
    return f"<!-- bantime:{block}:start -->", f"<!-- bantime:{block}:end -->"


COUNT_CAVEAT = ("Count metrics (`bantime_knocks`, `bantime_guesses`) are sent at most once, so a slow Flagsmith "
                "can make them slightly low, never high; the primary `bantime_returned` (Occurrence) counts each identity once.")


def _pct(x: float | None, digits: int = 1) -> str:
    return "n/a" if x is None else f"{x * 100:.{digits}f}%"


def _signed_pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:+.1f}%"


def _num(x: float | None, digits: int = 2) -> str:
    return "n/a" if x is None else f"{x:.{digits}f}"


def arm_label(key: str, v: str) -> str:
    return ARM_LABELS.get(key, {}).get(v, v)


def experiment_markdown(exp: dict) -> list[str]:
    key = exp["key"]
    lines = [f"#### {exp['title']}", ""]
    lines.append(f"Flag `{exp['flag']}`, experiment \"{exp['name']}\" (id {exp['experiment_id']}), "
                 f"status **{exp['status']}**" + (f", rolled out: {exp['rollout_decision']}" if exp.get("rollout_decision") else "") + ".")
    if exp["excluded_identities"]:
        lines.append(f"Quarantined identities (saw more than one arm): {exp['excluded_identities']}.")
    lines.append("")
    if not exp["metrics"]:
        lines.append("_No results computed yet. Run `bantime report --refresh` once the experiment is running._")
        lines.append("")
        return lines
    arms = sorted(exp["identities"], key=lambda v: (v != "control", v))
    lines.append("| Arm | Identities | " + " | ".join(
        f"{m['name']} ({'share' if m['aggregation'] == 'occurrence' else 'mean per identity'})" for m in exp["metrics"]) + " |")
    lines.append("|---|---:|" + "---:|" * len(exp["metrics"]))
    for v in arms:
        cells = [arm_label(key, v), str(exp["identities"][v])]
        for m in exp["metrics"]:
            st = m["variants"].get(v)
            if not st or st["mean"] is None:
                cells.append("n/a")
            elif m["aggregation"] == "occurrence":
                cells.append(f"{_pct(st['mean'])} ({int(st['sum'] or 0)}/{st['n']})")
            else:
                cells.append(_num(st["mean"]))
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("| Metric | Arm vs control | Lift | 95% interval | Chance to win |")
    lines.append("|---|---|---:|---|---:|")
    for m in exp["metrics"]:
        for v, inf in m["inference"].items():
            if inf is None:
                lines.append(f"| {m['name']} ({m['role']}) | {arm_label(key, v)} | collecting data | | |")
            else:
                lines.append(f"| {m['name']} ({m['role']}) | {arm_label(key, v)} | {_signed_pct(inf['lift'])} | "
                             f"{_signed_pct(inf['ci_low'])} to {_signed_pct(inf['ci_high'])} | "
                             f"{_pct(inf['chance_to_win'])} |")
    lines.append("")
    lines.append(COUNT_CAVEAT)
    lines.append("")
    return lines


def markdown(shaped: dict, label: str, note: str = "", host_stats: list[dict] | None = None,
             block: str | None = None) -> str:
    start, end = markers(block) if block else (START, END)
    out = [start, "", f"**Data source: {label}.**" + (f" {note}" if note else ""), ""]
    out.append("Every number below was copied from Flagsmith's experiment results endpoint by "
               "`bantime report`; lower is better for all three metrics. Flagsmith reports "
               f"\"collecting data\" until each arm has {MIN_IDENTITIES} identities (and, for the "
               f"Occurrence metric, {MIN_CONVERSIONS} conversions).")
    out.append("")
    exps = shaped.get("experiments", {})
    if not exps:
        out += ["_No experiments found in Flagsmith. Run `bantime setup` first._", ""]
    for key in ORDER:
        if key in exps:
            out += experiment_markdown(exps[key])
            ref = (shaped.get("refresh") or {}).get(key)
            if ref and not ref.get("results_as_of_moved"):
                out += [f"_Flagsmith did not finish a fresh computation for this experiment during the report; "
                        f"the numbers above are as of {exps[key].get('results_as_of') or 'never'}._", ""]
    aa = aa_status(shaped)
    out += [f"**A/A status:** {aa['text']}", ""]
    if host_stats:
        out += independence_markdown(host_stats)
    out += [end]
    return "\n".join(out)


def independence_markdown(host_stats: list[dict]) -> list[str]:
    """/24 clustering of exposed identities, from host-side counters (not from Flagsmith)."""
    lines = ["#### How independent are the units? (host-side counts, not from Flagsmith)", ""]
    lines.append("| Host group | Flag | Unit | Exposed identities | Distinct /24s | Largest /24 | Tarpit peak open sockets |")
    lines.append("|---|---|---|---:|---:|---:|---:|")
    for h in host_stats:
        ind = h.get("independence") or {}
        tp = h.get("tarpit") or {}
        lines.append(f"| {h.get('host_group')} | `{h.get('flag')}` | {h.get('unit')} | {ind.get('identities', 'n/a')} | "
                     f"{ind.get('networks', 'n/a')} | {ind.get('largest_network', 'n/a')} | {tp.get('peak_open_sockets', 'n/a')} |")
    lines.append("")
    return lines


def update_readme(readme: Path, block: str, name: str | None = None) -> bool:
    text = readme.read_text(encoding="utf-8")
    start, end = markers(name) if name else (START, END)
    pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.S)
    if not pattern.search(text):
        return False
    readme.write_text(pattern.sub(lambda _m: block, text), encoding="utf-8")
    return True


def save_json(shaped: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(shaped, indent=2), encoding="utf-8")
