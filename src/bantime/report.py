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

from bantime.results import ARM_LABELS, MIN_CONVERSIONS, MIN_IDENTITIES, ORDER, aa_status, annotate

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


def _rolled_out(exp: dict) -> str:
    """The rolled-out arm by name (ban_24h); Flagsmith's decision word only if the arm is unknown."""
    arm = exp.get("rollout_arm")
    if arm is None:
        return str(exp["rollout_decision"])
    return arm_label(exp["key"], arm)


def experiment_markdown(exp: dict) -> list[str]:
    key = exp["key"]
    lines = [f"#### {exp['title']}", ""]
    lines.append(f"Flag `{exp['flag']}`, experiment \"{exp['name']}\" (id {exp['experiment_id']}), "
                 f"status **{exp['status']}**" + (f", rolled out: {_rolled_out(exp)}" if exp.get("rollout_decision") else "") + ".")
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
                lines.append(f"| {m['name']} ({m['role']}) | {arm_label(key, v)} | {NULL_INFERENCE} | | |")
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
               "`bantime report`; lower is better for all three metrics. Flagsmith computes no "
               f"inference (lift, interval, chance to win) until each arm has {MIN_IDENTITIES} identities "
               f"(and, for the Occurrence metric, {MIN_CONVERSIONS} conversions); where it computed none, "
               f"the tables say \"{NULL_INFERENCE}\"")
    out.append("")
    exps = shaped.get("experiments", {})
    if any("reconciliation" not in e for e in exps.values()):
        annotate(shaped, host_stats or [], label)
    if not exps:
        out += ["_No experiments found in Flagsmith. Run `bantime setup` first._", ""]
    else:
        out += ["#### Results table (primary metric)", "", blog_table(shaped)]
    for key in ORDER:
        if key in exps:
            out += experiment_markdown(exps[key])
            ref = (shaped.get("refresh") or {}).get(key)
            if ref and not ref.get("results_as_of_moved"):
                out += [f"_Flagsmith did not finish a fresh computation for this experiment during the report; "
                        f"the numbers above are as of {exps[key].get('results_as_of') or 'not computed yet'}._", ""]
            out += reconciliation_markdown(exps[key])
    aa = aa_status(shaped)
    aa_text = f"{NULL_INFERENCE} No inference for the A/A arms yet." if aa["state"] == "collecting" else aa["text"]
    out += [f"**A/A status:** {aa_text}", ""]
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
        if h.get("reachable") is False:
            continue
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


def write_outputs(shaped: dict, hosts: list[dict], label: str, note: str, out_dir: Path,
                  block: str | None = None) -> str:
    """report.json, report.md, board.json (the /api/board payload, snapshot mode) and
    share-card.svg. Returns the markdown."""
    from bantime.board import payload, scrub

    board = scrub(payload(shaped, hosts, label, note, mode="snapshot"))   # also annotates shaped
    md = markdown(shaped, label, note, hosts or None, block=block)
    save_json({**shaped, "data_source": label, "hosts": hosts}, out_dir / "report.json")
    save_json(board, out_dir / "board.json")
    (out_dir / "report.md").write_text(md, encoding="utf-8")
    (out_dir / "share-card.svg").write_text(share_card(shaped, label), encoding="utf-8")
    return md


# ---------------------------------------------------------------- reconciliation, blog table, share card
def reconciliation_markdown(exp: dict) -> list[str]:
    """Flagsmith's event sums beside the hosts' own counts (subtraction only)."""
    rows = exp.get("reconciliation") or []
    if not rows:
        return []
    tol = exp.get("reconciliation_tolerance") or {}
    lines = [f"**Event reconciliation, {exp['title']}.** Flagsmith's sum beside the host-side count, "
             f"flagged when {tol.get('rule', 'n/a')} fails (absolute {tol.get('absolute')}, relative "
             f"{tol.get('relative')}). Per-arm rows use each host's per-arm counts; the \"all arms\" row uses "
             "the hosts' delivery counters, which exist per event only.", ""]
    lines.append("| Metric | Arm | Flagsmith sum | Host count | Host source | Diff | Within tolerance |")
    lines.append("|---|---|---:|---:|---|---:|---|")
    for r in rows:
        arm = "all arms" if r["arm"] == "all" else arm_label(exp["key"], r["arm"])
        fs = "n/a" if r["flagsmith_sum"] is None else f"{r['flagsmith_sum']:g}"
        host = "n/a" if r["host_sent"] is None else str(r["host_sent"])
        diff = "n/a" if r["diff"] is None else f"{r['diff']:+g}"
        ok = {True: "yes", False: "**NO**", None: "unknown"}[r["within_tolerance"]]
        if r["within_tolerance"] is None and r["host_sent"] is not None and not r["host_complete"]:
            ok = "unknown (a host was unreachable)"
        if r.get("comparable") is False:
            ok = "not comparable (each host sends its own returned for the same identity)"
        if r.get("explanation"):
            ok += f"; {r['explanation']}"
        lines.append(f"| {r['metric']} | {arm} | {fs} | {host} | {r['host_source'] or 'n/a'} | {diff} | {ok} |")
    lines.append("")
    return lines


PROVENANCE_TITLES = {"live": "LIVE TRAFFIC", "lab": "LAB SIMULATION", "planted": "PLANTED"}
QUESTION = "Which ban makes SSH bots go away?"
COLLECTING = "collecting data"
NULL_INFERENCE = "Flagsmith returned null."   # the owner's wording wherever Flagsmith computed no inference


def _primary(exp: dict) -> dict | None:
    return next((m for m in exp.get("metrics", []) if m["role"] == "primary"), None)


def table_rows(exp: dict) -> list[dict]:
    """One row per arm with Flagsmith's values for the primary metric, formatted as text."""
    m = _primary(exp) or {}
    policies = exp.get("arm_policies") or {}
    arms = sorted(set(exp.get("identities", {})) | set(policies), key=lambda v: (v != "control", v))
    rows = []
    for v in arms:
        st = m.get("variants", {}).get(v)
        returned = f"{int(st['sum'] or 0)}/{st['n']}" if st and st.get("n") else NULL_INFERENCE
        if v == "control":
            lift = interval = ctw = "baseline"
        else:
            inf = m.get("inference", {}).get(v)
            if inf is None or inf.get("chance_to_win") is None:
                lift = interval = ctw = NULL_INFERENCE
            else:
                lift = _signed_pct(inf["lift"])
                interval = f"{_signed_pct(inf['ci_low'])} to {_signed_pct(inf['ci_high'])}"
                ctw = _pct(inf["chance_to_win"])
        ident = exp.get("identities", {}).get(v)
        rows.append({"arm": arm_label(exp["key"], v), "policy": policies.get(v, "n/a"),
                     "identities": NULL_INFERENCE if ident is None else str(ident), "returned": returned,
                     "lift": lift, "interval": interval, "chance_to_win": ctw,
                     "provenance": exp.get("provenance", "live")})
    return rows


def blog_table(shaped: dict) -> str:
    """Markdown results table for a write-up: exactly Flagsmith's values for the primary metric."""
    out: list[str] = []
    for key in ORDER:
        exp = shaped.get("experiments", {}).get(key)
        if not exp:
            continue
        m = _primary(exp)
        out += [f"**{exp['title']}**, `{m['name'] if m else 'bantime_returned'}` as Flagsmith reports it "
                f"(results as of {exp.get('results_as_of') or 'not computed yet'})", ""]
        out.append("| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |")
        out.append("|---|---|---:|---:|---:|---|---:|---|")
        for r in table_rows(exp):
            out.append(f"| {r['arm']} | `{r['policy']}` | {r['identities']} | {r['returned']} | {r['lift']} | "
                       f"{r['interval']} | {r['chance_to_win']} | {r['provenance']} |")
        out.append("")
    if not out:
        out = ["_No experiments found in Flagsmith._", ""]
    return "\n".join(out)


def _x(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))


def share_card(shaped: dict, label: str) -> str:
    """Self-contained 1200x630 SVG of the first experiment's result table (system fonts only)."""
    from bantime.results import provenance

    prov = provenance(label)
    title = PROVENANCE_TITLES[prov]
    exps = shaped.get("experiments", {})
    exp = next((exps[k] for k in ORDER if k in exps), None)
    accent = {"live": "#1a7f37", "lab": "#9a6700", "planted": "#cf222e"}[prov]
    sans = "system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif"
    mono = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    el = ['<?xml version="1.0" encoding="UTF-8"?>',
          '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" '
          'role="img" aria-labelledby="t d">',
          f'<title id="t">{_x(QUESTION)} ({_x(title)})</title>',
          f'<desc id="d">Bantime results as Flagsmith reports them. Data source: {_x(label)}.</desc>',
          '<rect width="1200" height="630" fill="#ffffff"/>',
          f'<rect x="0" y="0" width="1200" height="12" fill="{accent}"/>',
          f'<text x="60" y="110" font-family="{sans}" font-size="76" font-weight="800" fill="{accent}">{_x(title)}</text>',
          f'<text x="60" y="170" font-family="{sans}" font-size="40" font-weight="600" fill="#1f2328">{_x(QUESTION)}</text>']
    if exp is None:
        el.append(f'<text x="60" y="300" font-family="{sans}" font-size="34" fill="#59636e" font-style="italic">'
                  f'{COLLECTING}: no experiment results in Flagsmith yet</text>')
    else:
        cols = [(60, "Arm"), (270, "Policy"), (600, "Identities"), (730, "Returned"), (860, "Lift"), (995, "Chance to win")]
        y = 240
        el.append(f'<text x="60" y="{y - 30}" font-family="{sans}" font-size="20" fill="#59636e">'
                  f'{_x(exp["title"])}: bantime_returned, results as of {_x(exp.get("results_as_of") or "not computed yet")}</text>')
        for x, h in cols:
            el.append(f'<text x="{x}" y="{y + 10}" font-family="{sans}" font-size="20" font-weight="700" fill="#1f2328">{h}</text>')
        el.append(f'<rect x="60" y="{y + 24}" width="1080" height="2" fill="#d1d9e0"/>')
        y += 72
        for r in table_rows(exp)[:4]:
            vals = [(r["arm"], sans, 24), (r["policy"], mono, 14), (r["identities"], sans, 24),
                    (r["returned"], sans, 24), (r["lift"], sans, 24), (r["chance_to_win"], sans, 24)]
            for (x, _h), (v, fam, size) in zip(cols, vals):
                if v == NULL_INFERENCE:   # too wide for a share-card cell
                    v = "Flagsmith: null"
                if v in (COLLECTING, "Flagsmith: null"):
                    size, fill, style = 16, "#59636e", ' font-style="italic"'
                else:
                    fill, style = "#1f2328", ""
                el.append(f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" fill="{fill}"{style}>{_x(v)}</text>')
            y += 62
    el.append(f'<text x="60" y="590" font-family="{sans}" font-size="20" fill="#59636e">Every number is copied from '
              f'the Flagsmith experiment results. Data source: {_x(label)}.</text>')
    el.append("</svg>")
    return "\n".join(el) + "\n"
