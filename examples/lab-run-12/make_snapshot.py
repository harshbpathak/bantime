"""Copy lab run 12's captured report into this folder and rebuild results.md and share-card.svg.

Lab run 12 is a fresh `lab/run.py demo` against a self-hosted Flagsmith 2.295.2 with
Experimentation (deploy/flagsmith/), on the current event sender. Unlike lab run 11, nothing
here is re-entered by hand. The source is the folder `bantime report` wrote:

- board.json: the /api/board payload in snapshot mode, as written,
- report.json: Flagsmith's numbers and the host-side capture as written, scrubbed again here (any
  string that looks like an IP address or a key becomes "[redacted]"),
- report.md: regenerated from that report.json with the current report code and the run's own
  label and note. No Flagsmith call is made and no number changes; wording and reconciliation
  verdicts follow the current rules (e.g. "Flagsmith returned null.", "not comparable"), and
  report.json carries the reconciliation rows that report.md shows,
- results.md and share-card.svg: regenerated from board.json with the functions the report uses.

The copy is refused if any output still holds such a string or is not labelled lab.
LAB SIMULATION: scripted bots in Docker on one machine, time compressed.

    python examples/lab-run-12/make_snapshot.py [REPORT_DIR [OUT_DIR]]
        # default REPORT_DIR: .run/lab/run-12/report (git-ignored capture of `lab/run.py demo`)
        # default OUT_DIR: this folder
    python examples/lab-run-12/make_snapshot.py .run/lab/planted/report examples/lab-run-12/planted
        # the PLANTED positive control from the same session (`lab/run.py planted`)
    bantime board --snapshot examples/lab-run-12/board.json
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from bantime.board import leaks, scrub

HERE = Path(__file__).resolve().parent
DEFAULT_SOURCE = HERE.parents[1] / ".run" / "lab" / "run-12" / "report"
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_KEY = re.compile(r"\bser\.[A-Za-z0-9]+|Api-Key\s+\S+")


def scrub_text(text: str) -> str:
    return _KEY.sub("[redacted]", _IPV4.sub("[redacted]", text))


def regenerate_markdown(report: dict, written_md: str) -> str:
    """report.md from report.json, with the label, note and README block of the written one.
    Re-annotates report (in place) so its reconciliation rows match the markdown."""
    from bantime.report import markdown

    m = re.search(r"^\*\*Data source: (.*?)\.\*\*(?: (.*))?$", written_md, re.M)
    block = re.search(r"<!-- bantime:([a-z-]+):start -->", written_md)
    if not m or not block:
        raise SystemExit("report.md has no data-source line or block marker; not regenerated")
    shaped = {k: v for k, v in report.items() if k not in ("data_source", "hosts")}
    for exp in shaped.get("experiments", {}).values():
        exp.pop("reconciliation", None)   # recomputed by markdown() from the same host capture
    md = markdown(shaped, m.group(1), m.group(2) or "", report.get("hosts") or None, block=block.group(1))
    report.update(shaped)
    return md


def main(src: Path, out: Path = HERE) -> None:
    from bantime.report import blog_table, share_card

    board = json.loads((src / "board.json").read_text(encoding="utf-8"))
    report = scrub(json.loads((src / "report.json").read_text(encoding="utf-8")))
    md = scrub_text(regenerate_markdown(report, (src / "report.md").read_text(encoding="utf-8")))
    for name, obj in (("board.json", board), ("report.json", report)):
        if "lab" not in str(obj.get("data_source", "")).lower():
            raise SystemExit(f"{src / name}: data_source {obj.get('data_source')!r} is not labelled lab")
        if found := leaks(obj):
            raise SystemExit(f"{src / name}: {len(found)} string(s) look like an address or a key; not copied")
    out.mkdir(parents=True, exist_ok=True)
    (out / "board.json").write_text(json.dumps(board, indent=2) + "\n", encoding="utf-8")
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "report.md").write_text(md.rstrip("\n") + "\n", encoding="utf-8")
    shaped = {"experiments": board["experiments"]}
    (out / "share-card.svg").write_text(share_card(shaped, board["data_source"]), encoding="utf-8")
    (out / "results.md").write_text(blog_table(shaped) + "\n", encoding="utf-8")
    print(f"wrote board.json, report.json, report.md, share-card.svg and results.md in {out}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_SOURCE,
         Path(sys.argv[2]) if len(sys.argv) > 2 else HERE)
