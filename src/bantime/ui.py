"""Terminal output: aligned tables, colour when the terminal supports it (NO_COLOR respected)."""

from __future__ import annotations

import os
import sys

_COLOURS = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
            "dim": "2", "bold": "1"}


def _enabled(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def c(text: str, colour: str, stream=None) -> str:
    stream = stream or sys.stdout
    if not _enabled(stream):
        return text
    return f"\033[{_COLOURS[colour]}m{text}\033[0m"


def ok(msg: str) -> None:
    print(f"{c('ok', 'green')}    {msg}")


def warn(msg: str) -> None:
    print(f"{c('warn', 'yellow')}  {msg}")


def fail(msg: str) -> None:
    print(f"{c('FAIL', 'red')}  {msg}")


def info(msg: str) -> None:
    print(f"{c('-', 'dim')}     {msg}")


def heading(msg: str) -> None:
    print()
    print(c(msg, "bold"))


def error(msg: str, hint: str | None = None) -> int:
    print(f"{c('error:', 'red', sys.stderr)} {msg}", file=sys.stderr)
    if hint:
        print(f"{c('next:', 'cyan', sys.stderr)}  {hint}", file=sys.stderr)
    return 1


def table(rows: list[list[str]], header: list[str] | None = None, align: str | None = None) -> str:
    """Plain aligned table. align: one char per column, 'l' or 'r'."""
    all_rows = ([header] if header else []) + rows
    if not all_rows:
        return ""
    widths = [max(len(str(r[i])) for r in all_rows) for i in range(len(all_rows[0]))]
    align = align or "l" * len(widths)
    out = []
    for n, r in enumerate(all_rows):
        cells = []
        for i, v in enumerate(r):
            v = str(v)
            cells.append(v.rjust(widths[i]) if align[i] == "r" else v.ljust(widths[i]))
        line = "  ".join(cells).rstrip()
        out.append(c(line, "bold") if header and n == 0 else line)
        if header and n == 0:
            out.append("  ".join("-" * w for w in widths))
    return "\n".join(out)
