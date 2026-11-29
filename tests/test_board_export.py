"""`bantime board --snapshot PATH --export DIR`: the static copy of the board (GitHub Pages)."""

import json
import re
from pathlib import Path

import pytest

from bantime import board
from bantime.cli import main as cli_main

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "examples" / "lab-run-12" / "board.json"


@pytest.fixture
def site(tmp_path):
    out = tmp_path / "site"
    assert cli_main(["board", "--snapshot", str(SNAPSHOT), "--export", str(out)]) == 0
    return out


def test_export_writes_the_site(site):
    files = sorted(p.relative_to(site).as_posix() for p in site.rglob("*") if p.is_file())
    assert files == [
        "api/board.json",
        "index.html",
        "static/board.css",
        "static/board.js",
        "static/board3d.css",
        "static/board3d.js",
        "static/comparator.css",
        "static/comparator.js",
        "static/three.LICENSE.txt",
        "static/three.core.min.js",
        "static/three.module.min.js",
    ]
    exported = json.loads((site / "api/board.json").read_text(encoding="utf-8"))
    source = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    assert exported["experiments"] == source["experiments"]
    assert exported["data_source"] == source["data_source"]


def test_export_has_no_dev_fixtures(site):
    assert not (site / "static" / "dev").exists()
    assert not (site / "dev").exists()
    assert not any("fixture" in p.name or p.name == "make_fixtures.py" for p in site.rglob("*"))


def test_export_uses_relative_urls_only(site):
    html = (site / "index.html").read_text(encoding="utf-8")
    js = (site / "static/board.js").read_text(encoding="utf-8")
    for text in (html, js):
        assert not re.search(r"""(?:href|src)\s*=\s*["']/(?!/)""", text)
        assert not re.search(r"""["'`]/(?:api|static)/""", text)
        assert "http://" not in text.replace("http://www.w3.org/2000/svg", "")
        assert "https://" not in text
    assert 'src="static/board.js"' in html and 'href="static/board.css"' in html
    assert '<script type="module" src="static/board3d.js"></script>' in html
    # the 3D layer and the vendored three.js load from static/ next to each other: no CDN
    b3d = (site / "static/board3d.js").read_text(encoding="utf-8")
    assert re.findall(r"""import\(\s*["']([^"']+)["']\s*\)""", b3d) == ["./three.module.min.js"]
    assert "https://" not in b3d and "http://" not in b3d.replace("http://www.w3.org/2000/svg", "")
    mod = (site / "static/three.module.min.js").read_text(encoding="utf-8")
    assert set(re.findall(r"""from\s*["']([^"']+)["']""", mod)) == {"./three.core.min.js"}
    assert '<meta name="bantime-data" content="api/board.json">' in html
    assert f'<meta http-equiv="Content-Security-Policy" content="{board.CSP}">' in html


def test_exported_payload_has_no_leaks(site):
    obj = json.loads((site / "api/board.json").read_text(encoding="utf-8"))
    assert board.leaks(obj) == []
    assert obj["mode"] == "snapshot"


def test_export_refuses_a_leaky_snapshot(tmp_path):
    bad = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    bad["note"] = "seen from 203.0.113.7"
    src = tmp_path / "board.json"
    src.write_text(json.dumps(bad), encoding="utf-8")
    out = tmp_path / "site"
    assert cli_main(["board", "--snapshot", str(src), "--export", str(out)]) != 0
    assert not out.exists()
    with pytest.raises(ValueError):
        board.export(str(src), str(out))


def test_export_without_snapshot_refuses(tmp_path, monkeypatch):
    monkeypatch.setenv("BANTIME_ADMIN_KEY", "ser.NotARealKey12345")
    out = tmp_path / "site"
    assert cli_main(["board", "--export", str(out)]) != 0
    assert not out.exists()


def test_live_page_still_points_at_the_api():
    html = board._static("index.html").decode("utf-8")
    assert "bantime-data" not in html  # the live page fetches api/board (board.js default)
    assert 'src="static/board.js"' in html
    js = board._static("board.js").decode("utf-8")
    assert '"api/board"' in js
