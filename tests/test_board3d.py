"""The three.js Comparator layer (board_static/board3d.js) and its vendored three.js build."""

import hashlib
import re
import threading
import urllib.request

import pytest

from bantime import board

# three@0.185.1 from the npm registry (tarball integrity sha512-5aojFCXK...QyiAlg==), build/ files
# copied unmodified. Changing the vendored build means updating these and the header in board3d.js.
THREE_VERSION = "0.185.1"
VENDORED = {
    "three.module.min.js": "86bcee248b64f44bcfc23c331ae74619061957d59cab040171dcb6fb5900beb6",
    "three.core.min.js": "05b2609338c76cd65daf74f3ac515bc9a5045e1b3b33edc07d8c9bd55250fa90",
}


def _text(name: str) -> str:
    return board._static(name).decode("utf-8")


def test_vendored_three_is_the_pinned_unmodified_build():
    for name, digest in VENDORED.items():
        body = board._static(name)
        assert hashlib.sha256(body).hexdigest() == digest, name
        assert body.startswith(b"/**\n * @license\n * Copyright 2010-2026 Three.js Authors\n * SPDX-License-Identifier: MIT")
    assert 'const t="185"' in _text("three.core.min.js")
    lic = _text("three.LICENSE.txt")
    assert lic.startswith("The MIT License") and "three.js authors" in lic
    header = _text("board3d.js")[:2000]
    assert f"three@{THREE_VERSION}" in header and "MIT" in header and "three.LICENSE.txt" in header


def test_board3d_loads_only_from_its_own_directory():
    js = _text("board3d.js")
    assert re.findall(r"""import\(\s*["']([^"']+)["']\s*\)""", js) == ["./three.module.min.js"]
    assert not re.search(r"^\s*import\s", js, re.M)          # no static import: three loads only after the checks
    assert "https://" not in js and "http://" not in js.replace("http://www.w3.org/2000/svg", "")
    assert "innerHTML" not in js and "eval(" not in js
    assert set(re.findall(r"""from\s*["']([^"']+)["']""", _text("three.module.min.js"))) == {"./three.core.min.js"}


def test_index_layers_the_module_over_the_svg_comparator():
    html = _text("index.html")
    cmp_at = html.index('<script src="static/comparator.js" defer></script>')
    b3d_at = html.index('<script type="module" src="static/board3d.js"></script>')
    assert cmp_at < b3d_at < html.index('<script src="static/board.js"></script>')
    assert '<link rel="stylesheet" href="static/board3d.css">' in html


def test_fallback_contract():
    """The flat SVG drawing stays the fallback: the module bails out on these and hands it back."""
    js = _text("board3d.js")
    for guard in ('"(prefers-reduced-motion: reduce)"', '"(forced-colors: active)"', 'getContext("webgl2")',
                  'params.has("flat")', '"webglcontextlost"', '"bantime:3d"', "{ on: false }"):
        assert guard in js, guard
    cmp = _text("comparator.js")
    assert 'addEventListener("bantime:3d"' in cmp and "!held" in cmp
    css = _text("board3d.css")
    assert ".cmp.cmp-3d .cmp-box { display: none; }" in css   # the SVG is hidden only while the model is up
    assert "@media print" in css


def test_board3d_quotes_and_never_labels():
    js = _text("board3d.js") + _text("board3d.css")
    low = js.lower()
    assert "winner" not in low and "significant" not in low
    assert "collecting data" in js and "Flagsmith: collecting data" in js
    for label in ("LIVE TRAFFIC", "LAB SIMULATION", "PLANTED"):
        assert label in js
    # Flagsmith's own fields are what the readout prints; nothing derives a lift or an interval
    for field in ("i.lift", "i.ci_low", "i.ci_high", "i.chance_to_win"):
        assert field in js
    for name in ("three.module.min.js", "three.core.min.js"):
        assert "winner" not in _text(name).lower() and "significant" not in _text(name).lower()


@pytest.fixture
def base():
    srv = board.make_server(type("D", (), {"get": lambda self: {}})(), "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("name,ctype", [
    ("board3d.js", "text/javascript; charset=utf-8"),
    ("board3d.css", "text/css; charset=utf-8"),
    ("three.module.min.js", "text/javascript; charset=utf-8"),
    ("three.core.min.js", "text/javascript; charset=utf-8"),
    ("three.LICENSE.txt", "text/plain; charset=utf-8"),
])
def test_server_serves_the_3d_files(base, name, ctype):
    with urllib.request.urlopen(f"{base}/static/{name}", timeout=5) as r:
        assert r.status == 200 and r.headers["Content-Type"] == ctype
        assert r.headers["X-Content-Type-Options"] == "nosniff" and "default-src 'self'" in r.headers["Content-Security-Policy"]
        assert r.read() == board._static(name)
