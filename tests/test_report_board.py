"""Report outputs (reconciliation, results table, share card, board.json) and the board's HTTP
handler. Fixtures in tests/fixtures/ are in Flagsmith's and the hosts' payload shapes; their
numbers are made up for the tests only."""

import copy
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from bantime import board, report, results
from bantime.cli import main as cli_main

FIX = Path(__file__).parent / "fixtures"
SECRET = "orgkey.SuperSecretValue123"


def _fixture():
    f = json.loads((FIX / "flagsmith_main.json").read_text())
    return results.shape_experiment("main", f["experiment"], f["results"], f["exposures"])


def _hosts():
    return json.loads((FIX / "host_status.json").read_text())


def _shaped():
    return {"source": "flagsmith", "experiments": {"main": _fixture()}, "refresh": {}}


def _rows(exp, metric):
    return {r["arm"]: r for r in exp["reconciliation"] if r["metric"] == metric}


# ---------------------------------------------------------------- reconciliation
def test_reconciliation_per_arm_and_all_arms():
    shaped = results.annotate(_shaped(), _hosts(), "live traffic")
    exp = shaped["experiments"]["main"]
    ret = _rows(exp, "bantime_returned")
    assert ret["control"]["host_sent"] == 30 and ret["control"]["host_source"] == "per_arm_local"  # ban_10m -> control
    assert all(r["within_tolerance"] for r in ret.values())
    assert ret["all"]["basis"] == "all_arms" and ret["all"]["flagsmith_sum"] == 61 and ret["all"]["host_sent"] == 61
    assert ret["all"]["host_source"] == "event_delivery.by_event"
    knocks = _rows(exp, "bantime_knocks")
    assert knocks["ban_24h"]["diff"] == 50 and knocks["ban_24h"]["within_tolerance"] is False
    assert knocks["tarpit"]["within_tolerance"] is True
    assert knocks["all"]["diff"] == 50 and knocks["all"]["within_tolerance"] is False
    assert exp["reconciliation_tolerance"]["absolute"] == results.RECON_ABSOLUTE
    assert knocks["all"]["hosts_reporting"] == 1   # the A/A host is not counted


def test_reconciliation_unknown_without_hosts_and_partial_with_unreachable():
    exp = results.annotate(_shaped(), [], "live")["experiments"]["main"]
    r = _rows(exp, "bantime_knocks")["tarpit"]
    assert r["host_sent"] is None and r["diff"] is None and r["within_tolerance"] is None
    hosts = _hosts() + [{"reachable": False, "error": "ConnectTimeout", "name": "host 3"}]
    exp = results.annotate(_shaped(), hosts, "live")["experiments"]["main"]
    r = _rows(exp, "bantime_returned")["control"]
    assert r["host_sent"] == 30 and r["host_complete"] is False and r["within_tolerance"] is None


def test_occurrence_with_two_hosts_on_one_flag_is_not_comparable():
    """Lab run 12: edge-1 and edge-2 both serve the main flag and each sends its own `returned`
    for an identity that came back to both, while Flagsmith's Occurrence sum counts the identity
    once. That is not a loss, so no NO verdict; Count metrics are still compared."""
    two = _hosts()
    two.append({**copy.deepcopy(two[0]), "name": "host 1b"})
    exp = results.annotate(_shaped(), two, "lab simulation")["experiments"]["main"]
    ret = _rows(exp, "bantime_returned")
    assert ret["control"]["host_sent"] == 60 and ret["control"]["hosts_reporting"] == 2
    assert all(r["comparable"] is False and r["within_tolerance"] is None for r in ret.values())
    knocks = _rows(exp, "bantime_knocks")
    assert all(r["comparable"] is True for r in knocks.values())
    assert knocks["tarpit"]["within_tolerance"] is False   # 2 x 50 host-side against Flagsmith's sum
    md = "\n".join(report.reconciliation_markdown(exp))
    assert "not comparable (each host sends its own returned for the same identity)" in md
    one = results.annotate(_shaped(), _hosts(), "lab simulation")["experiments"]["main"]
    assert all(r["comparable"] is True for r in _rows(one, "bantime_returned").values())


def test_per_arm_no_within_dropped_uncertain_is_explained_but_stays_no():
    """Lab run 12: per_arm_local counts events when they are queued; the at-most-once sender
    dropped some batches without a confirmed answer, and none reached Flagsmith. The row stays
    NO (the events are lost) and says why."""
    hosts = _hosts()
    knocks = _rows(results.annotate(_shaped(), hosts, "lab")["experiments"]["main"], "bantime_knocks")
    assert knocks["ban_24h"]["diff"] == 50 and knocks["ban_24h"]["within_tolerance"] is False
    assert knocks["ban_24h"]["explanation"] is None        # Flagsmith high: never explained by drops
    hosts[0]["per_arm_local"]["tarpit"]["knocks"] = 80     # Flagsmith now 30 below the host count
    hosts[0]["event_delivery"]["dropped_uncertain"] = 30
    exp = results.annotate(_shaped(), hosts, "lab")["experiments"]["main"]
    t = _rows(exp, "bantime_knocks")["tarpit"]
    assert t["diff"] == -30 and t["within_tolerance"] is False
    assert t["explanation"] == ("explained: 30 events dropped by the at-most-once sender "
                                "(never sent twice, so Flagsmith can only be low)")
    assert "**NO**; explained: 30 events dropped" in "\n".join(report.reconciliation_markdown(exp))
    hosts[0]["event_delivery"]["dropped_uncertain"] = 29   # a gap larger than the drops stays unexplained
    t = _rows(results.annotate(_shaped(), hosts, "lab")["experiments"]["main"], "bantime_knocks")["tarpit"]
    assert t["within_tolerance"] is False and t["explanation"] is None


def test_rolled_out_arm_is_named_not_flagsmiths_decision_word():
    """Lab run 12 printed "rolled out: variant": Flagsmith gives rollout_variant as an option id."""
    f = json.loads((FIX / "flagsmith_main.json").read_text())
    done = {**f["experiment"], "status": "completed", "rollout_decision": "variant", "rollout_variant": 1}
    exp = results.shape_experiment("main", done, f["results"], f["exposures"], {1: "ban_24h", 2: "tarpit"})
    assert exp["rollout_arm"] == "ban_24h"
    assert "status **completed**, rolled out: ban_24h." in "\n".join(report.experiment_markdown(exp))
    back = {**done, "rollout_decision": "control", "rollout_variant": None}
    assert results.shape_experiment("main", back, f["results"], f["exposures"])["rollout_arm"] == "control"
    assert results.rollout_arm(back) == "control"
    assert "rolled out: ban_10m (control)." in "\n".join(
        report.experiment_markdown(results.shape_experiment("main", back, f["results"], f["exposures"])))
    unknown = results.shape_experiment("main", done, f["results"], f["exposures"])   # no option keys
    assert unknown["rollout_arm"] is None
    assert "rolled out: variant." in "\n".join(report.experiment_markdown(unknown))


def test_admin_mv_option_keys_maps_ids_to_keys():
    from bantime.admin import Admin

    a = Admin("http://flagsmith.invalid", "k")
    a.get_all = lambda path, **_: [{"id": 1, "key": "ban_24h"}, {"id": 2, "key": "tarpit"}, {"id": 3}]
    assert a.mv_option_keys(1, 9) == {1: "ban_24h", 2: "tarpit"}


def test_tolerance_rule():
    assert results._within(2, 10, True) is True
    assert results._within(3, 10, True) is False
    assert results._within(-9, 1000, True) is True      # 1% of 1000 = 10
    assert results._within(-11, 1000, True) is False


def test_provenance_from_label():
    assert results.provenance("lab simulation, lab run 11") == "lab"
    assert results.provenance("planted lab data") == "planted"
    assert results.provenance("live traffic") == "live"
    assert results.provenance(None) == "live"


# ---------------------------------------------------------------- report.md, table, card
def test_report_markdown_has_reconciliation_and_results_table():
    shaped = _shaped()
    md = report.markdown(shaped, "lab simulation", "", _hosts(), block="results-lab")
    assert "| bantime_knocks | ban_24h | 300 | 250 | per_arm_local | +50 | **NO** |" in md
    assert "| bantime_returned | all arms | 61 | 61 | event_delivery.by_event | +0 | yes |" in md
    table = report.blog_table(shaped)
    assert table in md
    assert ('| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 60 | 30/60 | baseline | baseline | '
            'baseline | lab |') in table
    assert "| tarpit | `{\"mode\": \"tarpit\", \"seconds\": 86400}` | 55 | 11/55 | -60.0% | -80.0% to -30.0% | 99.0% | lab |" in table
    assert "| ban_24h | `{\"mode\": \"ban\", \"seconds\": 86400}` | 58 | 20/58 | Flagsmith returned null. | Flagsmith returned null. | Flagsmith returned null. | lab |" in table
    low = md.lower()
    assert "winner" not in low and "significant" not in low


def test_share_card_is_valid_svg_with_provenance():
    shaped = results.annotate(_shaped(), [], "lab simulation")
    svg = report.share_card(shaped, "lab simulation")
    root = ET.fromstring(svg.split("?>", 1)[1])
    assert root.tag.endswith("svg") and root.get("width") == "1200" and root.get("height") == "630"
    assert "LAB SIMULATION" in svg and "Which ban makes SSH bots go away?" in svg
    assert "Flagsmith: null" in svg and "99.0%" in svg   # the share card's short form of "Flagsmith returned null."
    assert "href" not in svg and "@import" not in svg and "<image" not in svg   # self-contained
    assert "PLANTED" in report.share_card(shaped, "planted run")
    empty = report.share_card({"experiments": {}}, "live traffic")
    ET.fromstring(empty.split("?>", 1)[1])
    assert "LIVE TRAFFIC" in empty and "collecting data" in empty


def test_write_outputs_writes_board_snapshot(tmp_path):
    hosts = _hosts()
    hosts[0]["leaky"] = "seen from 203.0.113.9 via ser.abcdefghijklmnop"   # must never reach board.json
    md = report.write_outputs(_shaped(), hosts, "lab simulation", "note", tmp_path, block="results-lab")
    for name in ("report.json", "report.md", "board.json", "share-card.svg"):
        assert (tmp_path / name).is_file()
    b = json.loads((tmp_path / "board.json").read_text())
    assert b["mode"] == "snapshot" and b["provenance"] == "lab"
    assert b["snapshot_of"]["label"] == "lab simulation"
    assert b["snapshot_of"]["results_as_of"] == {"main": "fixture-as-of"}
    assert b["experiments"]["main"]["reconciliation"] and b["reconciliation_tolerance"]["relative"] == 0.01
    assert not board.leaks(b)
    text = (tmp_path / "board.json").read_text()
    assert "winner" not in text.lower() and "significant" not in text.lower()
    assert md.startswith("<!-- bantime:results-lab:start -->")


def test_leak_detection():
    assert board.leaks({"a": "10.1.2.3"}) and board.leaks(["2001:db8::1"]) and board.leaks("ser.abcdefgh12")
    assert board.leaks({"x": SECRET}, (SECRET,))
    assert not board.leaks({"version": "0.1.0", "as_of": "2026-01-01T10:00:00.123+00:00", "id": "ip:abc"})


# ---------------------------------------------------------------- HTTP handler
class FakeData:
    def __init__(self, obj):
        self.obj = obj

    def get(self):
        return self.obj


@pytest.fixture
def serve_data():
    servers = []

    def start(data):
        srv = board.make_server(data, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_handler_routes_types_and_csp(serve_data):
    pay = board.payload(_shaped(), _hosts(), "live traffic")
    base = serve_data(FakeData(pay))
    code, h, body = _get(base + "/")
    assert code == 200 and h["Content-Type"] == "text/html; charset=utf-8"
    assert "default-src 'self'" in h["Content-Security-Policy"] and h["X-Content-Type-Options"] == "nosniff"
    code, h, body = _get(base + "/api/board")
    assert code == 200 and h["Content-Type"] == "application/json" and h["Cache-Control"] == "no-store"
    got = json.loads(body)
    assert got["mode"] == "live" and got["snapshot_of"] is None and got["hosts_unreachable"] == 0
    assert "Content-Security-Policy" in h
    code, h, body = _get(base + "/healthz")
    assert code == 200 and body == b"ok\n" and h["Content-Type"] == "text/plain"
    code, h, _ = _get(base + "/nope")
    assert code == 404 and "Content-Security-Policy" in h
    assert _get(base + "/static/..%2Fboard.py")[0] == 404


def test_snapshot_mode_needs_no_key_and_rereads(tmp_path, serve_data, monkeypatch):
    monkeypatch.delenv("BANTIME_ADMIN_KEY", raising=False)
    path = tmp_path / "board.json"
    report.write_outputs(_shaped(), _hosts(), "lab simulation", "", tmp_path)
    base = serve_data(board.SnapshotData(str(path)))
    code, h, body = _get(base + "/api/board")
    first = json.loads(body)
    assert code == 200 and first["mode"] == "snapshot" and first["error"] is None
    assert h["Content-Type"] == "application/json" and "Content-Security-Policy" in h
    assert not board.leaks(first, (SECRET,))
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", body.decode())
    changed = dict(first, data_source="lab simulation, second pass")
    path.write_text(json.dumps(changed))
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    assert json.loads(_get(base + "/api/board")[2])["data_source"] == "lab simulation, second pass"
    path.write_text("{not json")
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 9_000_000_000))
    broken = json.loads(_get(base + "/api/board")[2])
    assert broken["error"] and broken["data_source"] == "lab simulation, second pass"


def test_board_cli_refuses_live_without_key_and_snapshot_skips_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("BANTIME_ADMIN_KEY", raising=False)
    assert cli_main(["board"]) == 1
    assert "no Flagsmith key" in capsys.readouterr().err
    assert cli_main(["board", "--snapshot", str(tmp_path / "missing.json")]) == 1
    seen = {}
    monkeypatch.setattr(board, "serve", lambda s: seen.setdefault("s", s))
    (tmp_path / "board.json").write_text("{}")
    assert cli_main(["board", "--snapshot", str(tmp_path / "board.json"), "--port", "0"]) == 0
    assert seen["s"].snapshot == str(tmp_path / "board.json") and seen["s"].api_key == ""


def test_live_board_data_scrubs_key(monkeypatch):
    s = board.BoardSettings(flagsmith_url="http://x", api_key=SECRET, project="p", environment="e")
    d = board.BoardData(s)
    monkeypatch.setattr(d, "_resolve", lambda: (1, "envkey123"))
    shaped = _shaped()
    shaped["experiments"]["main"]["name"] = f"leak {SECRET}"
    monkeypatch.setattr(board, "fetch", lambda *a, **k: copy.deepcopy(shaped))
    monkeypatch.setattr(d, "_hosts", lambda: _hosts())
    out = d.get()
    assert out["error"] is None and out["mode"] == "live"
    assert SECRET not in json.dumps(out) and not board.leaks(out, (SECRET, "envkey123"))
    assert time.time() - out["generated_epoch"] < 60
