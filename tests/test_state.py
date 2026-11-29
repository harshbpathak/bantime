"""Local state: the retention purge, and no raw address ever written to state.db."""
from bantime import hook
from bantime.state import State

from .conftest import FakeGateway, FakeNft

DAY = 86400.0
RETENTION = 3 * DAY


def expose(st, ident, at):
    st.record_exposure(ident, net_identity="net24:n", variant="ban_24h", policy_json="{}", first_exposed=at, now=at)


def test_purge_removes_rows_older_than_retention_and_keeps_newer():
    st = State(":memory:")
    now = 10 * DAY
    expose(st, "ip:old", now - RETENTION - 1)
    expose(st, "ip:edge", now - RETENTION)          # exactly at the cutoff: kept
    expose(st, "ip:new", now - 60)
    st.log_decision("ip:old", "flagsmith", "ban", 600, "ban_24h", True, at=now - RETENTION - 1)
    st.log_decision("ip:new", "fallback", "ban", 600, None, False, at=now - 60)

    assert st.purge(RETENTION, now=now) == 1
    assert {e.identity for e in st.all()} == {"ip:edge", "ip:new"}
    assert st.decision_counts() == {"fallback": 1}
    assert st.purge(RETENTION, now=now) == 0       # idempotent


def test_purge_uses_last_applied_so_a_rebanned_identity_survives():
    st = State(":memory:")
    now = 10 * DAY
    expose(st, "ip:a", now - 5 * DAY)
    st.record_exposure("ip:a", net_identity="net24:n", variant="ban_24h", policy_json="{}",
                       first_exposed=now - DAY, now=now - DAY)   # banned again yesterday
    assert st.purge(RETENTION, now=now) == 0
    e = st.get("ip:a")
    assert e.first_exposed == now - 5 * DAY and e.bans == 2


def test_purged_identity_starts_fresh():
    st = State(":memory:")
    now = 10 * DAY
    expose(st, "ip:a", now - 4 * DAY)
    st.mark_returned("ip:a", now - 4 * DAY + 1)
    st.purge(RETENTION, now=now)
    expose(st, "ip:a", now)
    e = st.get("ip:a")
    assert e.returned_at is None and e.bans == 1 and e.first_exposed == now


def test_state_db_holds_hashes_only(cfg, hasher, tmp_path):
    db = tmp_path / "state.db"
    st = State(str(db))
    ips = ["198.51.100.77", "2001:db8:1234::42", "203.0.113.5"]
    for i, ip in enumerate(ips):
        d = hook.handle_ban(cfg, ip, hasher=hasher, nft=FakeNft(), state=st, gateway_factory=lambda: FakeGateway(),
                            now=1000.0 + i)
        assert d.enrolled and d.identity.startswith("ip:")
    hook.handle_ban(cfg, "10.9.9.9", hasher=hasher, nft=FakeNft(), state=st,
                    gateway_factory=lambda: FakeGateway())    # trusted: logged as a decision, by hash
    st.set_meta("k", "v")
    st.close()
    blob = b"".join(p.read_bytes() for p in tmp_path.iterdir())
    for ip in ips + ["10.9.9.9", "198.51.100", "2001:db8:1234"]:
        assert ip.encode() not in blob, ip
    st = State(str(db))
    assert all(e.identity.startswith("ip:") and e.net_identity.startswith("net24:") for e in st.all())
    assert len(st.all()) == 3
    st.close()


def test_watcher_housekeeping_purges_with_configured_retention(cfg, hasher, tmp_path, monkeypatch):
    from bantime.watcher import Agent, Processor

    cfg.watcher.status_file = str(tmp_path / "agent.json")
    cfg.privacy.retention = 100.0
    st = State(":memory:")
    import time as _t
    expose(st, "ip:old", _t.time() - 1000)
    expose(st, "ip:new", _t.time())
    agent = Agent(cfg, Processor(cfg, hasher, st, FakeGateway()))
    monkeypatch.setattr(agent.stop, "wait", lambda s: agent.stop.set())   # one iteration
    agent._housekeeping_loop()
    assert [e.identity for e in st.all()] == ["ip:new"]
    assert (tmp_path / "agent.json").exists()
