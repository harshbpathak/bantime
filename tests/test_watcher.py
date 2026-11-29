"""The watcher's event logic: 24-hour rule, dedupe, cross-host replay, kill switch, trust."""
from bantime.state import State
from bantime.watcher import Processor

from .conftest import FakeGateway

DAY = 86400.0


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


def make(cfg, hasher, clock=None):
    st = State(":memory:")
    gw = FakeGateway()
    p = Processor(cfg, hasher, st, gw, clock=clock or Clock())
    return p, st, gw


def expose(p, st, ip, at, variant="tarpit"):
    ident = p._identity(ip)
    st.record_exposure(ident, net_identity="n", variant=variant, policy_json="{}", first_exposed=at, now=at)
    return ident


def test_knocks_before_and_after_exposure(cfg, hasher):
    p, st, gw = make(cfg, hasher)
    ident = expose(p, st, "198.51.100.7", at=100.0)
    assert p.knock("198.51.100.7", 40000, at=99.0) == []          # before exposure
    assert p.knock("198.51.100.7", 40001, at=101.0) == ["knock"]
    assert p.knock("198.51.100.7", 40001, at=102.0) == []         # SYN retransmit
    assert p.knock("198.51.100.7", 40002, at=100.0 + DAY) == ["knock", "returned"]
    assert p.knock("198.51.100.7", 40003, at=100.0 + 2 * DAY) == ["knock"]  # returned only once
    assert [e for e, _ in gw.tracked] == ["knock", "knock", "returned", "knock"]
    assert all(i == ident for _, i in gw.tracked)
    assert st.get(ident).knocks == 3 and st.get(ident).returned_at == 100.0 + DAY


def test_unexposed_ip_sends_nothing(cfg, hasher):
    p, _, gw = make(cfg, hasher)
    assert p.knock("198.51.100.9", 1, at=5.0) == []
    assert p.guess("198.51.100.9", at=5.0) == []
    assert gw.tracked == [] and p.counters.knocks_unexposed == 1


def test_trusted_never_counted(cfg, hasher):
    p, st, gw = make(cfg, hasher)
    p.knock("10.0.0.5", 1, at=5.0)
    assert gw.tracked == [] and p.counters.knocks_trusted == 1 and len(p.pending) == 0


def test_guesses_counted_after_exposure(cfg, hasher):
    p, st, gw = make(cfg, hasher)
    ident = expose(p, st, "198.51.100.7", at=100.0)
    assert p.guess("198.51.100.7", count=3, at=150.0) == ["guess", "guess", "guess"]
    assert st.get(ident).guesses == 3


def test_cross_host_return_is_replayed_when_exposure_arrives(cfg, hasher):
    # the IP was exposed on another host a day ago; here it knocks, then trips the jail
    clock = Clock(10 * DAY)
    p, st, gw = make(cfg, hasher, clock)
    p.knock("198.51.100.7", 1, at=clock.t)          # unknown here: held
    assert gw.tracked == []
    expose(p, st, "198.51.100.7", at=clock.t - 2 * DAY)   # hook learns first exposure from the trait
    clock.t += 5
    assert p.sync_exposures() == 1
    assert [e for e, _ in gw.tracked] == ["knock", "returned"]


def test_local_first_exposure_drops_pre_exposure_pending(cfg, hasher):
    clock = Clock(1000.0)
    p, st, gw = make(cfg, hasher, clock)
    p.knock("198.51.100.7", 1, at=999.0)            # the attempts that tripped the jail
    expose(p, st, "198.51.100.7", at=1000.0)
    clock.t = 1001.0
    p.sync_exposures()
    assert gw.tracked == []


def test_kill_switch_suppresses_events(cfg, hasher):
    p, st, gw = make(cfg, hasher)
    expose(p, st, "198.51.100.7", at=100.0)
    p.killed = True
    assert p.knock("198.51.100.7", 1, at=200.0) == []
    assert gw.tracked == [] and p.counters.suppressed_killswitch == 1


def test_compressed_lab_window(cfg, hasher):
    cfg.policy.time_scale = 360  # one real hour = 10 s; 24 h = 240 s
    p, st, gw = make(cfg, hasher)
    expose(p, st, "198.51.100.7", at=0.0)
    assert p.knock("198.51.100.7", 1, at=239.0) == ["knock"]
    assert p.knock("198.51.100.7", 2, at=240.0) == ["knock", "returned"]


def test_net24_unit_groups_neighbours(cfg, hasher):
    cfg.experiment.unit = "net24"
    hasher.unit = "net24"
    p, st, gw = make(cfg, hasher)
    ident = expose(p, st, "198.51.100.7", at=0.0)
    assert p.knock("198.51.100.200", 5, at=10.0) == ["knock"]   # same /24, same identity
    assert gw.tracked[0][1] == ident and ident.startswith("net24:")


def test_state_independence_counts(cfg, hasher):
    from bantime.board_data import independence

    st = State(":memory:")
    for i, net in enumerate(["a", "a", "a", "b", "c"]):
        st.record_exposure(f"ip:{i}", net_identity=net, variant="control", policy_json="{}", first_exposed=0, now=0)
    ind = independence(st)
    assert ind == {"identities": 5, "networks": 3, "largest_network": 3, "identities_sharing_a_network": 3,
                   "share_sharing": 0.6, "histogram": {"1": 2, "3": 1}}
