"""Policy application and every fail-safe path of the ban hook."""
import json

from bantime import hook
from bantime.state import State

from .conftest import FakeGateway, FakeNft


def run(cfg, hasher, ip, gw, nft=None, state=None, now=1000.0):
    nft = nft or FakeNft()
    state = state or State(":memory:")
    d = hook.handle_ban(cfg, ip, hasher=hasher, nft=nft, state=state,
                        gateway_factory=(lambda: gw) if gw is not None else None, now=now)
    return d, nft, state


def test_enrolled_offender_gets_flag_policy_and_exposure_recorded(cfg, hasher):
    gw = FakeGateway()
    d, nft, st = run(cfg, hasher, "198.51.100.7", gw)
    assert d.enrolled and d.policy.source == "flagsmith" and d.policy.variant == "ban_24h"
    assert nft.calls == [("198.51.100.7", "ban", 86400.0)]
    exp = st.get(d.identity)
    assert exp.variant == "ban_24h" and exp.first_exposed == 1000.0
    flag, ident, traits = gw.exposures[0]
    assert ident == d.identity and ident.startswith("ip:")
    assert traits["bt_first_bantime_ssh_offender_policy"] == 1000  # first exposure shared across hosts
    assert "198.51.100.7" not in json.dumps(traits)                  # never the raw address
    assert gw.closed


def test_tarpit_policy_goes_to_tarpit_set(cfg, hasher):
    d, nft, _ = run(cfg, hasher, "198.51.100.7", FakeGateway(value='{"mode":"tarpit","seconds":86400}', variant="tarpit"))
    assert nft.calls == [("198.51.100.7", "tarpit", 86400.0)]


def test_flagsmith_unreachable_means_stock_ban_and_nobody_enrolled(cfg, hasher):
    d, nft, st = run(cfg, hasher, "198.51.100.7", FakeGateway(identify_error=ConnectionError("down")))
    assert d.policy.source == "fallback" and not d.enrolled
    assert nft.calls == [("198.51.100.7", "ban", 600.0)]
    assert st.get(d.identity) is None
    assert st.decision_counts() == {"fallback": 1}


def test_flag_call_error_means_stock_ban(cfg, hasher):
    d, nft, _ = run(cfg, hasher, "198.51.100.7", FakeGateway(flag_error=TimeoutError("slow")))
    assert d.policy.source == "fallback" and nft.calls[0][1:] == ("ban", 600.0)


def test_no_gateway_configured_means_stock_ban(cfg, hasher):
    d, nft, _ = run(cfg, hasher, "198.51.100.7", None)
    assert d.policy.source == "fallback" and nft.calls[0][1:] == ("ban", 600.0)


def test_kill_switch_means_stock_ban_and_no_exposure(cfg, hasher):
    gw = FakeGateway(kill=True)
    d, nft, st = run(cfg, hasher, "198.51.100.7", gw)
    assert d.policy.source == "killswitch" and not d.enrolled
    assert gw.exposures == []   # the experiment flag is never evaluated: no exposure event
    assert nft.calls[0][1:] == ("ban", 600.0)


def test_trusted_address_is_never_banned_nor_sent(cfg, hasher):
    gw = FakeGateway()
    for ip in ("10.1.2.3", "127.0.0.1", "2001:db8:ffff::9"):
        d, nft, st = run(cfg, hasher, ip, gw)
        assert d.policy.mode == "allow" and d.policy.source == "trusted" and not d.enrolled
        assert nft.calls == [(ip, "release", 0)]
    assert gw.exposures == []


def test_allow_from_trusted_segment_override_releases(cfg, hasher):
    d, nft, _ = run(cfg, hasher, "198.51.100.7", FakeGateway(value='{"mode":"allow"}', variant=None, in_experiment=False))
    assert d.policy.mode == "allow" and not d.enrolled and nft.calls == [("198.51.100.7", "release", 0)]


def test_invalid_flag_value_falls_back(cfg, hasher):
    d, nft, _ = run(cfg, hasher, "198.51.100.7", FakeGateway(value="oops"))
    assert d.policy.source == "fallback" and nft.calls[0][1:] == ("ban", 600.0)


def test_disabled_or_missing_flag_falls_back(cfg, hasher):
    assert run(cfg, hasher, "198.51.100.7", FakeGateway(enabled=False))[0].policy.source == "fallback"
    assert run(cfg, hasher, "198.51.100.7", FakeGateway(exists=False))[0].policy.source == "fallback"


def test_flag_value_without_running_experiment_is_applied_not_enrolled(cfg, hasher):
    # after the winner ships, the flag serves it to everyone with no experiment metadata
    d, nft, st = run(cfg, hasher, "198.51.100.7", FakeGateway(in_experiment=False))
    assert not d.enrolled and nft.calls[0][1:] == ("ban", 86400.0) and st.get(d.identity) is None


def test_first_exposure_from_other_host_is_kept(cfg, hasher):
    gw = FakeGateway(traits={"bt_first_bantime_ssh_offender_policy": 500})
    d, _, st = run(cfg, hasher, "198.51.100.7", gw, now=1000.0)
    assert st.get(d.identity).first_exposed == 500.0
    assert "bt_first_bantime_ssh_offender_policy" not in gw.exposures[0][2]  # not overwritten


def test_nft_failure_on_treatment_falls_back_to_stock_ban(cfg, hasher):
    nft = FakeNft(fail_modes={"tarpit"})
    d, nft, _ = run(cfg, hasher, "198.51.100.7", FakeGateway(value='{"mode":"tarpit","seconds":86400}', variant="tarpit"), nft=nft)
    assert d.policy.source == "fallback" and nft.calls == [("198.51.100.7", "ban", 600.0)]


def test_time_scale_compresses_on_host_only(cfg, hasher):
    cfg.policy.time_scale = 360
    d, nft, _ = run(cfg, hasher, "198.51.100.7", FakeGateway())
    assert d.policy.seconds == 86400            # the flag value stays real
    assert nft.calls[0][2] == 240.0             # 24 h / 360 on the host


def test_fixed_mode_never_calls_flagsmith(cfg, hasher):
    cfg.experiment.mode = "fixed"
    cfg.experiment.fixed_policy = '{"mode":"tarpit","seconds":86400}'
    gw = FakeGateway()
    d, nft, _ = run(cfg, hasher, "198.51.100.7", gw)
    assert d.policy.source == "fixed" and nft.calls[0][1] == "tarpit" and gw.exposures == []


def test_namespace_separates_identities(cfg, hasher):
    a = hook.make_identity(cfg, hasher, "198.51.100.7")[0]
    cfg.experiment.namespace = "aa"
    b = hook.make_identity(cfg, hasher, "198.51.100.7")[0]
    assert b == "aa/" + a


def test_summary_never_contains_address(cfg, hasher):
    d, _, _ = run(cfg, hasher, "198.51.100.7", FakeGateway())
    assert "198.51.100.7" not in hook.summary_json(d)
