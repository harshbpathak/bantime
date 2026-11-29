"""The SDK gateway: local vs remote evaluation, and every Flagsmith failure ending in the stock ban.

The Flagsmith SDK client is replaced by a fake, so nothing here touches the network.
"""
import flagsmith
import pytest
from flagsmith.models import ExperimentMetadata, Flag, Flags

from bantime import gateway as G
from bantime import hook
from bantime.state import State

from .conftest import FakeNft

FLAG = "bantime_ssh_offender_policy"
KILL = "bantime_kill_switch"


def sdk_flag(name, value, enabled=True, variant=None, exp=None, fid=1):
    return Flag(enabled=enabled, value=value, feature_id=fid, feature_name=name, variant=variant, experiment=exp)


class FakeClient:
    """Stands in for flagsmith.Flagsmith; records how it was built and called."""

    instances: list = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.timeout_at_init = kwargs.get("request_timeout_seconds")
        self.request_timeout_seconds = kwargs.get("request_timeout_seconds")
        self.loaded = FakeClient.loaded
        self._local_evaluation = object() if self.loaded else None
        self.env_flags = {KILL: sdk_flag(KILL, None, enabled=FakeClient.kill, fid=2)}
        self.experiment = FakeClient.experiment
        self.experiment_calls = []
        self.closed_with = None
        self.flushed = 0
        self.env_error = FakeClient.env_error
        FakeClient.instances.append(self)

    def get_environment_flags(self):
        if self.env_error:
            raise self.env_error
        return Flags(flags=dict(self.env_flags))

    def get_experiment_flag(self, name, identifier, traits=None):
        self.experiment_calls.append((name, identifier, traits))
        if isinstance(self.experiment, Exception):
            raise self.experiment
        return self.experiment

    def flush_events(self):
        self.flushed += 1

    def close(self, timeout_seconds=0):
        self.closed_with = timeout_seconds


@pytest.fixture
def fake_sdk(monkeypatch):
    FakeClient.instances = []
    FakeClient.loaded = True
    FakeClient.kill = False
    FakeClient.env_error = None
    FakeClient.experiment = sdk_flag(FLAG, '{"mode":"tarpit","seconds":86400}', variant="tarpit",
                                     exp=ExperimentMetadata(id=9, name="bantime main", in_experiment=True))
    monkeypatch.setattr(flagsmith, "Flagsmith", FakeClient)
    return FakeClient


def gw(key="ser.abc", **kw):
    kw.setdefault("enable_events", False)
    return G.SdkGateway("http://fs.example/api/v1", key, "http://fs.example/api/", timeout=5.0, **kw)


# ---------------------------------------------------------------- construction
def test_server_key_selects_local_evaluation(fake_sdk):
    g = gw("ser.abc")
    c = g.client
    assert g.local is True and g.document_loaded is True
    assert c.kwargs["enable_local_evaluation"] is True
    assert c.kwargs["environment_refresh_interval_seconds"] == 10.0
    assert c.kwargs["api_url"] == "http://fs.example/api/v1/"


def test_client_key_or_local_off_selects_remote(fake_sdk):
    for g in (gw("plainkey"), gw("ser.abc", local=False)):
        assert g.local is False and g.document_loaded is None
        assert "enable_local_evaluation" not in g.client.kwargs
        assert g.client.kwargs["request_timeout_seconds"] == 5


def test_first_document_fetch_keeps_the_short_timeout(fake_sdk):
    # The SDK fetches the document inside its constructor, before the in-process hook applies
    # any ban; fail2ban kills the action after 60 s, so that fetch must not use the 30 s timeout.
    g = gw("ser.abc")
    assert g.client.timeout_at_init == 5
    assert g.client.request_timeout_seconds == 30   # background refreshes only


def test_missing_key_is_refused(fake_sdk):
    with pytest.raises(ValueError):
        gw("")


def test_events_enabled_configures_processor_and_sender(fake_sdk):
    g = gw("ser.abc", enable_events=True)
    try:
        assert g.client.kwargs["enable_events"] is True
        assert g.client.kwargs["event_processor_config"].events_api_url == "http://fs.example/api/"
        assert g.sender is not None and g.sender.url == "http://fs.example/api/v1/events"
    finally:
        g.close()


def test_track_without_events_raises(fake_sdk):
    with pytest.raises(ValueError):
        gw().track("knock", "ip:x")


# ---------------------------------------------------------------- local identify
def test_local_identify_without_document_raises(fake_sdk):
    fake_sdk.loaded = False
    g = gw()
    assert g.document_loaded is False
    with pytest.raises(ConnectionError):
        g.identify("ip:x")


def test_local_identify_reads_kill_switch_from_document(fake_sdk):
    fake_sdk.kill = True
    snap = gw().identify("ip:x")
    assert snap.traits == {} and snap.enabled(KILL)
    assert gw().environment_flag_enabled(KILL) is True


# ---------------------------------------------------------------- remote identify
class Resp:
    def __init__(self, data, status=200):
        self.data, self.status = data, status

    def raise_for_status(self):
        if self.status >= 400:
            import requests
            raise requests.HTTPError(f"HTTP {self.status}")

    def json(self):
        return self.data


class Session:
    def __init__(self, resp):
        self.resp, self.calls = resp, []

    def get(self, url, params, headers, timeout):
        self.calls.append((url, params, headers, timeout))
        return self.resp


def test_remote_identify_reads_traits_and_flags(fake_sdk):
    g = gw("plainkey")
    g._session = Session(Resp({
        "traits": [{"trait_key": "bt_first_x", "trait_value": 123}],
        "flags": [{"feature": {"name": KILL}, "enabled": True, "feature_state_value": None},
                  {"feature": None, "enabled": True}],
    }))
    snap = g.identify("ip:abc")
    url, params, headers, timeout = g._session.calls[0]
    assert url == "http://fs.example/api/v1/identities/" and params == {"identifier": "ip:abc"}
    assert headers == {"X-Environment-Key": "plainkey"} and timeout == 5.0
    assert snap.traits == {"bt_first_x": 123} and snap.enabled(KILL) and list(snap.flags) == [KILL]


def test_remote_identify_http_error_raises(fake_sdk):
    g = gw("plainkey")
    g._session = Session(Resp({}, status=503))
    with pytest.raises(Exception):
        g.identify("ip:abc")


# ---------------------------------------------------------------- flag mapping
def test_from_sdk_flag_mapping():
    from flagsmith.models import DefaultFlag

    assert G._from_sdk_flag(DefaultFlag(enabled=True, value="x")) == G.FlagResult(False, False)
    r = G._from_sdk_flag(sdk_flag(FLAG, "v", variant="ban_24h",
                                  exp=ExperimentMetadata(id=3, name="e", in_experiment=True)))
    assert (r.exists, r.enabled, r.value, r.variant, r.in_experiment, r.experiment_id) == (True, True, "v", "ban_24h", True, 3)
    # a variant without a running experiment, or an experiment without a variant, is not enrolment
    assert not G._from_sdk_flag(sdk_flag(FLAG, "v", variant="x")).in_experiment
    assert not G._from_sdk_flag(sdk_flag(FLAG, "v", exp=ExperimentMetadata(1, "e", True))).in_experiment
    assert not G._from_sdk_flag(sdk_flag(FLAG, "v", variant="x", exp=ExperimentMetadata(1, "e", False))).in_experiment


def test_close_flushes_and_survives_errors(fake_sdk):
    g = gw()
    g.flush()
    assert g.client.flushed == 1
    g.client.close = lambda timeout_seconds: (_ for _ in ()).throw(RuntimeError("boom"))
    g.close()   # logged, never raised


# ---------------------------------------------------------------- through the ban hook
def ban(cfg, hasher, fake_sdk, ip="198.51.100.7"):
    st, nft = State(":memory:"), FakeNft()
    d = hook.handle_ban(cfg, ip, hasher=hasher, nft=nft, state=st, gateway_factory=lambda: gw(), now=1000.0)
    return d, st, nft


def test_enrols_through_get_experiment_flag(cfg, hasher, fake_sdk):
    d, st, nft = ban(cfg, hasher, fake_sdk)
    assert d.enrolled and d.policy.mode == "tarpit" and d.policy.variant == "tarpit"
    assert nft.calls == [("198.51.100.7", "tarpit", 86400.0)]
    (name, ident, traits), = fake_sdk.instances[0].experiment_calls
    assert name == FLAG and ident == d.identity and "198.51.100.7" not in str(traits)
    assert st.get(d.identity) is not None


def test_unreachable_before_document_loads_is_stock_ban_nobody_enrolled(cfg, hasher, fake_sdk):
    fake_sdk.loaded = False
    d, st, nft = ban(cfg, hasher, fake_sdk)
    assert (d.policy.mode, d.policy.seconds, d.policy.source, d.enrolled) == ("ban", 600, "fallback", False)
    assert nft.calls == [("198.51.100.7", "ban", 600.0)]
    assert fake_sdk.instances[0].experiment_calls == []          # no exposure recorded
    assert st.all() == [] and st.decision_counts() == {"fallback": 1}


def test_constructor_failure_is_stock_ban(cfg, hasher, fake_sdk, monkeypatch):
    def boom(**kw):
        raise OSError("network down")
    monkeypatch.setattr(flagsmith, "Flagsmith", boom)
    d, st, nft = ban(cfg, hasher, fake_sdk)
    assert d.policy.source == "fallback" and not d.enrolled and nft.calls[0][1:] == ("ban", 600.0)


def test_kill_switch_in_document_is_stock_ban(cfg, hasher, fake_sdk):
    fake_sdk.kill = True
    d, st, nft = ban(cfg, hasher, fake_sdk)
    assert d.policy.source == "killswitch" and not d.enrolled and d.policy.seconds == 600
    assert fake_sdk.instances[0].experiment_calls == []


def test_experiment_flag_error_is_stock_ban(cfg, hasher, fake_sdk):
    fake_sdk.experiment = RuntimeError("engine exploded")
    d, _, nft = ban(cfg, hasher, fake_sdk)
    assert d.policy.source == "fallback" and not d.enrolled and "Flagsmith error" in d.note


@pytest.mark.parametrize("flag, note", [
    (None, "not found"),
    (sdk_flag(FLAG, '{"mode":"tarpit","seconds":86400}', enabled=False), "disabled"),
    (sdk_flag(FLAG, "not json", variant="tarpit", exp=ExperimentMetadata(1, "e", True)), "invalid"),
    (sdk_flag(FLAG, '{"mode":"nuke","seconds":5}', variant="tarpit", exp=ExperimentMetadata(1, "e", True)), "invalid"),
])
def test_missing_disabled_or_invalid_flag_is_stock_ban(cfg, hasher, fake_sdk, flag, note):
    from flagsmith.models import DefaultFlag

    fake_sdk.experiment = flag if flag is not None else DefaultFlag(enabled=False, value=None)
    d, st, nft = ban(cfg, hasher, fake_sdk)
    assert note in d.note and not d.enrolled and d.policy.source == "fallback"
    assert nft.calls == [("198.51.100.7", "ban", 600.0)] and st.all() == []


def test_flag_value_without_experiment_applies_but_does_not_enrol(cfg, hasher, fake_sdk):
    fake_sdk.experiment = sdk_flag(FLAG, '{"mode":"ban","seconds":86400}')
    d, st, nft = ban(cfg, hasher, fake_sdk)
    assert not d.enrolled and d.policy.seconds == 86400 and st.all() == []


def test_from_config_passes_settings(cfg, fake_sdk):
    cfg.flagsmith.environment_key = "ser.k"
    cfg.flagsmith.environment_refresh = 3.0
    g = G.from_config(cfg, enable_events=False)
    assert g.local and g.client.kwargs["environment_refresh_interval_seconds"] == 3.0
    cfg.flagsmith.local_evaluation = False
    assert G.from_config(cfg, enable_events=False).local is False
