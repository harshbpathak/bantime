"""`bantime setup` (provision.run_setup) against an in-memory Flagsmith Admin API.

The real Admin client runs unchanged; only its HTTP session is replaced by FakeFlagsmithAPI,
which keeps projects, environments, keys, warehouse connections, flags, multivariate options,
segments, segment overrides, metrics and experiments in memory and answers the same paths
and status codes the Admin client expects.
"""

from __future__ import annotations

import json
import re

import pytest

from bantime import admin as A
from bantime import provision as P

from .conftest import SALT

BASE = "http://fs.example"
API = BASE + "/api/v1"


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body
        self.text = "" if body is None else json.dumps(body)
        self.content = self.text.encode()

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class FakeFlagsmithAPI:
    def __init__(self):
        self.ids = 100
        self.orgs = [{"id": 1, "name": "org"}]
        self.projects: list[dict] = []
        self.envs: list[dict] = []
        self.keys: dict[str, list[dict]] = {}
        self.warehouses: dict[str, list[dict]] = {}
        self.features: dict[int, list[dict]] = {}
        self.mv: dict[int, list[dict]] = {}
        self.segments: dict[int, list[dict]] = {}
        self.overrides: dict[str, list[dict]] = {}     # env key -> feature states with a segment
        self.metrics: dict[str, list[dict]] = {}
        self.experiments: dict[str, list[dict]] = {}
        self.log: list[tuple[str, str, object]] = []  # every request: (method, path, body)

    def _id(self) -> int:
        self.ids += 1
        return self.ids

    def creates(self) -> int:
        return (len(self.projects) + len(self.envs) + sum(map(len, self.keys.values()))
                + sum(map(len, self.warehouses.values())) + sum(map(len, self.features.values()))
                + sum(map(len, self.mv.values())) + sum(map(len, self.segments.values()))
                + sum(map(len, self.overrides.values())) + sum(map(len, self.metrics.values()))
                + sum(map(len, self.experiments.values())))

    def writes(self) -> list[tuple[str, str, object]]:
        return [x for x in self.log if x[0] != "GET"]

    def request(self, method, url, json=None, params=None, timeout=None):
        assert url.startswith(API + "/"), url
        path = url[len(API):]
        self.log.append((method, path, json))
        params = params or {}
        m = lambda pat: re.fullmatch(pat, path)  # noqa: E731

        if path == "/organisations/" and method == "GET":
            return Resp(body=self.orgs)
        if path == "/projects/":
            if method == "GET":
                org = params.get("organisation")
                return Resp(body=[p for p in self.projects if org is None or p["organisation"] == org])
            p = {"id": self._id(), "name": json["name"], "organisation": json["organisation"]}
            self.projects.append(p)
            return Resp(201, p)
        if path == "/environments/":
            if method == "GET":
                return Resp(body={"results": [e for e in self.envs if e["project"] == params.get("project")], "next": None})
            e = {"id": self._id(), "name": json["name"], "project": json["project"], "api_key": f"envkey{self.ids}"}
            self.envs.append(e)
            return Resp(201, e)
        if r := m(r"/environments/([^/]+)/api-keys/"):
            ks = self.keys.setdefault(r[1], [])
            if method == "GET":
                return Resp(body=ks)
            k = {"id": self._id(), "name": json["name"], "key": f"ser.key{self.ids}", "active": True}
            ks.append(k)
            return Resp(201, k)
        if r := m(r"/environments/([^/]+)/warehouse-connections/"):
            ws = self.warehouses.setdefault(r[1], [])
            if method == "GET":
                return Resp(body=ws)
            w = {"id": self._id(), "name": "Flagsmith database", "status": "connected", **json}
            ws.append(w)
            return Resp(201, w)
        if r := m(r"/projects/(\d+)/features/"):
            fs = self.features.setdefault(int(r[1]), [])
            if method == "GET":
                q = params.get("search") or ""
                return Resp(body={"results": [f for f in fs if q in f["name"]], "next": None})
            f = {"id": self._id(), "project": int(r[1]), **json}
            fs.append(f)
            return Resp(201, f)
        if r := m(r"/projects/(\d+)/features/(\d+)/mv-options/"):
            os_ = self.mv.setdefault(int(r[2]), [])
            if method == "GET":
                return Resp(body=os_)
            o = {"id": self._id(), **json}
            os_.append(o)
            return Resp(201, o)
        if r := m(r"/projects/(\d+)/segments/"):
            ss = self.segments.setdefault(int(r[1]), [])
            if method == "GET":
                return Resp(body={"results": ss, "next": None})
            s = {"id": self._id(), **json}
            ss.append(s)
            return Resp(201, s)
        if (r := m(r"/projects/(\d+)/segments/(\d+)/")) and method == "PUT":
            for s in self.segments[int(r[1])]:
                if s["id"] == int(r[2]):
                    s.update(json)
                    return Resp(200, s)
            return Resp(404, {"detail": "not found"})
        if (r := m(r"/environments/([^/]+)/features/(\d+)/create-segment-override/")) and method == "POST":
            ov = self.overrides.setdefault(r[1], [])
            seg = json["feature_segment"]["segment"]
            if any(o["feature"] == int(r[2]) and o["feature_segment"]["segment"] == seg for o in ov):
                return Resp(400, {"non_field_errors": ["Feature has already overridden for this segment."]})
            o = {"id": self._id(), "feature": int(r[2]), **json}
            ov.append(o)
            return Resp(201, o)
        if r := m(r"/environments/([^/]+)/experiment-metrics/"):
            ms = self.metrics.setdefault(r[1], [])
            if method == "GET":
                q = params.get("q") or ""
                return Resp(body={"results": [x for x in ms if q in x["name"]], "next": None})
            x = {"id": self._id(), **json}
            ms.append(x)
            return Resp(201, x)
        if r := m(r"/environments/([^/]+)/experiments/"):
            es = self.experiments.setdefault(r[1], [])
            if method == "GET":
                return Resp(body={"results": es, "next": None})
            e = {"id": self._id(), "status": "created", **json, "feature": {"id": json["feature"]}}
            es.append(e)
            return Resp(201, e)
        if (r := m(r"/environments/([^/]+)/experiments/(\d+)/(start|pause|complete)/")) and method == "POST":
            for e in self.experiments[r[1]]:
                if e["id"] == int(r[2]):
                    e["status"] = {"start": "running", "pause": "paused", "complete": "completed"}[r[3]]
                    return Resp(200, e)
        return Resp(404, {"detail": f"no route {method} {path}"})


@pytest.fixture
def api():
    return FakeFlagsmithAPI()


@pytest.fixture
def admin(api):
    a = A.Admin(API + "/", "org-key")
    a.s.request = api.request
    return a


TRUSTED = P.trusted_net_hashes(SALT, ["198.51.100.0/24", "203.0.113.0/25"])


def setup(admin, **kw):
    kw.setdefault("trusted_hashes", TRUSTED)
    kw.setdefault("start", True)
    return P.run_setup(admin, project_name="bantime", environment_name="Production", say=lambda *_: None, **kw)


def _flag_ids(api) -> dict[str, int]:
    return {f["name"]: f["id"] for fs in api.features.values() for f in fs}


def test_first_run_creates_everything_in_order(admin, api):
    res = setup(admin)
    env = res.environment_key
    assert res.server_key.startswith("ser.") and api.keys[env][0]["name"] == "bantime-hosts"
    assert api.warehouses[env][0]["config"] == {"source": "flagsmith_database"}

    flags = _flag_ids(api)
    assert set(flags) == {P.FLAG_MAIN, P.FLAG_AA, P.FLAG_NET, P.FLAG_KILL}
    feats = {f["name"]: f for fs in api.features.values() for f in fs}
    assert feats[P.FLAG_KILL]["type"] == "STANDARD" and feats[P.FLAG_KILL]["default_enabled"] is False
    for key, spec in P.SPECS.items():
        f = feats[spec.flag]
        assert f["type"] == "MULTIVARIATE" and f["initial_value"] == P.CONTROL_JSON
        opts = {o["key"]: o["string_value"] for o in api.mv[f["id"]]}
        assert opts == spec.options
        assert res.options[spec.flag] == {o["key"]: o["id"] for o in api.mv[f["id"]]}

    # metrics, created returned first; each names the event the hosts send
    ms = api.metrics[env]
    assert [m["name"] for m in ms] == [P.METRIC_RETURNED, P.METRIC_KNOCKS, P.METRIC_GUESSES]
    assert [(m["aggregation"], m["direction"], m["definition"]["event"]) for m in ms] == [
        ("occurrence", "down", "returned"), ("count", "down", "knock"), ("count", "down", "guess")]

    # segments: the trusted one holds hashes only, never a CIDR or address
    segs = {s["name"]: s for ss in api.segments.values() for s in ss}
    assert set(segs) == {P.SEG_TRUSTED, P.SEG_PRODUCTION}
    rules = json.dumps(segs[P.SEG_TRUSTED]["rules"])
    assert all(h in rules for h in TRUSTED) and "198.51.100" not in rules and "203.0.113" not in rules
    assert len(TRUSTED) == 2

    # one allow override per policy flag on the trusted segment, at top priority
    ovs = api.overrides[env]
    assert sorted(o["feature"] for o in ovs) == sorted(flags[s.flag] for s in P.SPECS.values())
    for o in ovs:
        assert o["feature_segment"] == {"segment": segs[P.SEG_TRUSTED]["id"], "priority": 0}
        assert o["feature_state_value"] == {"type": "unicode", "string_value": P.ALLOW_JSON} and o["enabled"]

    # order: every override exists before any experiment is created or started
    writes = [(mth, p) for mth, p, _ in api.writes()]
    ov_at = [i for i, (_, p) in enumerate(writes) if p.endswith("/create-segment-override/")]
    exp_at = [i for i, (_, p) in enumerate(writes) if re.search(r"/experiments/(\d+/start/)?$", p)]
    assert len(ov_at) == 3 and len(exp_at) == 6
    assert max(ov_at) < min(exp_at)
    metric_at = [i for i, (_, p) in enumerate(writes) if p.endswith("/experiment-metrics/")]
    assert max(metric_at) < min(exp_at)

    # three experiments, with hypotheses, `returned` as the first (primary) metric, running
    exps = api.experiments[env]
    assert [e["name"] for e in exps] == ["bantime main", "bantime aa", "bantime net24"]
    mid = {m["name"]: m["id"] for m in ms}
    for e, (key, spec) in zip(exps, P.SPECS.items()):
        assert e["feature"]["id"] == flags[spec.flag] and e["hypothesis"] == spec.hypothesis
        assert e["metrics"][0] == {"metric": mid[P.METRIC_RETURNED], "expected_direction": "decrease"}
        assert [x["metric"] for x in e["metrics"]] == [mid[P.METRIC_RETURNED], mid[P.METRIC_KNOCKS], mid[P.METRIC_GUESSES]]
        ro = e["experiment_rollout"]
        assert ro["feature_state_value"] == {"type": "string", "value": P.CONTROL_JSON}
        assert ro["multivariate_feature_state_values"] == [
            {"multivariate_feature_option": res.options[spec.flag][k], "percentage_allocation": w}
            for k, w in spec.weights.items()]
        assert e["status"] == "running"
        assert res.experiments[key] == {"id": e["id"], "name": e["name"], "status": "running",
                                        "flag": spec.flag, "feature_id": flags[spec.flag]}


def test_second_run_is_idempotent(admin, api):
    first = setup(admin)
    n = api.creates()
    log_len = len(api.log)
    second = setup(admin)
    assert api.creates() == n
    later = api.log[log_len:]
    posts = [(p, b) for mth, p, b in later if mth == "POST"]
    # the only POSTs are override attempts Flagsmith refuses as "already overridden"
    assert posts and all(p.endswith("/create-segment-override/") for p, _ in posts)
    assert not any(re.search(r"/experiments/\d+/start/$", p) for _, p, _ in later)
    assert second.experiments == first.experiments
    assert second.flags == first.flags and second.metrics == first.metrics and second.segments == first.segments
    assert second.server_key == first.server_key and second.environment_key == first.environment_key


def test_start_false_leaves_experiments_created(admin, api):
    res = setup(admin, start=False)
    assert all(e["status"] == "created" for e in api.experiments[res.environment_key])
    assert {v["status"] for v in res.experiments.values()} == {"created"}
    assert not any(re.search(r"/experiments/\d+/start/$", p) for _, p, _ in api.log)
    # a later run with start=True starts the same experiments instead of creating new ones
    again = setup(admin, start=True)
    assert len(api.experiments[res.environment_key]) == 3
    assert {k: v["id"] for k, v in again.experiments.items()} == {k: v["id"] for k, v in res.experiments.items()}
    assert {v["status"] for v in again.experiments.values()} == {"running"}


def test_which_main_only_touches_main(admin, api):
    res = setup(admin, which=("main",))
    flags = _flag_ids(api)
    assert set(flags) == {P.FLAG_MAIN, P.FLAG_KILL}
    env = res.environment_key
    assert [o["feature"] for o in api.overrides[env]] == [flags[P.FLAG_MAIN]]
    assert [e["name"] for e in api.experiments[env]] == ["bantime main"]
    assert list(res.experiments) == ["main"]
    for _, p, b in api.log:
        text = p + json.dumps(b)
        assert P.FLAG_AA not in text and P.FLAG_NET not in text
