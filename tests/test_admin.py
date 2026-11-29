"""The Admin API client against a fake HTTP layer: URLs, auth header, pagination, errors, retries."""
import json

import pytest
import requests

from bantime import admin as A


class Resp:
    def __init__(self, status=200, body=None, text=None):
        self.status_code = status
        self._body = body
        self.text = text if text is not None else json.dumps(body)
        self.content = b"" if body is None and text is None else self.text.encode()

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class FakeHTTP:
    def __init__(self, routes):
        self.routes = routes   # (method, url) -> Resp | Exception | list of them
        self.calls = []

    def request(self, method, url, json=None, params=None, timeout=None):
        self.calls.append((method, url, json, params, timeout))
        r = self.routes[(method, url)]
        if isinstance(r, list):
            r = r.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


B = "http://fs.example"


def client(routes, url=B + "/api/v1/"):
    a = A.Admin(url, "org-key")
    a.s.request = FakeHTTP(routes).request
    a.http = a.s.request.__self__
    return a


def test_base_url_and_auth_header():
    a = A.Admin(B + "/api/v1/", "org-key")
    assert a.base_url == B
    assert a.s.headers["Authorization"] == "Api-Key org-key"
    assert a.s.headers["Content-Type"] == "application/json"


def test_request_building():
    a = client({("GET", B + "/api/v1/projects/"): Resp(body=[{"id": 1, "name": "bantime"}]),
                ("POST", B + "/api/v1/environments/"): Resp(201, {"id": 5, "name": "Production"}),
                ("GET", B + "/api/v1/environments/"): Resp(body={"results": []})})
    assert a.find_project("bantime") == {"id": 1, "name": "bantime"}
    assert a.find_project("other") is None
    assert a.ensure_environment(1, "Production")["id"] == 5
    method, url, body, params, timeout = a.http.calls[-1]
    assert (method, body, timeout) == ("POST", {"name": "Production", "project": 1}, 60.0)
    assert a.http.calls[-2][3] == {"project": 1}


def test_pagination_follows_next_links():
    page2 = B + "/api/v1/environments/k/experiments/?page=2"
    a = client({
        ("GET", B + "/api/v1/environments/k/experiments/"): Resp(body={
            "count": 3, "next": page2, "results": [{"id": 1, "feature": {"id": 7}, "status": "completed"},
                                                  {"id": 2, "feature": {"id": 8}, "status": "completed"}]}),
        ("GET", page2): Resp(body={"count": 3, "next": None,
                                   "results": [{"id": 3, "feature": {"id": 7}, "status": "running"}]}),
    })
    assert [e["id"] for e in a.experiments("k")] == [1, 2, 3]
    # the running experiment on the second page is found, so setup never creates a duplicate
    assert a.active_experiment("k", 7)["id"] == 3
    assert a.latest_experiment("k", 7)["id"] == 3
    assert a.latest_experiment("k", 99) is None


def test_error_carries_status_and_body():
    a = client({("POST", B + "/api/v1/projects/"): Resp(403, {"detail": "no"}),
                ("GET", B + "/api/v1/organisations/"): Resp(500, text="<html>oops</html>")})
    with pytest.raises(A.AdminError) as exc:
        a.post("/projects/", {"name": "x"})
    assert exc.value.status == 403 and exc.value.body == {"detail": "no"} and "HTTP 403" in str(exc.value)
    with pytest.raises(A.AdminError) as exc:
        a.organisations()
    assert exc.value.status == 500 and exc.value.body == "<html>oops</html>"


def test_reads_are_retried_writes_are_not(monkeypatch):
    monkeypatch.setattr(A.time, "sleep", lambda s: None)
    url = B + "/api/v1/organisations/"
    a = client({("GET", url): [requests.ConnectionError("x"), requests.Timeout("y"), Resp(body=[{"id": 1}])],
                ("POST", B + "/api/v1/projects/"): requests.ConnectionError("down")})
    assert a.organisations() == [{"id": 1}] and len(a.http.calls) == 3
    with pytest.raises(requests.ConnectionError):
        a.post("/projects/", {})
    assert len(a.http.calls) == 4


def test_get_gives_up_after_three_attempts(monkeypatch):
    monkeypatch.setattr(A.time, "sleep", lambda s: None)
    a = client({("GET", B + "/api/v1/organisations/"): requests.ConnectionError("down")})
    with pytest.raises(requests.ConnectionError):
        a.organisations()
    assert len(a.http.calls) == 3


def test_empty_post_body_returns_none():
    a = client({("POST", B + "/api/v1/environments/k/experiments/3/start/"): Resp(204)})
    assert a.transition("k", 3, "start") is None


def test_refresh_accepts_rate_limit_as_an_answer():
    url = B + "/api/v1/environments/k/experiments/3/results/refresh/"
    a = client({("POST", url): [Resp(202, {}), Resp(429, {"detail": "slow down"}), Resp(500, {})]})
    assert a.refresh("k", 3, "results") == (True, "refresh requested")
    ok, msg = a.refresh("k", 3, "results")
    assert not ok and "429" in msg
    with pytest.raises(A.AdminError):
        a.refresh("k", 3, "results")


def test_kill_switch_state_and_set_enabled():
    fs = B + "/api/v1/environments/k/featurestates/"
    a = client({("GET", fs): Resp(body={"results": [{"id": 10, "feature_segment": 4, "identity": None},
                                                    {"id": 11, "feature_segment": None, "identity": None,
                                                     "enabled": False}]}),
                ("PATCH", fs + "11/"): Resp(body={"id": 11, "enabled": True})})
    assert a.env_feature_state("k", 2)["id"] == 11
    assert a.set_enabled("k", 2, True)["enabled"] is True
    assert a.http.calls[-1][2] == {"enabled": True}
    assert [s["id"] for s in a.segment_overrides("k", 2)] == [10]


def test_missing_environment_feature_state_raises():
    a = client({("GET", B + "/api/v1/environments/k/featurestates/"): Resp(body=[])})
    with pytest.raises(A.AdminError) as exc:
        a.env_feature_state("k", 2)
    assert exc.value.status == 404


def test_segment_override_already_existing_is_not_an_error():
    url = B + "/api/v1/environments/k/features/2/create-segment-override/"
    a = client({("POST", url): [Resp(400, {"detail": "Feature already overridden for segment"}),
                                Resp(400, {"detail": "bad value"})]})
    assert a.ensure_segment_override("k", 2, 4, '{"mode":"allow"}', priority=0) == {"existing": True}
    assert a.http.calls[0][2]["feature_segment"] == {"segment": 4, "priority": 0}
    with pytest.raises(A.AdminError):
        a.ensure_segment_override("k", 2, 4, "x")


def test_ensure_mv_flag_creates_missing_options_only():
    base = B + "/api/v1/projects/1/features/"
    mv = base + "7/mv-options/"
    a = client({("GET", base): Resp(body={"results": [{"id": 7, "name": "f"}]}),
                ("GET", mv): [Resp(body=[{"id": 1, "key": "ban_24h"}]),
                              Resp(body=[{"id": 1, "key": "ban_24h"}, {"id": 2, "key": "tarpit"}])],
                ("POST", mv): Resp(201, {"id": 2})})
    feat, opts = a.ensure_mv_flag(1, "f", "{}", {"ban_24h": "a", "tarpit": "b"})
    assert feat["id"] == 7 and opts == {"ban_24h": 1, "tarpit": 2}
    posts = [c for c in a.http.calls if c[0] == "POST"]
    assert len(posts) == 1 and posts[0][2]["key"] == "tarpit"


def test_wait_computed_returns_newer_result(monkeypatch):
    monkeypatch.setattr(A.time, "sleep", lambda s: None)
    url = B + "/api/v1/environments/k/experiments/3/results/"
    a = client({("GET", url): [Resp(body={"results": {"as_of": "a"}}), Resp(body={"results": {"as_of": "c"}})]})
    assert a.wait_computed("k", 3, "results", newer_than="b") == {"as_of": "c"}
