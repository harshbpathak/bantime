"""At-most-once event delivery: a batch that may have been stored is never sent twice."""
import json

import requests

from bantime.events import EventSender, event_payload


class FakeResp:
    def __init__(self, status):
        self.status_code = status
        self.text = ""


class FakeSession:
    def __init__(self, script):
        self.script = list(script)   # each item: a status code or an exception instance
        self.posts = []

    def post(self, url, data, timeout, headers):
        self.posts.append((url, json.loads(data), headers))
        step = self.script.pop(0) if self.script else 202
        if isinstance(step, Exception):
            raise step
        return FakeResp(step)


def sender(script):
    s = FakeSession(script)
    return EventSender("http://fs.example/api/", "ser.key", session=s, start=False), s


def test_payload_matches_sdk_shape_with_unique_id():
    a, b = event_payload("knock", "ip:x", now_ms=5), event_payload("knock", "ip:x", now_ms=5)
    assert set(a) == {"event", "feature_name", "identifier", "value", "traits", "metadata", "timestamp"}
    assert a["metadata"]["bantime_event_id"] != b["metadata"]["bantime_event_id"]


def test_delivered_once():
    es, s = sender([202])
    es.track("knock", "ip:a")
    es.track("returned", "ip:a")
    es.flush()
    assert len(s.posts) == 1 and s.posts[0][0] == "http://fs.example/api/v1/events"
    assert s.posts[0][2]["X-Environment-Key"] == "ser.key"
    assert [e["event"] for e in s.posts[0][1]["events"]] == ["knock", "returned"]
    assert es.stats.delivered == 2 and es.stats.by_event == {"knock": 1, "returned": 1}


def test_read_timeout_is_never_resent():
    es, s = sender([requests.ReadTimeout("slow"), 202, 202])
    es.track("knock", "ip:a")
    es.flush()
    es.flush()
    assert len(s.posts) == 1                     # the uncertain batch was not posted again
    assert es.stats.dropped_uncertain == 1 and es.stats.delivered == 0


def test_connect_timeout_and_503_are_retried():
    es, s = sender([requests.ConnectTimeout("no route"), 503, 202])
    es.track("guess", "ip:a")
    es.flush()   # connect timeout: kept
    es.flush()   # 503: kept
    es.flush()   # delivered
    assert len(s.posts) == 3 and es.stats.delivered == 1 and es.stats.retried_batches == 2
    assert {p[1]["events"][0]["metadata"]["bantime_event_id"] for p in s.posts}.__len__() == 1  # same event


def test_client_error_drops():
    es, s = sender([400])
    es.track("knock", "ip:a")
    es.flush()
    es.flush()
    assert len(s.posts) == 1 and es.stats.dropped_rejected == 1


def test_batches_split():
    es, s = sender([202, 202, 202])
    es.max_batch = 2
    for i in range(5):
        es.track("knock", f"ip:{i}")
    es.flush()
    assert [len(p[1]["events"]) for p in s.posts] == [2, 2, 1]
