"""At-most-once delivery of Bantime's custom events (knock, guess, returned).

The Flagsmith Python SDK posts events with a fixed 3-second timeout, retries a timed-out
batch, and keeps re-sending it on every flush until one attempt answers in time. When the
server stores a batch but answers slowly, every attempt is stored again. Exposures and
Occurrence metrics are immune (Flagsmith counts them once per identity); Count metrics are
not, and in a lab run on a stalling Flagsmith the knock and guess sums came out many times
larger than what the hosts sent.

So the custom events go through this sender instead. It posts the same payload as the SDK to
the same endpoint (`<api>/v1/events`, `X-Environment-Key`), waits long enough for a slow
server, and retries a batch only when it provably never reached the server (connection
refused, connect timeout) or the server says it did not store it (429, 502, 503, 504). A
read timeout or any other failure drops the batch and counts it. Each event also carries a
unique `bantime_event_id` in its metadata, so any duplicate that still happens can be found.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field

import requests

from bantime import __version__

log = logging.getLogger("bantime.events")

RETRY_STATUSES = {429, 502, 503, 504}


@dataclass
class SenderStats:
    queued: int = 0
    delivered: int = 0
    dropped_uncertain: int = 0   # read timeout: may or may not have been stored; never re-sent
    dropped_rejected: int = 0    # the server answered with an error that is not retryable
    dropped_overflow: int = 0
    retried_batches: int = 0
    by_event: dict = field(default_factory=dict)


def event_payload(event: str, identifier: str, *, now_ms: int | None = None, event_id: str | None = None) -> dict:
    """The SDK's event shape, plus a unique id in metadata."""
    return {
        "event": event,
        "feature_name": None,
        "identifier": identifier,
        "value": None,
        "traits": None,
        "metadata": {"bantime_event_id": event_id or uuid.uuid4().hex, "source": f"bantime/{__version__}"},
        "timestamp": now_ms if now_ms is not None else int(time.time() * 1000),
    }


class EventSender:
    def __init__(self, events_url: str, environment_key: str, *, timeout: float = 60.0,
                 flush_interval: float = 2.0, max_batch: int = 500, max_buffer: int = 50_000,
                 session: requests.Session | None = None, start: bool = True):
        base = events_url if events_url.endswith("/") else events_url + "/"
        self.url = base + "v1/events"
        self.key = environment_key
        self.timeout = timeout
        self.flush_interval = flush_interval
        self.max_batch = max_batch
        self.max_buffer = max_buffer
        self.s = session or requests.Session()
        self.stats = SenderStats()
        self._buf: deque[dict] = deque()
        self._cv = threading.Condition()
        self._closed = False
        self._thread = None
        if start:
            self._thread = threading.Thread(target=self._loop, name="bantime-events", daemon=True)
            self._thread.start()

    def track(self, event: str, identifier: str) -> None:
        with self._cv:
            if self._closed:
                return
            self._buf.append(event_payload(event, identifier))
            self.stats.queued += 1
            while len(self._buf) > self.max_buffer:
                self._buf.popleft()
                self.stats.dropped_overflow += 1
            if len(self._buf) >= self.max_batch:
                self._cv.notify_all()

    def send_once(self, batch: list[dict]) -> str:
        """Deliver one batch. Returns delivered | retry | uncertain | rejected."""
        try:
            r = self.s.post(self.url, data=json.dumps({"events": batch}), timeout=(10, self.timeout),
                            headers={"Content-Type": "application/json; charset=utf-8",
                                     "X-Environment-Key": self.key})
        except requests.ConnectTimeout:
            return "retry"            # never connected: nothing was stored
        except requests.ReadTimeout:
            return "uncertain"        # sent, no answer: it may be stored; do not send it again
        except requests.ConnectionError as exc:
            # refused/reset before the request body went out is safe to retry; anything else is not
            msg = str(exc).lower()
            return "retry" if ("refused" in msg or "name or service" in msg or "failed to establish" in msg) else "uncertain"
        if 200 <= r.status_code < 300:
            return "delivered"
        if r.status_code in RETRY_STATUSES:
            return "retry"
        log.warning("events API answered %s: %s", r.status_code, r.text[:200])
        return "rejected"

    def flush(self) -> None:
        while True:
            with self._cv:
                if not self._buf:
                    return
                batch = [self._buf.popleft() for _ in range(min(self.max_batch, len(self._buf)))]
            outcome = self.send_once(batch)
            with self._cv:
                if outcome == "delivered":
                    self.stats.delivered += len(batch)
                    for e in batch:
                        self.stats.by_event[e["event"]] = self.stats.by_event.get(e["event"], 0) + 1
                elif outcome == "retry":
                    self.stats.retried_batches += 1
                    self._buf.extendleft(reversed(batch))
                    return  # try again on the next tick
                elif outcome == "uncertain":
                    self.stats.dropped_uncertain += len(batch)
                    log.warning("dropped %d events after a read timeout (never re-sent, to avoid duplicates)", len(batch))
                else:
                    self.stats.dropped_rejected += len(batch)

    def _loop(self) -> None:
        while True:
            with self._cv:
                if self._closed:
                    break
                self._cv.wait(self.flush_interval)
            try:
                self.flush()
            except Exception as exc:  # noqa: BLE001 - the sender thread must survive
                log.warning("event flush failed: %s", exc)

    def close(self, timeout: float = 10.0) -> None:
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        deadline = time.time() + timeout
        while self._buf and time.time() < deadline:
            self.flush()
            if self._buf:
                time.sleep(1)
