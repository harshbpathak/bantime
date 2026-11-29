# Findings for the Flagsmith team

These notes came out of building Bantime on Flagsmith Experimentation. They are drafts for the maintainers, written so each one can be filed as an issue. Each was re-checked against source before it was written down. Anything that could not be checked is listed at the end and left out of the issues.

Versions used: self-hosted Flagsmith 2.295.2, Python SDK `flagsmith` 6.7.0.

---

## 1. Python SDK event processor can store duplicate events when the server is slow, inflating Count metrics

**Versions.** Flagsmith Python SDK 6.7.0 (`enable_events=True`); events endpoint `POST <events_api_url>/v1/events`, as used with Flagsmith 2.295.2.

**What happens.** The event processor posts each batch with a fixed 3-second timeout. If the response does not arrive in time, the SDK treats the batch as not delivered, retries it up to 3 times, and then keeps it in the buffer to be sent again on the next flush. A server that stores the batch but answers slowly (for example under load) therefore receives the same batch several times. Each copy is stored. Metrics that count events (Count) grow with every copy; metrics that count an identity once (exposures, Occurrence) are not affected.

In a Bantime lab run against a Flagsmith that was stalling, the Count sums for two custom events came out many times larger than the number of events the hosts had sent. That run's numbers are not re-derived here. The SDK behaviour behind it is checked below.

**Minimal reproduction.**
1. Create a `Flagsmith(environment_key=..., enable_events=True, event_processor_config=EventProcessorConfig(events_api_url=<proxy>))`.
2. Put a proxy in front of the events API that forwards each request to Flagsmith but delays the response by more than 3 seconds.
3. Call `track_event("knock", identifier="a")` once, then `flush_events()`, and wait for a few flush intervals.
4. Count stored events for `knock` / identity `a`. It is greater than 1.

**Expected.** One tracked event is stored once, however many times the SDK has to re-send the batch.

**Evidence** (installed `flagsmith/analytics.py`, SDK 6.7.0):
- `analytics.py:30` `EVENTS_REQUEST_TIMEOUT_SECONDS = 3`, a module constant with no constructor or config parameter.
- `analytics.py:431-441` `_post` passes `timeout=EVENTS_REQUEST_TIMEOUT_SECONDS`.
- `analytics.py:31` `EVENTS_MAX_ATTEMPTS = 3`; `analytics.py:394-422` the attempt loop; `analytics.py:405-407` `requests.Timeout` is caught and the batch is sent again.
- `analytics.py:34-36` `RETRIED_STATUS_CODES` includes 408, 429, 500, 502, 503, 504.
- `analytics.py:428-429` after the last attempt the outcome is `KEPT` (except for status 500, `analytics.py:423-427`), and `analytics.py:363-368` puts the same events back at the front of the buffer for the next send.
- The payload (`analytics.py:229-239`, `391-392`) carries no event id, so the server has nothing to deduplicate on. Exposure events are deduplicated client-side only inside one buffer (`analytics.py:250-267`), not across a kept batch.

**Suggested fix.**
- Add a unique `event_id` to each event at buffer time (a UUID in the event body) and have the events endpoint ignore a repeated id for the same environment. A retry then becomes safe.
- Make the request timeout configurable through `EventProcessorConfig`.
- Until the server dedupes, treat a read timeout differently from a connect failure: a read timeout means the batch may have been stored, so re-sending it is not safe for Count metrics.
- Document that Count metrics are not idempotent under SDK retries.

I did not check whether the server side of `/v1/events` already reads a client id; the server code was not available to me. If it does, the SDK change alone would be enough.

**How Bantime works around it.** Bantime does not use the SDK for its custom events. `src/bantime/events.py` posts the same payload shape to the same endpoint with a 60-second timeout and retries only when the batch provably did not arrive (connection refused, connect timeout) or the server says it was not stored (429, 502, 503, 504). A read timeout drops the batch and counts it in `SenderStats.dropped_uncertain`. Each event carries `bantime_event_id` in its metadata (`events.py:56`), so a duplicate that still occurs can be found afterwards. The report also compares Flagsmith's event sums with what the hosts say they sent (`docs/board-payload.md`).

---

## Checked and left out

- **`srm_p_value` is always null for experiments created through the Admin API.** Not filed. Bantime reads `srm_p_value` from the results payload (`src/bantime/results.py:74`) and it was null in every run, which is documented in the README limitations. But I could not find where Flagsmith computes it: the public GitHub code search needs a sign-in, a web search returned nothing Flagsmith-specific, and there is no Flagsmith Experimentation server source in the installed packages. Without the code, "API-created experiments never get it" could equally be "needs a minimum sample", "needs a setting the API body does not set", or "not computed yet when read". A reproduction with the UI-created and API-created experiment side by side, on the same traffic, would be needed before filing.
- **Result refresh is limited to once per 5 minutes** (`src/bantime/board.py:52` comment, `src/bantime/admin.py:238` accepts 429). Seen in Bantime's own code and lab use, not a defect. Left out; at most a documentation note.
- **One active experiment per flag.** A rule rather than a bug (README, Decision.md). Left out.
- **Refresh requests sometimes not applied** (`src/bantime/results.py:130` comment, "the shared task queue can lag or drop a refresh"). A code comment only, with no saved reproduction. Left out.
