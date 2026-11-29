"""Turn observed connection attempts and password guesses into experiment events.

Definitions (they match the metrics `bantime setup` creates in Flagsmith):

knock     every new connection attempt to the SSH port after the identity's first exposure,
          wherever it lands: sshd, a dropped packet while banned, or the tarpit. One attempt
          is one (source address, source port) pair; SYN retransmissions of the same attempt
          within `dedupe_seconds` are not counted twice.
guess     a password attempt that reached sshd after first exposure.
returned  the first knock that arrives `return_window` or more after first exposure.
          Flagsmith metrics have no time window, so the window is enforced here, before the
          event is sent. Sent at most once per identity (an Occurrence metric).

Attempts from identities that this host has not seen exposed are held in a short pending
buffer: if another host exposed the identity earlier and this host learns that within
`pending_seconds` (because the address trips the jail here too), the held attempts count.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass

KNOCK = "knock"
GUESS = "guess"
RETURNED = "returned"


@dataclass(frozen=True)
class Attempt:
    identity: str
    at: float
    kind: str  # "knock" or "guess"
    key: str = ""  # source port for knocks, used for dedupe


def events_for(attempt: Attempt, first_exposed: float, returned_already: bool, window: float) -> list[str]:
    """The events one attempt produces for an exposed identity."""
    if attempt.at < first_exposed:
        return []
    if attempt.kind == GUESS:
        return [GUESS]
    out = [KNOCK]
    if not returned_already and attempt.at - first_exposed >= window:
        out.append(RETURNED)
    return out


class Deduper:
    """Remembers (identity, source port) pairs for a while so SYN retransmits count once."""

    def __init__(self, ttl: float, max_items: int = 200_000):
        self.ttl = ttl
        self.max_items = max_items
        self._seen: OrderedDict[tuple[str, str], float] = OrderedDict()

    def first_time(self, identity: str, key: str, at: float) -> bool:
        self._expire(at)
        k = (identity, key)
        if k in self._seen:
            return False
        self._seen[k] = at
        if len(self._seen) > self.max_items:
            self._seen.popitem(last=False)
        return True

    def _expire(self, now: float) -> None:
        while self._seen:
            k, t = next(iter(self._seen.items()))
            if now - t <= self.ttl:
                break
            self._seen.popitem(last=False)

    def __len__(self) -> int:
        return len(self._seen)


class PendingBuffer:
    """Attempts from identities with no exposure on this host yet, kept for a short time."""

    def __init__(self, ttl: float, max_per_identity: int = 500, max_identities: int = 50_000):
        self.ttl = ttl
        self.max_per_identity = max_per_identity
        self.max_identities = max_identities
        self._items: OrderedDict[str, deque[Attempt]] = OrderedDict()

    def add(self, attempt: Attempt) -> None:
        q = self._items.get(attempt.identity)
        if q is None:
            q = deque(maxlen=self.max_per_identity)
            self._items[attempt.identity] = q
            if len(self._items) > self.max_identities:
                self._items.popitem(last=False)
        q.append(attempt)

    def take(self, identity: str, now: float) -> list[Attempt]:
        q = self._items.pop(identity, None)
        if not q:
            return []
        return [a for a in q if now - a.at <= self.ttl]

    def expire(self, now: float) -> None:
        dead = [k for k, q in self._items.items() if not q or now - q[-1].at > self.ttl]
        for k in dead:
            del self._items[k]

    def __len__(self) -> int:
        return len(self._items)
