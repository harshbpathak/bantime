"""Local state shared by the ban hook and the watcher on one host.

SQLite in WAL mode. It stores identities (salted hashes), never raw addresses.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS exposures (
    identity       TEXT PRIMARY KEY,
    net_identity   TEXT NOT NULL DEFAULT '',
    variant        TEXT,
    policy         TEXT NOT NULL,
    first_exposed  REAL NOT NULL,   -- fleet-wide first exposure (host clock, seconds)
    local_first    REAL NOT NULL,   -- first time this host applied a policy
    last_applied   REAL NOT NULL,
    bans           INTEGER NOT NULL DEFAULT 1,
    knocks         INTEGER NOT NULL DEFAULT 0,
    guesses        INTEGER NOT NULL DEFAULT 0,
    returned_at    REAL             -- when the `returned` event was sent, if it was
);
CREATE INDEX IF NOT EXISTS exposures_first ON exposures(first_exposed);
CREATE TABLE IF NOT EXISTS decisions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    at        REAL NOT NULL,
    identity  TEXT NOT NULL,
    source    TEXT NOT NULL,       -- flagsmith | fallback | killswitch | trusted | fixed
    mode      TEXT NOT NULL,
    seconds   REAL NOT NULL,
    variant   TEXT,
    enrolled  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS decisions_at ON decisions(at);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


@dataclass
class Exposure:
    identity: str
    net_identity: str
    variant: str | None
    policy: str
    first_exposed: float
    local_first: float
    last_applied: float
    bans: int
    knocks: int
    guesses: int
    returned_at: float | None


class _Result:
    """A fully read result, so no cursor outlives the lock."""

    def __init__(self, cur: sqlite3.Cursor):
        self.rows = cur.fetchall() if cur.description else []
        self.rowcount = cur.rowcount

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows

    def __iter__(self):
        return iter(self.rows)


class _LockedDB:
    """One SQLite connection shared by the watcher's threads, one statement at a time.
    Retries briefly if another process (the in-process hook fallback) holds the write lock."""

    def __init__(self, conn: sqlite3.Connection):
        self._db = conn
        self._lock = threading.RLock()

    def execute(self, sql: str, params=()) -> _Result:
        for attempt in range(20):
            try:
                with self._lock:
                    return _Result(self._db.execute(sql, params))
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) and "busy" not in str(exc) or attempt == 19:
                    raise
                time.sleep(0.05 * (attempt + 1))
        raise AssertionError("unreachable")

    def executescript(self, sql: str) -> None:
        with self._lock:
            self._db.executescript(sql)

    def close(self) -> None:
        with self._lock:
            self._db.close()


class State:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        self.db = _LockedDB(conn)
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # ---- exposures --------------------------------------------------------
    def record_exposure(
        self,
        identity: str,
        *,
        net_identity: str,
        variant: str | None,
        policy_json: str,
        first_exposed: float,
        now: float | None = None,
    ) -> Exposure:
        now = time.time() if now is None else now
        self.db.execute(
            """
            INSERT INTO exposures(identity, net_identity, variant, policy, first_exposed,
                                  local_first, last_applied)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity) DO UPDATE SET
                variant = excluded.variant,
                policy = excluded.policy,
                first_exposed = MIN(exposures.first_exposed, excluded.first_exposed),
                last_applied = excluded.last_applied,
                bans = exposures.bans + 1
            """,
            (identity, net_identity, variant, policy_json, first_exposed, now, now),
        )
        return self.get(identity)  # type: ignore[return-value]

    def get(self, identity: str) -> Exposure | None:
        row = self.db.execute("SELECT * FROM exposures WHERE identity = ?", (identity,)).fetchone()
        return Exposure(**dict(row)) if row else None

    def all(self) -> list[Exposure]:
        return [Exposure(**dict(r)) for r in self.db.execute("SELECT * FROM exposures ORDER BY first_exposed")]

    def changed_since(self, rowid_or_time: float) -> list[Exposure]:
        rows = self.db.execute(
            "SELECT * FROM exposures WHERE last_applied > ? ORDER BY last_applied", (rowid_or_time,)
        )
        return [Exposure(**dict(r)) for r in rows]

    def add_counts(self, identity: str, knocks: int = 0, guesses: int = 0) -> None:
        self.db.execute(
            "UPDATE exposures SET knocks = knocks + ?, guesses = guesses + ? WHERE identity = ?",
            (knocks, guesses, identity),
        )

    def mark_returned(self, identity: str, at: float) -> bool:
        """Set returned_at once. Returns True only for the call that set it."""
        cur = self.db.execute(
            "UPDATE exposures SET returned_at = ? WHERE identity = ? AND returned_at IS NULL",
            (at, identity),
        )
        return cur.rowcount == 1

    # ---- decisions log ----------------------------------------------------
    def log_decision(self, identity: str, source: str, mode: str, seconds: float, variant: str | None,
                     enrolled: bool, at: float | None = None) -> None:
        self.db.execute(
            "INSERT INTO decisions(at, identity, source, mode, seconds, variant, enrolled) VALUES (?,?,?,?,?,?,?)",
            (time.time() if at is None else at, identity, source, mode, seconds, variant, int(enrolled)),
        )

    def decision_counts(self) -> dict[str, int]:
        rows = self.db.execute("SELECT source, COUNT(*) AS n FROM decisions GROUP BY source")
        return {r["source"]: r["n"] for r in rows}

    # ---- summaries --------------------------------------------------------
    def per_arm(self) -> dict[str, dict[str, int]]:
        rows = self.db.execute(
            """SELECT COALESCE(variant, '(none)') AS v, COUNT(*) AS identities,
                      SUM(knocks) AS knocks, SUM(guesses) AS guesses,
                      SUM(returned_at IS NOT NULL) AS returned
               FROM exposures GROUP BY v ORDER BY v"""
        )
        return {r["v"]: {k: int(r[k] or 0) for k in ("identities", "knocks", "guesses", "returned")} for r in rows}

    def arrivals_per_bucket(self, bucket_seconds: float) -> list[tuple[int, int]]:
        """(bucket index from first arrival, new identities in that bucket)."""
        rows = self.db.execute("SELECT local_first FROM exposures ORDER BY local_first").fetchall()
        if not rows:
            return []
        start = rows[0]["local_first"]
        counts: dict[int, int] = {}
        for r in rows:
            b = int((r["local_first"] - start) // bucket_seconds)
            counts[b] = counts.get(b, 0) + 1
        return [(b, counts.get(b, 0)) for b in range(max(counts) + 1)]

    def net_groups(self) -> list[tuple[str, int]]:
        rows = self.db.execute(
            "SELECT net_identity, COUNT(*) AS n FROM exposures GROUP BY net_identity ORDER BY n DESC"
        )
        return [(r["net_identity"], r["n"]) for r in rows]

    def purge(self, older_than: float, now: float | None = None) -> int:
        now = time.time() if now is None else now
        cutoff = now - older_than
        cur = self.db.execute("DELETE FROM exposures WHERE last_applied < ?", (cutoff,))
        self.db.execute("DELETE FROM decisions WHERE at < ?", (cutoff,))
        return cur.rowcount

    def set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, value))

    def get_meta(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None
