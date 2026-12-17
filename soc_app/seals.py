"""Seals on the stored events: a hash chain over the evidence itself, and how long the evidence is kept.

The audit trail (audit.py) chains what the SOC did. This chains what it saw. Every SEAL_EVERY seconds, in code, the events stored
since the last seal are sealed in order: the seal holds the SHA-256 of the seal before it and of every sealed event's content
(id, uid, time, component, kind, addresses, path, status and data). Changing, removing or inserting an event afterwards breaks the
seal that covers it, and `verify` says which.

Events older than RETAIN_DAYS are removed, but only once sealed. The seal that covered them stays, marked as an anchor: its hash is
kept, so the chain of what remains still starts from a known point, and the record shows when and how much was removed.
"""

import hashlib
import json
import threading
import time
from typing import Any

from . import state
from .telemetry import Store

SEAL_EVERY = 60        # seconds between seals
BATCH = 5000           # events in one seal at most
RETAIN_DAYS = 30       # days events are kept
GENESIS = "0" * 64
FIELDS = "id, uid, time, component, kind, client_address, client_id, username, path, status, data"


def _digest(previous: str, rows: list[Any]) -> str:
    h = hashlib.sha256(previous.encode())
    for r in rows:
        h.update(json.dumps([r[k] for k in r.keys()], ensure_ascii=False, default=str).encode())
        h.update(b"\n")
    return h.hexdigest()


class Sealer:
    def __init__(self, store: Store, every: float = SEAL_EVERY, retain_days: float = RETAIN_DAYS):
        self.store, self.every, self.retain_days = store, every, retain_days
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS event_seals (
                                  number INTEGER PRIMARY KEY, time TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, events INTEGER NOT NULL,
                                  previous TEXT NOT NULL, hash TEXT NOT NULL, anchor INTEGER NOT NULL DEFAULT 0, removed TEXT)""")

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                while self.step() and not self.stopped.is_set():
                    pass
                self.retain()
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1

    def step(self) -> int:
        """Seal the next events. Returns how many were sealed."""
        with self.store.lock, self.store.db:
            head = self.store.db.execute("SELECT last, hash FROM event_seals ORDER BY number DESC LIMIT 1").fetchone()
            after, previous = (head[0], head[1]) if head else (0, GENESIS)
            # Only events at least a few seconds old: a collector still writing must not be sealed half-way.
            rows = self.store.db.execute(f"SELECT {FIELDS} FROM events WHERE id > ? AND received <= ? ORDER BY id LIMIT ?",
                                         (after, time.time() - 5, BATCH)).fetchall()
            if not rows:
                return 0
            self.store.db.execute("INSERT INTO event_seals (time, first, last, events, previous, hash) VALUES (?, ?, ?, ?, ?, ?)",
                                  (state.stamp(), rows[0]["id"], rows[-1]["id"], len(rows), previous, _digest(previous, rows)))
        return len(rows)

    def retain(self, now: float | None = None) -> int:
        """Remove events older than the retention, if sealed. The seals that covered them stay as anchors."""
        now = time.time() if now is None else now
        cutoff = state.stamp(now - self.retain_days * 86400)
        with self.store.lock, self.store.db:
            sealed = self.store.db.execute("SELECT COALESCE(MAX(last), 0) FROM event_seals").fetchone()[0]
            last = self.store.db.execute("SELECT MAX(id) FROM events WHERE time < ? AND id <= ?", (cutoff, sealed)).fetchone()[0]
            if not last:
                return 0
            # Whole seals only, so that every seal still standing covers all its events or none of them.
            seal = self.store.db.execute("SELECT number, last FROM event_seals WHERE last <= ? AND anchor = 0 ORDER BY number DESC LIMIT 1",
                                         (last,)).fetchone()
            if not seal:
                return 0
            removed = self.store.db.execute("DELETE FROM events WHERE id <= ?", (seal["last"],)).rowcount
            self.store.db.execute("UPDATE event_seals SET anchor = 1, removed = ? WHERE number <= ? AND anchor = 0", (state.stamp(now), seal["number"]))
        return removed

    def verify(self, seals: int = 200) -> dict[str, Any]:
        """Recompute the latest seals from the events they cover. Intact, or the first seal that does not fit."""
        with self.store.lock:
            found = self.store.db.execute("SELECT * FROM event_seals ORDER BY number DESC LIMIT ?", (seals,)).fetchall()[::-1]
            checked = 0
            for s in found:
                if s["anchor"]:
                    continue  # its events were removed by the retention: its hash is the starting point of what follows
                before = self.store.db.execute("SELECT hash FROM event_seals WHERE number < ? ORDER BY number DESC LIMIT 1", (s["number"],)).fetchone()
                if s["previous"] != (before[0] if before else GENESIS):
                    return {"intact": False, "broken_at": s["number"], "checked": checked, "why": "A seal was removed or inserted afterwards."}
                rows = self.store.db.execute(f"SELECT {FIELDS} FROM events WHERE id >= ? AND id <= ? ORDER BY id", (s["first"], s["last"])).fetchall()
                if len(rows) != s["events"] or _digest(s["previous"], rows) != s["hash"]:
                    return {"intact": False, "broken_at": s["number"], "checked": checked, "events": f"{s['first']} to {s['last']}",
                            "why": "Events this seal covers were changed, removed or inserted after it was made."}
                checked += 1
        return {"intact": True, "broken_at": None, "checked": checked}

    def overview(self) -> dict[str, Any]:
        with self.store.lock:
            row = self.store.db.execute("""SELECT COUNT(*) AS seals, COALESCE(SUM(events), 0) AS events, COALESCE(SUM(anchor), 0) AS anchors,
                                           MAX(time) AS last FROM event_seals""").fetchone()
            removed = self.store.db.execute("SELECT COALESCE(SUM(events), 0), MAX(removed) FROM event_seals WHERE anchor = 1").fetchone()
        return {"seals": row["seals"], "sealed_events": row["events"], "anchors": row["anchors"], "last_seal": row["last"],
                "removed_events": removed[0], "last_removed": removed[1], "retain_days": self.retain_days, "every_seconds": self.every,
                "check": self.verify(20), "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
