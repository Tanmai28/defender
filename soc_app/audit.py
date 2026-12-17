"""The audit trail: every action the SOC takes or a person decides, chained so that a later change to any entry shows.

Each entry holds the SHA-256 of the entry before it and of its own content. Changing, removing or inserting an entry afterwards breaks
the chain from that point, and `verify` says where. It is written in the same transaction as the record it mirrors (the actions
table, and a person's word on an alert), so the two never disagree. Nothing secret goes in: the same fields the record already holds.
"""

import hashlib
import json
import sqlite3
from typing import Any

from . import state
from .telemetry import Store

GENESIS = "0" * 64


def prepare(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS audit (number INTEGER PRIMARY KEY, time TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
                  target TEXT NOT NULL, detail TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL)""")


def digest(previous: str, time: str, actor: str, kind: str, target: str, detail: str) -> str:
    return hashlib.sha256(json.dumps([previous, time, actor, kind, target, detail], ensure_ascii=False).encode()).hexdigest()


def append(db: sqlite3.Connection, actor: str, kind: str, target: str, detail: dict[str, Any]) -> str:
    """Add one entry. Call it inside the caller's lock and transaction, so the entry and its record are written together."""
    row = db.execute("SELECT hash FROM audit ORDER BY number DESC LIMIT 1").fetchone()
    previous, when, text = row[0] if row else GENESIS, state.stamp(), json.dumps(detail, sort_keys=True, default=str)[:2000]
    value = digest(previous, when, actor[:60], kind[:60], target[:200], text)
    db.execute("INSERT INTO audit (time, actor, kind, target, detail, previous, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
               (when, actor[:60], kind[:60], target[:200], text, previous, value))
    return value


def verify(store: Store) -> dict[str, Any]:
    """Walk the whole chain. Intact, or the number of the first entry that does not fit."""
    previous, count = GENESIS, 0
    with store.lock:
        try:
            rows = store.db.execute("SELECT * FROM audit ORDER BY number").fetchall()
        except sqlite3.OperationalError:
            return {"entries": 0, "intact": True, "broken_at": None, "head": GENESIS}
    for r in rows:
        if r["previous"] != previous or digest(previous, r["time"], r["actor"], r["kind"], r["target"], r["detail"]) != r["hash"]:
            return {"entries": len(rows), "intact": False, "broken_at": r["number"], "head": previous,
                    "why": "This entry does not follow from the one before it: it, or one before it, was changed, removed or inserted afterwards."}
        previous, count = r["hash"], count + 1
    return {"entries": count, "intact": True, "broken_at": None, "head": previous}


def recent(store: Store, size: int = 100) -> list[dict[str, Any]]:
    found = state.rows(store, "SELECT * FROM audit ORDER BY number DESC LIMIT ?", size)
    for r in found:
        r["detail"] = json.loads(r["detail"])
    return found
