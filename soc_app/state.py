"""Small helpers shared by the SOC's parts: named values kept in the database, and time."""

import json
from datetime import datetime, timezone
from typing import Any

from .telemetry import Store

SEVERITIES = ("low", "medium", "high", "critical")


def prepare(store: Store) -> None:
    with store.lock, store.db:
        store.db.execute("CREATE TABLE IF NOT EXISTS soc_state (name TEXT PRIMARY KEY, value TEXT NOT NULL)")


def get(store: Store, name: str, default: Any = None) -> Any:
    with store.lock:
        row = store.db.execute("SELECT value FROM soc_state WHERE name = ?", (name,)).fetchone()
    return json.loads(row[0]) if row else default


def put(store: Store, name: str, value: Any) -> None:
    with store.lock, store.db:
        store.db.execute("INSERT INTO soc_state VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value", (name, json.dumps(value)))


def stamp(moment: float | None = None) -> str:
    when = datetime.now(timezone.utc) if moment is None else datetime.fromtimestamp(moment, timezone.utc)
    return when.isoformat(timespec="milliseconds")


def seconds(when: str) -> float:
    moment = datetime.fromisoformat(when)
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


def rows(store: Store, sql: str, *args: Any) -> list[dict[str, Any]]:
    with store.lock:
        return [dict(r) for r in store.db.execute(sql, args)]


def addresses(subjects: list[str]) -> list[str]:
    return [s.split(":", 1)[1] for s in subjects if s.startswith("address:")]


def users(subjects: list[str]) -> list[str]:
    return [s.split(":", 1)[1] for s in subjects if s.startswith("user:")]
