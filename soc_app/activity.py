"""What the agents did, kept in the SOC's database: every step, tool call, handover and AI request.

The pages that show agents at work, the handovers between them and each agent's scorecard read from here, so they
survive a restart and show only what really happened. Text from agents may repeat values an attacker chose: it is
stored and shown as data.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

from .telemetry import Store

KINDS = ("took_over", "report", "handover", "task", "tool", "factory", "created", "note", "asked_person", "answer", "result", "error")


def stamp(moment: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if moment is None else moment, timezone.utc).isoformat(timespec="milliseconds")


class Activity:
    def __init__(self, store: Store):
        self.store = store
        self.purpose = threading.local()  # what the current thread's AI requests are for
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS agent_activity (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, run TEXT, campaign TEXT, phase TEXT, agent TEXT NOT NULL, sub_agent TEXT,
                    kind TEXT NOT NULL, text TEXT, tool TEXT, target TEXT, model TEXT, details TEXT);
                CREATE INDEX IF NOT EXISTS agent_activity_agent ON agent_activity (agent, number);
                CREATE INDEX IF NOT EXISTS agent_activity_run ON agent_activity (run, number);
                CREATE TABLE IF NOT EXISTS llm_calls (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, at REAL NOT NULL, model TEXT, prompt_tokens INTEGER, completion_tokens INTEGER,
                    seconds REAL, ok INTEGER, purpose TEXT);
            """)

    # --- Writing ---

    def record(self, agent: str, kind: str, text: str = "", *, run: str = "", campaign: str = "", phase: str = "", sub_agent: str = "",
               tool: str = "", target: str = "", model: str = "", **details: Any) -> None:
        try:
            with self.store.lock, self.store.db:
                self.store.db.execute(
                    "INSERT INTO agent_activity (time, run, campaign, phase, agent, sub_agent, kind, text, tool, target, model, details) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (stamp(), run, campaign, phase, agent[:80], sub_agent[:80], kind, text[:1000], tool[:60], target[:120], model[:80],
                     json.dumps(details)[:2000] if details else ""))
        except Exception:  # noqa: BLE001  the record must never stop the work it describes
            pass

    def llm(self, report: dict[str, Any]) -> None:
        """Called by soc_factory.llm for every request to an AI model. Never the prompt, the reply or the key."""
        try:
            with self.store.lock, self.store.db:
                self.store.db.execute(
                    "INSERT INTO llm_calls (time, at, model, prompt_tokens, completion_tokens, seconds, ok, purpose) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (stamp(), time.time(), str(report.get("model", ""))[:80], int(report.get("prompt_tokens") or 0),
                     int(report.get("completion_tokens") or 0), float(report.get("seconds") or 0), int(bool(report.get("ok"))),
                     getattr(self.purpose, "value", "")[:60]))
        except Exception:  # noqa: BLE001
            pass

    # --- The AI budget: a limit in code on how much the SOC may ask the models in one hour ---

    @staticmethod
    def budget() -> int:
        value = os.environ.get("LLM_MAX_PER_HOUR", "")
        return int(value) if value.isdecimal() and int(value) > 0 else 400

    def spent(self, seconds: float = 3600) -> int:
        with self.store.lock:
            return self.store.db.execute("SELECT COUNT(*) FROM llm_calls WHERE at >= ?", (time.time() - seconds,)).fetchone()[0]

    def over_budget(self) -> bool:
        return self.spent() >= self.budget()

    # --- Reading ---

    def recent(self, size: int = 80, run: str = "", after: int = 0) -> list[dict[str, Any]]:
        where, args = ["number > ?"], [after]
        if run:
            where.append("run = ?")
            args.append(run)
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(
                f"SELECT * FROM agent_activity WHERE {' AND '.join(where)} ORDER BY number DESC LIMIT ?", [*args, size])]
        for r in rows:
            r["details"] = json.loads(r["details"]) if r["details"] else {}
        return rows

    def scorecards(self) -> dict[str, dict[str, Any]]:
        """For each agent: how much it did, and when it last worked. Counted from the record, not estimated."""
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(
                """SELECT agent, COUNT(*) AS steps, SUM(kind = 'tool') AS tools, SUM(kind = 'report') AS reports, SUM(kind = 'task') AS tasks,
                          SUM(kind = 'error') AS errors, COUNT(DISTINCT NULLIF(run, '')) AS runs, MAX(time) AS last_time
                   FROM agent_activity GROUP BY agent""")]
            last = {r["agent"]: dict(r) for r in self.store.db.execute(
                """SELECT a.agent, a.kind, a.text, a.sub_agent, a.time, a.run, a.campaign FROM agent_activity a
                   JOIN (SELECT agent, MAX(number) AS number FROM agent_activity GROUP BY agent) b ON a.number = b.number""")}
        return {r["agent"]: {**r, "last": last.get(r["agent"])} for r in rows}

    def handovers(self, size: int = 500) -> list[dict[str, Any]]:
        """How often each agent really gave work to each other agent."""
        with self.store.lock:
            return [dict(r) for r in self.store.db.execute(
                "SELECT agent AS source, target, COUNT(*) AS count, MAX(time) AS last_time FROM agent_activity WHERE kind = 'handover' AND target != '' "
                "GROUP BY agent, target ORDER BY count DESC LIMIT ?", (size,))]

    def usage(self) -> dict[str, Any]:
        with self.store.lock:
            models = [dict(r) for r in self.store.db.execute(
                """SELECT model, COUNT(*) AS calls, SUM(ok) AS ok, SUM(prompt_tokens) AS prompt_tokens, SUM(completion_tokens) AS completion_tokens,
                          ROUND(AVG(seconds), 2) AS seconds FROM llm_calls GROUP BY model ORDER BY calls DESC""")]
            purposes = [dict(r) for r in self.store.db.execute(
                "SELECT purpose, COUNT(*) AS calls, SUM(prompt_tokens + completion_tokens) AS tokens FROM llm_calls GROUP BY purpose ORDER BY calls DESC")]
            last = self.store.db.execute("SELECT time, model, ok FROM llm_calls ORDER BY number DESC LIMIT 1").fetchone()
        return {"models": models, "purposes": purposes, "last_hour": self.spent(), "budget_per_hour": self.budget(),
                "calls": sum(m["calls"] for m in models), "tokens": sum((m["prompt_tokens"] or 0) + (m["completion_tokens"] or 0) for m in models),
                "last": dict(last) if last else None}
