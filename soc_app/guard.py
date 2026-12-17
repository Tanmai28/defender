"""The flood guard: notices when alerts arrive faster than anyone could read them, and keeps the SOC working through it.

A flood of alerts is a known way to hide the one that matters (MITRE ATT&CK T1499 and the noise of defense evasion): the analysts,
the AI budget and the people asked to approve are all spent on the noise. Every GUARD_EVERY seconds, in code:

1. It counts the alerts stored in the last minute (shadow alerts and its own excluded).
2. From FLOOD_AT a minute on, it raises DET-106 once per flood, naming the senders behind most of them, and records the flood.
3. While the flood lasts, automatic cases open only for critical campaigns (`quiet_for`), so the AI budget is not spent on noise.
   The Verifier and the playbook carry on as before: they cost nothing and act by risk, highest first.
4. When the rate has stayed below FLOOD_AT for CALM_AFTER seconds, the flood is over and is recorded with its size.

No alert is ever dropped or hidden: the guard only decides what is worth an AI case first.
"""

import json
import threading
import time
from collections import Counter
from typing import Any

from . import state
from .detection import AI_KEY_RULE, FLOOD_RULE
from .state import addresses
from .telemetry import Store

GUARD_EVERY = 5      # seconds between counts
FLOOD_AT = 30        # alerts in one minute
CALM_AFTER = 120     # seconds below FLOOD_AT before a flood is over
KEY_UNNAMED = 20     # requests in ten minutes that no part of the SOC named: not the SOC's own work
USE_SLACK = 5000     # output tokens the provider may count beyond the SOC's own record before it means anything: a call cut off half-way counts there
ROTATE_AFTER = 90    # days after which the SOC reminds people to change the AI key
KEY_TEXT = "The AI key was used beyond its pattern: {why}. Whoever holds the key can spend it; the hourly budget in code still stops the SOC's own use."
FLOOD_TEXT = "{alerts} alerts in one minute, more than anyone can read: noise that can bury a real attack. Most came from {value}."


class FloodGuard:
    def __init__(self, store: Store, detector: Any = None, every: float = GUARD_EVERY, flood_at: int = FLOOD_AT):
        self.store, self.detector, self.every, self.flood_at = store, detector, every, flood_at
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.flood: dict[str, Any] | None = None
        self.calm_since: float | None = None
        self.activity: Any = None  # soc_app/activity.py, set by App.attach: the AI key's own use is watched with the flood
        self.key_told = 0.0
        self.key: dict[str, Any] | None = None       # the age of the AI key in use
        self.compared: dict[str, Any] | None = None  # the last comparison with the provider's own count
        self.key_looked = 0.0
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS floods (number INTEGER PRIMARY KEY, started TEXT NOT NULL, ended TEXT,
                                peak INTEGER NOT NULL, alerts INTEGER NOT NULL, sources TEXT NOT NULL)""")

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
                self.step()
                self.keys(self.activity)
                if time.time() - self.key_looked >= 3600:
                    self.key_looked = time.time()
                    from soc_factory.llm import key_mark
                    self.key_age(key_mark())
            except Exception:  # noqa: BLE001  the next count tries again
                self.errors += 1

    def rate(self, now: float | None = None) -> tuple[int, Counter]:
        now = time.time() if now is None else now
        found = state.rows(self.store, "SELECT subjects FROM alerts WHERE created >= ? AND rule != ? AND status != 'shadow'",
                           now - 60, FLOOD_RULE["id"])
        sources: Counter = Counter()
        for r in found:
            sources.update(addresses(json.loads(r["subjects"]))[:1] or ["no address"])
        return len(found), sources

    def step(self, now: float | None = None) -> dict[str, Any] | None:
        now = time.time() if now is None else now
        count, sources = self.rate(now)
        if count >= self.flood_at:
            self.calm_since = None
            if self.flood is None:
                top = [s for s, _ in sources.most_common(3)]
                with self.store.lock, self.store.db:
                    cur = self.store.db.execute("INSERT INTO floods (started, peak, alerts, sources) VALUES (?, ?, ?, ?)",
                                                (state.stamp(now), count, count, json.dumps(top)))
                self.flood = {"number": cur.lastrowid, "started": now, "peak": count, "alerts": count, "sources": top}
                if self.detector is not None:
                    key = top[0] if top and top[0] != "no address" else "detection"
                    event = {"component": "detection", "alerts": count, **({"client_address": key} if key != "detection" else {})}
                    self.detector.raise_in_code(FLOOD_RULE, "client_address" if key != "detection" else "component", key, event, [], count,
                                                FLOOD_TEXT)
            else:
                self.flood["peak"] = max(self.flood["peak"], count)
                self.flood["alerts"] += max(0, count - self.flood_at // 2)  # a rough running size; the record keeps the peak exactly
                with self.store.lock, self.store.db:
                    self.store.db.execute("UPDATE floods SET peak = ?, alerts = ? WHERE number = ?",
                                          (self.flood["peak"], self.flood["alerts"], self.flood["number"]))
        elif self.flood is not None:
            self.calm_since = self.calm_since or now
            if now - self.calm_since >= CALM_AFTER:
                with self.store.lock, self.store.db:
                    self.store.db.execute("UPDATE floods SET ended = ? WHERE number = ?", (state.stamp(now), self.flood["number"]))
                self.flood, self.calm_since = None, None
        return self.flood

    def flooding(self) -> bool:
        return self.flood is not None

    def quiet_for(self, severity: str) -> bool:
        """Whether an automatic case for a campaign of this severity should wait: during a flood, only critical ones open."""
        return self.flooding() and severity != "critical"

    def keys(self, activity: Any, now: float | None = None) -> str | None:
        """The AI key's own use, watched like any other asset: far more requests in ten minutes than the hourly budget allows for, or
        many requests that no part of the SOC said it made, is a stolen key or a loop gone wrong. DET-118 once an hour; the hourly
        budget in code still stops the spending itself."""
        now = time.time() if now is None else now
        if activity is None or now - self.key_told < 3600:
            return None
        with self.store.lock:
            recent, unnamed = self.store.db.execute("SELECT COUNT(*), COALESCE(SUM(COALESCE(purpose, '') = ''), 0) FROM llm_calls WHERE at >= ?",
                                                    (now - 600,)).fetchone()
        budget = activity.budget()
        why = (f"{recent} requests to the AI provider in ten minutes, more than half of the hourly budget of {budget}" if recent >= max(30, budget // 2)
               else f"{unnamed} requests to the AI provider in ten minutes that no part of the SOC said it made" if unnamed >= KEY_UNNAMED else None)
        if why is None:
            return None
        self.key_told = now
        if self.detector is not None:
            self.detector.raise_in_code(AI_KEY_RULE, "component", "ai provider", {"component": "soc"}, [], recent, KEY_TEXT.replace("{why}", why))
        return why

    def outside_use(self, hours: list[dict[str, Any]]) -> str | None:
        """The AI provider's own count for the SOC's key, against what the SOC itself asked for in the same hours. Clearly more there
        than here means someone else uses the key: DET-118. A call can end in the next hour, so the hours are compared together."""
        theirs = sum(h["output"] for h in hours)
        ours = sum(state.rows(self.store, "SELECT COALESCE(SUM(completion_tokens), 0) AS n FROM llm_calls WHERE at >= ? AND at < ?",
                              state.seconds(h["start"]), state.seconds(h["end"]))[0]["n"] for h in hours)
        self.compared = {"time": state.stamp(), "hours": len(hours), "theirs": theirs, "ours": ours}
        if theirs - ours <= max(USE_SLACK, ours * 0.25):
            return None
        why = f"the provider counted {theirs} output tokens in {len(hours)} hour(s), and the SOC itself asked for {ours}"
        if self.detector is not None:
            self.detector.raise_in_code(AI_KEY_RULE, "component", "ai key used elsewhere", {"component": "soc"}, [], theirs, KEY_TEXT.replace("{why}", why))
        return why

    def key_age(self, mark: str, now: float | None = None) -> dict[str, Any] | None:
        """How long the AI key in use has been the same one, by a fingerprint. Changing it is a person's work: the SOC only reminds."""
        if not mark:
            self.key = None
            return None
        now = time.time() if now is None else now
        kept = state.get(self.store, "ai_key", {})
        if kept.get("mark") != mark:
            kept = {"mark": mark, "since": now}
            state.put(self.store, "ai_key", kept)
        days = int((now - kept["since"]) // 86400)
        self.key = {"days": days, "rotate_after": ROTATE_AFTER, "due": days >= ROTATE_AFTER, "since": state.stamp(kept["since"])}
        return self.key

    def overview(self) -> dict[str, Any]:
        count, sources = self.rate()
        return {"ai_key": self.key, "ai_key_compared": self.compared, "flooding": self.flooding(), "per_minute": count, "flood_at": self.flood_at, "calm_after_seconds": CALM_AFTER,
                "top_sources": sources.most_common(5), "floods": state.rows(self.store, "SELECT * FROM floods ORDER BY number DESC LIMIT 20"),
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
