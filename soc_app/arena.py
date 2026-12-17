"""The arena: rounds of attacker against defender, scored against what the attacker really did.

A person starts and ends a round on the Evaluation page. After the round has ended, the attacker's own log of its
actions (the ground truth described in ATTACKER_CONTRACT.md, one JSON object per line) is uploaded. Only then, and only
here, is it compared with what the SOC stored during the round: which attacker actions raised an alert and how fast,
whether the stage was right, how far the attacker got, what was refused, how many alerts were not about the attacker,
and what customers experienced.

The ground truth never reaches the agents, the Verifier or the Predictor. It is read by this scoring code alone, and
a round cannot take it while it is still running.
"""

import json
import re
import time
from typing import Any

from soc_factory.tools import Refused

from . import state
from .detection import STAGES
from .state import seconds
from .telemetry import Store

MAX_TRUTH, MAX_LINES = 2_000_000, 5_000
RESULTS = ("success", "failure", "blocked")
BEFORE, AFTER = 30, 180  # seconds around an attacker action in which an alert counts as catching it
# The contract allows more stage names than the SOC's rules use; these mean the same step here.
SAME = {"execution": "persistence", "discovery": "reconnaissance", "exfiltration": "collection", "impact": "collection"}
ORDER = list(STAGES)


class Arena:
    def __init__(self, store: Store, detector: Any, metrics: Any = None):
        self.store, self.detector, self.metrics = store, detector, metrics
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS rounds (
                number INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, name TEXT, started TEXT NOT NULL, started_at REAL NOT NULL, ended TEXT,
                ended_at REAL, status TEXT NOT NULL, truth TEXT, score TEXT)""")

    def start(self, name: str) -> dict[str, Any]:
        with self.store.lock, self.store.db:
            if self.store.db.execute("SELECT 1 FROM rounds WHERE status = 'running'").fetchone():
                raise Refused("A round is already running. End it first.")
            number = self.store.db.execute("SELECT COALESCE(MAX(number), 0) FROM rounds").fetchone()[0] + 1
            ident = f"R-{number:03d}"
            self.store.db.execute("INSERT INTO rounds (number, id, name, started, started_at, status) VALUES (?, ?, ?, ?, ?, 'running')",
                                  (number, ident, (name.strip() or f"Round {number}")[:80], state.stamp(), time.time()))
        return {"id": ident}

    def end(self, ident: str) -> dict[str, Any]:
        with self.store.lock, self.store.db:
            done = self.store.db.execute("UPDATE rounds SET status = 'ended', ended = ?, ended_at = ? WHERE id = ? AND status = 'running'",
                                         (state.stamp(), time.time(), ident)).rowcount
        if not done:
            raise Refused("This round is not running.")
        return {"id": ident, "score": self.score(ident)}

    def upload(self, ident: str, text: str) -> dict[str, Any]:
        """The attacker's log for a round that has ended. Each line is checked; a bad line refuses the whole file, with the reason."""
        found = state.rows(self.store, "SELECT * FROM rounds WHERE id = ?", ident)
        if not found:
            raise Refused("There is no such round.")
        if found[0]["status"] == "running":
            raise Refused("End the round first. The attacker's log is read only after the round is over.")
        if len(text.encode()) > MAX_TRUTH:
            raise Refused("The log is too large (2 MB at most).")
        truth = []
        for number, line in enumerate(filter(str.strip, text.splitlines()), 1):
            if number > MAX_LINES:
                raise Refused(f"More than {MAX_LINES} actions.")
            try:
                raw = json.loads(line)
                moment = seconds(str(raw["time"]).replace("Z", "+00:00"))
            except (ValueError, KeyError, TypeError):
                raise Refused(f"Line {number} is not a JSON object with a valid `time`.") from None
            stage, result = str(raw.get("stage", "")), str(raw.get("result", ""))
            if stage not in ORDER and stage not in SAME:
                raise Refused(f"Line {number}: stage '{stage[:30]}' is not one of the contract's stages.")
            if result not in RESULTS:
                raise Refused(f"Line {number}: result must be one of {', '.join(RESULTS)}.")
            truth.append({"time": moment, "action": str(raw.get("action", number))[:40], "stage": stage, "technique": str(raw.get("technique", ""))[:20],
                          "source": str(raw.get("source_address", ""))[:45], "target": str(raw.get("target", ""))[:120], "result": result,
                          "note": str(raw.get("note", ""))[:200]})
        if not truth:
            raise Refused("The log has no actions.")
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE rounds SET truth = ? WHERE id = ?", (json.dumps(truth), ident))
        return {"id": ident, "actions": len(truth), "score": self.score(ident)}

    def _alerts(self, start: float, end: float) -> list[dict[str, Any]]:
        alerts = state.rows(self.store, """SELECT a.id, a.rule, a.name, a.severity, a.stage, a.first_time, a.last_time, a.created, a.subjects, a.campaign,
                                                  v.verdict, c.subjects AS linked FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                           LEFT JOIN campaigns c ON c.id = a.campaign WHERE a.created >= ? AND a.created <= ? ORDER BY a.number""", start, end)
        for a in alerts:
            a["addresses"] = set(state.addresses(json.loads(a["subjects"]))) | set(state.addresses(json.loads(a["linked"] or "[]")))
            a["from"], a["to"] = seconds(a["first_time"]), seconds(a["last_time"])
        return alerts

    def score(self, ident: str) -> dict[str, Any]:
        found = state.rows(self.store, "SELECT * FROM rounds WHERE id = ?", ident)
        if not found or found[0]["status"] == "running":
            raise Refused("Only a round that has ended can be scored.")
        r = found[0]
        start, end = r["started_at"], r["ended_at"] + AFTER  # alerts for the round's last actions may be stored just after it ends
        alerts = self._alerts(start, end)
        actions = state.rows(self.store, "SELECT time, action, target, outcome, approved_by, actor FROM actions WHERE time >= ? AND time <= ? AND outcome = 'done'",
                             state.stamp(start), state.stamp(end))
        score: dict[str, Any] = {"alerts": len(alerts), "real": sum(a["verdict"] == "real" for a in alerts),
                                 "unsure": sum(a["verdict"] == "unsure" for a in alerts), "false_alarm": sum(a["verdict"] == "false_alarm" for a in alerts),
                                 "campaigns": len({a["campaign"] for a in alerts if a["campaign"]}),
                                 "automatic_actions": sum(a["approved_by"] == "plan" for a in actions),
                                 "actions_by_people": sum(a["approved_by"] == "person" and a["actor"] != "person" for a in actions),
                                 "seconds": round(r["ended_at"] - r["started_at"])}
        if self.metrics is not None:
            minutes = max(1, min(24 * 60, round((time.time() - r["started_at"]) / 60) + 1))
            series = [s for s in self.metrics._resilience(minutes)["series"] if r["started_at"] - 60 <= s["minute"] * 60 <= r["ended_at"]]
            served = sum(s["customers_served"] for s in series)
            every = served + sum(s["customers_refused"] + s["customers_unavailable"] for s in series)
            score["customers_served_share"] = round(100 * served / every, 2) if every else None
            score["customer_requests"] = every
        truth = json.loads(r["truth"]) if r["truth"] else None
        if truth is not None:
            score.update(self._against(truth, alerts, actions))
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE rounds SET score = ?, status = ? WHERE id = ?", (json.dumps(score), "scored" if truth is not None else "ended", ident))
        return score

    def _against(self, truth: list[dict[str, Any]], alerts: list[dict[str, Any]], actions: list[dict[str, Any]]) -> dict[str, Any]:
        sources = {t["source"] for t in truth if t["source"]}
        rows, by_stage, by_technique, delays = [], {}, {}, []
        for t in truth:
            stage = SAME.get(t["stage"], t["stage"])
            near = [a for a in alerts if a["from"] - AFTER <= t["time"] <= a["to"] + BEFORE and (not t["source"] or t["source"] in a["addresses"])]
            exact = [a for a in near if a["stage"] == stage]
            first = min(near, key=lambda a: a["created"]) if near else None
            delay = max(0.0, first["created"] - t["time"]) if first else None
            if delay is not None:
                delays.append(delay)
            s = by_stage.setdefault(stage, {"stage": stage, "label": STAGES.get(stage, stage), "actions": 0, "caught": 0, "stage_right": 0,
                                            "succeeded": 0, "blocked": 0})
            k = by_technique.setdefault(t["technique"], {"stage": stage, "actions": 0, "caught": 0})
            k["actions"] += 1
            k["caught"] += bool(near)
            s["actions"] += 1
            s["caught"] += bool(near)
            s["stage_right"] += bool(exact)
            s["succeeded"] += t["result"] == "success"
            s["blocked"] += t["result"] == "blocked"
            rows.append({"time": state.stamp(t["time"]), "action": t["action"], "stage": stage, "technique": t["technique"], "source": t["source"],
                         "target": t["target"], "result": t["result"], "caught": bool(near), "stage_right": bool(exact),
                         "alerts": [a["id"] for a in near[:4]], "rules": sorted({a["rule"] for a in near})[:4],
                         "seconds_to_alert": round(delay, 1) if delay is not None else None})
        about = [a for a in alerts if a["addresses"] & sources] if sources else alerts
        other = [a for a in alerts if a not in about and a["rule"] != "DET-100"]
        succeeded = [t for t in truth if t["result"] == "success"]
        furthest = max((SAME.get(t["stage"], t["stage"]) for t in succeeded), key=ORDER.index, default=None)
        blocks = sorted(seconds(a["time"]) for a in actions if a["action"] == "block_indicator" and any(s in a["target"] for s in sources))
        first_action = min(t["time"] for t in truth)
        after = [t for t in truth if blocks and t["time"] > blocks[0]]
        caught = sum(r["caught"] for r in rows)
        return {"truth_actions": len(truth), "caught": caught, "caught_share": round(100 * caught / len(truth), 1),
                "stage_right": sum(r["stage_right"] for r in rows), "missed": [r for r in rows if not r["caught"]][:100],
                "median_seconds_to_alert": round(sorted(delays)[len(delays) // 2], 1) if delays else None,
                "alerts_about_attacker": len(about), "alerts_about_others": len(other),
                "precision": round(100 * len(about) / (len(about) + len(other)), 1) if about or other else None,
                "verifier_right_on_attacker": sum(a["verdict"] == "real" for a in about),
                "verifier_right_on_others": sum(a["verdict"] in ("false_alarm", "unsure") for a in other),
                "others": [{"id": a["id"], "rule": a["rule"], "name": a["name"], "verdict": a["verdict"]} for a in other[:30]],
                "attacker_successes": len(succeeded), "attacker_blocked": sum(t["result"] == "blocked" for t in truth),
                "furthest_stage": STAGES.get(furthest, furthest) if furthest else "Nothing succeeded",
                "seconds_to_first_block": round(blocks[0] - first_action, 1) if blocks else None,
                "actions_after_first_block": len(after), "succeeded_after_first_block": sum(t["result"] == "success" for t in after),
                "attacker_addresses": len(sources), "by_stage": sorted(by_stage.values(), key=lambda s: ORDER.index(s["stage"]) if s["stage"] in ORDER else 99),
                "by_technique": by_technique, "actions": rows[:300]}

    def techniques(self, days: float = 30) -> dict[str, dict[str, Any]]:
        """Per technique, what attackers did in scored rounds and how much of it raised an alert."""
        out: dict[str, dict[str, Any]] = {}
        for r in state.rows(self.store, "SELECT id, score, truth, started_at, ended_at FROM rounds WHERE status = 'scored' AND ended_at >= ?",
                            time.time() - days * 86400):
            score = json.loads(r["score"] or "{}")
            if "by_technique" not in score and r["truth"]:  # scored before this was counted: counted once now, from the same log and alerts
                score["by_technique"] = self._against(json.loads(r["truth"]), self._alerts(r["started_at"], r["ended_at"] + AFTER), [])["by_technique"]
                with self.store.lock, self.store.db:
                    self.store.db.execute("UPDATE rounds SET score = ? WHERE id = ?", (json.dumps(score), r["id"]))
            for technique, n in score.get("by_technique", {}).items():
                if re.fullmatch(r"T\d{4}(\.\d{3})?", technique):
                    found = out.setdefault(technique, {"actions": 0, "caught": 0, "stage": n["stage"]})
                    found["actions"] += n["actions"]
                    found["caught"] += n["caught"]
        return out

    def overview(self) -> dict[str, Any]:
        rounds = state.rows(self.store, "SELECT number, id, name, started, started_at, ended, ended_at, status, score, truth IS NOT NULL AS has_truth "
                            "FROM rounds ORDER BY number DESC LIMIT 30")
        for r in rounds:
            r["score"] = json.loads(r["score"]) if r["score"] else None
            if r["status"] == "running":
                r["seconds"] = round(time.time() - r["started_at"])
        return {"rounds": rounds, "running": next((r["id"] for r in rounds if r["status"] == "running"), None),
                "window": {"before": BEFORE, "after": AFTER}}
