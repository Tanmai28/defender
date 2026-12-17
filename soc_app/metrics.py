"""The SOC's figures, worked out from its own database every time they are asked for. Nothing here is estimated.

- The funnel: how many events became signals, alerts, real attacks, campaigns and cases.
- Speed: for each campaign, how long from the first suspicious event to the alert, to containment and to a proven repair.
- Business resilience: what customers experienced while the SOC defended. Every gateway request is counted as a
  customer's or an attacker's, and as served, refused by the SOC, or unavailable.
- Deadlines: how long each question for a person has waited, against the charter's response times.
"""

import json
import statistics
import time
from typing import Any

from . import state
from .state import seconds
from .telemetry import Store

# Routine by themselves: ordinary traffic and housekeeping. Everything else is a signal. Rules still count these where it matters.
QUIET_KINDS = ("heartbeat", "request", "control", "decoy_port_ready", "delivery_restored", "login_success", "login_password_ok", "records_read",
               "payment_created", "signin")
CONTAINING = ("block_indicator", "disable_account", "isolate_host", "block_behavior", "force_recheck")
EXPLOITING = ("initial_access", "persistence", "lateral_movement", "collection")  # past looking and guessing: the attack got something
SLA = {"critical": 15 * 60, "high": 60 * 60, "medium": 4 * 3600, "low": 24 * 3600}  # the charter's response times, in seconds


def middle(values: list[float]) -> float | None:
    return round(statistics.median(values), 2) if values else None


class Metrics:
    def __init__(self, store: Store, detector: Any, responder: Any = None, verifier: Any = None, behavior: Any = None, predictor: Any = None,
                 activity: Any = None):
        self.store, self.detector, self.responder, self.verifier = store, detector, responder, verifier
        self.behavior, self.predictor, self.activity = behavior, predictor, activity
        self.recovery: Any = None  # soc_app/recovery.py, when it runs
        self._cache: dict[str, tuple[float, Any]] = {}

    def cached(self, name: str, seconds_: float, work: Any) -> Any:
        at, value = self._cache.get(name, (0.0, None))
        if time.time() - at > seconds_:
            value = work()
            self._cache[name] = (time.time(), value)
        return value

    def attackers(self) -> set[str]:
        """Addresses in a campaign whose alerts the Verifier did not all dismiss as false alarms."""
        found = state.rows(self.store, """SELECT a.subjects FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                          WHERE a.campaign IS NOT NULL AND COALESCE(v.verdict, 'real') != 'false_alarm'""")
        return {s.split(":", 1)[1] for r in found for s in json.loads(r["subjects"]) if s.startswith("address:")}

    # --- The funnel ---

    def funnel(self, minutes: int = 60) -> dict[str, Any]:
        since = time.time() - 60 * minutes
        with self.store.lock:
            db = self.store.db
            events = db.execute("SELECT COUNT(*) FROM events WHERE received >= ? AND kind != 'heartbeat'", (since,)).fetchone()[0]
            signals = db.execute(f"""SELECT COUNT(*) FROM events WHERE received >= ? AND (kind NOT IN ({','.join('?' * len(QUIET_KINDS))})
                                     OR (kind = 'request' AND component = 'gateway' AND status >= 400))""", (since, *QUIET_KINDS)).fetchone()[0]
            alerts = db.execute("SELECT COUNT(*), COALESCE(SUM(hits), 0) FROM alerts WHERE created >= ?", (since,)).fetchone()
            verdicts = {r[0]: r[1] for r in db.execute("SELECT v.verdict, COUNT(*) FROM verdicts v JOIN alerts a ON a.id = v.alert WHERE a.created >= ? "
                                                       "GROUP BY v.verdict", (since,))}
            campaigns = db.execute("SELECT COUNT(*) FROM campaigns WHERE created >= ? AND status != 'joined'", (since,)).fetchone()[0]
            cases = db.execute("SELECT COUNT(*) FROM actions WHERE action = 'open_case' AND time >= ?", (state.stamp(since),)).fetchone()[0]
            actions = db.execute("SELECT COUNT(*) FROM actions WHERE outcome = 'done' AND actor != 'person' AND action NOT IN ('hold_response', "
                                 "'release_response', 'verify_repair') AND time >= ?", (state.stamp(since),)).fetchone()[0]
            sources = [dict(r) for r in db.execute(f"""SELECT component, COUNT(*) AS events, SUM(kind NOT IN ({','.join('?' * len(QUIET_KINDS))})) AS signals
                                                        FROM events WHERE received >= ? AND kind != 'heartbeat' GROUP BY component
                                                        ORDER BY events DESC""", (*QUIET_KINDS, since))]
            kinds = [dict(r) for r in db.execute(f"""SELECT component, kind, COUNT(*) AS count FROM events WHERE received >= ?
                                                     AND kind NOT IN ({','.join('?' * len(QUIET_KINDS))}) GROUP BY component, kind ORDER BY count DESC LIMIT 40""",
                                                 (since, *QUIET_KINDS))]
        return {"minutes": minutes, "events": events, "signals": signals, "alerts": alerts[0], "matches": alerts[1],
                "real": verdicts.get("real", 0), "unsure": verdicts.get("unsure", 0), "false_alarm": verdicts.get("false_alarm", 0),
                "campaigns": campaigns, "cases": cases, "actions": actions, "sources": sources, "kinds": kinds}

    # --- Speed ---

    def speed(self, size: int = 40) -> dict[str, Any]:
        rows = []
        for c in self.detector.campaigns()[:size]:
            first = state.rows(self.store, "SELECT id, created, evidence, first_time FROM alerts WHERE campaign = ? ORDER BY number LIMIT 1", c["id"])
            if not first:
                continue
            ids = json.loads(first[0]["evidence"])
            # From the moment the sensor saw the event, by the event's own time: the wait for the log to be shipped counts too.
            happened = state.rows(self.store, "SELECT time FROM events WHERE id = ?", ids[0]) if ids else []
            seen = seconds(happened[0]["time"]) if happened else None
            contained = state.rows(self.store, f"""SELECT MIN(time) AS t FROM actions WHERE campaign = ? AND outcome = 'done'
                                                   AND action IN ({','.join('?' * len(CONTAINING))})""", c["id"], *CONTAINING)[0]["t"]
            repaired = state.rows(self.store, """SELECT MAX(time) AS t FROM actions WHERE campaign = ? AND action = 'verify_repair' AND outcome = 'done'
                                                 AND result LIKE '%"passed": true%'""", c["id"])[0]["t"]
            created = first[0]["created"]
            # Early warning: how long before its first exploit the SOC had already raised an alert on this attack. An attack that was
            # contained and never got past looking and guessing was stopped before any exploit.
            exploit = state.rows(self.store, f"SELECT MIN(created) AS t FROM alerts WHERE campaign = ? AND stage IN ({','.join('?' * len(EXPLOITING))})",
                                 c["id"], *EXPLOITING)[0]["t"]
            rows.append({"campaign": c["id"], "severity": c["severity"], "status": c["status"], "first_time": c["first_time"],
                         "detect_seconds": round(max(0.0, created - seen), 2) if seen else None,
                         "contain_seconds": round(max(0.0, seconds(contained) - created), 2) if contained else None,
                         "repair_seconds": round(max(0.0, seconds(repaired) - created), 2) if repaired else None,
                         "warning_seconds": round(max(0.0, exploit - created), 2) if exploit else None,
                         "stopped_before_exploit": bool(contained) and not exploit})
        return {"campaigns": rows, "detect": middle([r["detect_seconds"] for r in rows if r["detect_seconds"] is not None]),
                "contain": middle([r["contain_seconds"] for r in rows if r["contain_seconds"] is not None]),
                "repair": middle([r["repair_seconds"] for r in rows if r["repair_seconds"] is not None]),
                "warning": middle([r["warning_seconds"] for r in rows if r["warning_seconds"]]),
                "stopped_before_exploit": sum(r["stopped_before_exploit"] for r in rows),
                "reached_exploit": sum(r["warning_seconds"] is not None for r in rows),
                "contained": sum(r["contain_seconds"] is not None for r in rows), "repaired": sum(r["repair_seconds"] is not None for r in rows)}

    # --- Business resilience ---

    def resilience(self, minutes: int = 60) -> dict[str, Any]:
        return self.cached(f"resilience{minutes}", 4, lambda: self._resilience(minutes))

    def _resilience(self, minutes: int) -> dict[str, Any]:
        since, attackers = time.time() - 60 * minutes, self.attackers()
        found = state.rows(self.store, """SELECT CAST(received / 60 AS INTEGER) AS minute, client_address AS address, json_extract(data, '$.outcome') AS outcome,
                                                 status, COUNT(*) AS n FROM events WHERE component = 'gateway' AND kind = 'request' AND received >= ?
                                          GROUP BY 1, 2, 3, 4""", since)
        timeline: dict[int, dict[str, int]] = {}
        totals = {"customers_served": 0, "customers_refused": 0, "customers_unavailable": 0, "attackers_served": 0, "attackers_refused": 0}
        hurt: dict[str, int] = {}
        for r in found:
            who = "attackers" if r["address"] in attackers else "customers"
            outcome = str(r["outcome"] or "")
            how = ("refused" if outcome.startswith(("blocked", "rate limited", "virtual patch")) else
                   "unavailable" if outcome != "forwarded" or (r["status"] or 0) >= 500 else "served")
            key = f"{who}_{'refused' if who == 'attackers' and how != 'served' else how}"
            bucket = timeline.setdefault(r["minute"], dict.fromkeys(totals, 0))
            bucket[key] += r["n"]
            totals[key] += r["n"]
            if who == "customers" and how != "served":
                hurt[r["address"]] = hurt.get(r["address"], 0) + r["n"]
        now = int(time.time() / 60)
        series = [{"minute": m, "time": state.stamp(m * 60)[11:16], **timeline.get(m, dict.fromkeys(totals, 0))} for m in range(now - minutes + 1, now + 1)]
        customers = totals["customers_served"] + totals["customers_refused"] + totals["customers_unavailable"]
        under = [s for s in series if s["attackers_served"] + s["attackers_refused"]]
        under_total = sum(s["customers_served"] + s["customers_refused"] + s["customers_unavailable"] for s in under)
        attack = totals["attackers_served"] + totals["attackers_refused"]
        status: dict[str, Any] = {}
        if self.responder is not None:
            try:
                gateway, portal = self.responder.controls.call("gateway", "status"), self.responder.controls.call("portal", "status")
                status = {"blocks": len(gateway["blocks"]), "limits": len(gateway["limits"]), "isolated": sorted(gateway["isolated"]),
                          "locked": portal["locked"], "rechecking": portal.get("rechecking", []), "sessions": portal["sessions"],
                          "open_weaknesses": [w["id"] for w in portal["weaknesses"] if w["open"]],
                          "closed_weaknesses": [w["id"] for w in portal["weaknesses"] if not w["open"]],
                          "customer_blocks": [t for t in gateway["blocks"] if t.startswith("address:") and t[8:] not in attackers]}
            except Exception as e:  # noqa: BLE001  shown on the page as it is
                status = {"error": f"The infrastructure did not answer ({type(e).__name__})."}
        return {"minutes": minutes, "series": series, "totals": totals,
                "customers_served_share": round(100 * totals["customers_served"] / customers, 2) if customers else None,
                "customers_served_under_attack": round(100 * sum(s["customers_served"] for s in under) / under_total, 2) if under_total else None,
                "minutes_under_attack": len(under), "attack_refused_share": round(100 * totals["attackers_refused"] / attack, 2) if attack else None,
                "customers_affected": [{"address": a, "requests": n} for a, n in sorted(hurt.items(), key=lambda x: -x[1])[:10]],
                "attackers": len(attackers), "status": status}

    # --- Deadlines for people ---

    def deadlines(self) -> list[dict[str, Any]]:
        out = []
        for r in state.rows(self.store, "SELECT id, created, action, target, severity, campaign FROM requests WHERE status = 'waiting' ORDER BY number"):
            age, limit = time.time() - seconds(r["created"]), SLA.get(r["severity"] or "medium", SLA["medium"])
            out.append({"id": r["id"], "what": f"{r['action'].replace('_', ' ')} {r['target']}", "where": "Response", "severity": r["severity"] or "medium",
                        "waiting_seconds": round(age), "left_seconds": round(limit - age), "campaign": r["campaign"]})
        for r in state.rows(self.store, "SELECT id, at, question, campaign FROM checks WHERE status = 'waiting' ORDER BY number"):
            age = time.time() - r["at"]
            out.append({"id": r["id"], "what": r["question"], "where": "Users and entities", "severity": "high", "waiting_seconds": round(age),
                        "left_seconds": round(30 * 60 - age), "campaign": r["campaign"]})
        if self.recovery is not None:  # every attack not yet recovered, against its recovery deadline
            for r in self.recovery.overview()["running"]:
                out.append({"id": r["campaign"], "what": f"Recover {r['campaign']}: {'; '.join(r['missing'][:2]) or 'checking'}", "where": "Response",
                            "severity": "critical", "waiting_seconds": round(time.time() - seconds(r["started"])), "left_seconds": r["left_seconds"],
                            "campaign": r["campaign"]})
        return sorted(out, key=lambda r: r["left_seconds"])

    # --- Coverage of attack techniques ---

    def coverage(self) -> dict[str, Any]:
        fired = {r["rule"]: r["n"] for r in state.rows(self.store, "SELECT rule, COUNT(*) AS n FROM alerts GROUP BY rule")}
        stages: dict[str, dict[str, Any]] = {}
        for rule in self.detector.rules:
            s = stages.setdefault(rule.stage, {"stage": rule.stage, "rules": 0, "active": 0, "fired": 0, "techniques": {}})
            s["rules"] += 1
            s["active"] += rule.status == "active"
            s["fired"] += bool(fired.get(rule.id))
            t = s["techniques"].setdefault(rule.technique, {"technique": rule.technique, "rules": [], "alerts": 0})
            t["rules"].append(rule.id)
            t["alerts"] += fired.get(rule.id, 0)
        for s in stages.values():
            s["techniques"] = list(s["techniques"].values())
        return {"stages": list(stages.values()), "rules": len(self.detector.rules), "techniques": len({r.technique for r in self.detector.rules})}

    def overview(self) -> dict[str, Any]:
        return {"funnel": self.funnel(), "speed": self.speed(), "resilience": self.resilience(), "deadlines": self.deadlines(),
                "coverage": self.coverage(), "ai": self.activity.usage() if self.activity else None,
                "prediction": self.predictor.accuracy() if self.predictor else None,
                "recovery": self.recovery.overview() if self.recovery is not None else None}
