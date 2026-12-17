"""Recovery within a deadline: a clock for every attack, and the SOC driving its own repair until the clock is met.

The response plan sets the deadline (`recover_within_minutes`, 15). For every campaign with at least one alert the Verifier rates
real, the clock starts at the first suspicious event (the first event in the evidence of its first alert, by the sensor's own time)
and counts, in code:

- contained: every attacking address is refused at the gateway, or a containing action ran for the campaign;
- repaired: every system or account the campaign's attack types must prove (soc_app/defense.py) has passed its repair check since
  the campaign began;
- nothing left isolated or locked.

While it is not recovered, the clock runs the campaign's defense again every DRIVE_EVERY seconds (containment, repair, and the
repair checks), under the plan like every other action. At two thirds of the deadline it escalates: the campaign, what is still
missing and which requests wait for a person are recorded and shown first. A campaign recovered in time counts as met; one past its
deadline as missed. Both are measured, not claimed.
"""

import json
import threading
import time
from typing import Any

from . import state
from .defense import plan_for
from .state import seconds
from .telemetry import Store

DRIVE_EVERY = 60      # seconds between drives of an unrecovered campaign's defense
OLD = 30 * 60         # a campaign already quiet this long when the clock first sees it started before the clock: not timed
CONTAINING = ("block_indicator", "disable_account", "isolate_host", "block_behavior", "force_recheck")
ACTOR = "soc recovery"


class RecoveryClock:
    def __init__(self, store: Store, detector: Any, responder: Any, every: float = 5.0):
        self.store, self.detector, self.responder, self.every = store, detector, responder, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.driven: dict[str, float] = {}
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS recovery (
                campaign TEXT PRIMARY KEY, started TEXT NOT NULL, deadline TEXT NOT NULL, status TEXT NOT NULL, recovered_at TEXT, seconds REAL,
                missing TEXT NOT NULL DEFAULT '[]', escalated TEXT, updated REAL NOT NULL)""")

    def minutes(self) -> int:
        value = self.responder.plan.playbook.get("recover_within_minutes", 15)
        return value if type(value) is int and 1 <= value <= 1440 else 15

    # --- Running ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=15)

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                self.step()
            except Exception:  # noqa: BLE001  a service may be restarting; the next round tries again
                self.errors += 1

    # --- The clock ---

    def step(self) -> list[dict[str, Any]]:
        out = []
        known = {r["campaign"]: r for r in state.rows(self.store, "SELECT * FROM recovery")}
        try:
            gateway, portal = self.responder.controls.call("gateway", "status"), self.responder.controls.call("portal", "status")
            unresolved = self.responder.unresolved()
        except Exception:  # noqa: BLE001  without the systems' own state nothing can be judged this round
            return out
        for c in self.detector.campaigns():
            row = known.get(c["id"])
            if row and (row["status"] in ("recovered", "before_clock") or row["status"] == "missed" and row["recovered_at"]):
                continue  # settled. A missed campaign is still driven and timed until it does recover
            alerts = state.rows(self.store, """SELECT a.* FROM alerts a JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ? AND v.verdict = 'real'
                                               ORDER BY a.number""", c["id"])
            if not alerts:
                continue  # not a confirmed attack: nothing to recover from yet
            started = self._started(c["id"], alerts[0]) or c["first_time"]
            if row is None and c["last_time"] and time.time() - seconds(c["last_time"]) > OLD:
                self._save(c["id"], started, started, "before_clock", None, [])
                continue
            limit = 60 * self.minutes()
            deadline = state.stamp(seconds(started) + limit)
            missing = self._missing(c, alerts, gateway, portal, unresolved, started)
            now = time.time()
            if not missing:
                took = round(now - seconds(started), 1)
                status = "recovered" if took <= limit else "missed"
                self._save(c["id"], started, deadline, status, state.stamp(now), [], took)
                self.responder._record(ACTOR, "recovered", c["id"], {}, f"Within {self.minutes()} minutes: {'yes' if status == 'recovered' else 'no'}",
                                       "not needed", "done", f"Contained, every repair proven and nothing left isolated or locked, "
                                       f"{round(took / 60, 1)} minutes after the first suspicious event.", c["id"])
                out.append({"campaign": c["id"], "status": status, "seconds": took})
                continue
            status = "missed" if now > seconds(deadline) else "running"
            self._save(c["id"], started, deadline, status, None, missing)
            if status == "missed" and not (row and row["status"] == "missed"):
                self.responder._record(ACTOR, "recovery_missed", c["id"], {}, "; ".join(missing)[:300], "not needed", "done",
                                       f"Not recovered within {self.minutes()} minutes. Still missing: {'; '.join(missing)}"[:1000], c["id"])
            if status == "running" and now - seconds(started) >= limit * 2 / 3 and not (row and row["escalated"]):
                self._escalate(c["id"], missing)
            if now - self.driven.get(c["id"], 0) >= DRIVE_EVERY:
                self.driven[c["id"]] = now
                self._drive(alerts)
            out.append({"campaign": c["id"], "status": status, "missing": missing})
        return out

    def _started(self, campaign: str, first: dict[str, Any]) -> str | None:
        """The first suspicious event: the earliest event in the evidence of any of the campaign's alerts, by the sensor's own time."""
        ids = []
        for a in state.rows(self.store, "SELECT evidence FROM alerts WHERE campaign = ?", campaign):
            ids += [i for i in json.loads(a["evidence"]) if isinstance(i, int)][:3]
        if not ids:
            return None
        found = state.rows(self.store, f"SELECT MIN(time) AS t FROM events WHERE id IN ({','.join('?' * len(ids[:200]))})", *ids[:200])
        return found[0]["t"] if found and found[0]["t"] else None

    def _missing(self, c: dict[str, Any], alerts: list[dict[str, Any]], gateway: dict[str, Any], portal: dict[str, Any], unresolved: list[str],
                 started: str) -> list[str]:
        missing = []
        blocked = set(gateway.get("blocks", {}))
        contained = bool(state.rows(self.store, f"""SELECT 1 FROM actions WHERE campaign = ? AND outcome = 'done'
                                                   AND action IN ({','.join('?' * len(CONTAINING))}) LIMIT 1""", c["id"], *CONTAINING))
        loose = [a for a in (s.split(":", 1)[1] for s in c["subjects"] if s.startswith("address:")) if f"address:{a}" not in blocked]
        if loose and not contained:
            missing.append(f"not contained: {', '.join(loose[:3])} can still reach the gateway")
        prove: list[str] = []
        for a in alerts:
            a = {**a, "subjects": json.loads(a["subjects"]) if isinstance(a["subjects"], str) else a["subjects"]}
            for target in plan_for(a, portal).prove:
                if target not in prove:
                    prove.append(target)
        for target in prove:
            raw = state.rows(self.store, "SELECT value FROM response_state WHERE name = ?", f"check:{target}")
            check = json.loads(raw[0]["value"]) if raw else {}
            if not check.get("passed") or seconds(check.get("time") or started) < seconds(started):
                missing.append(f"repair of {target} not proven")
        missing += [f"{u}" for u in unresolved]
        waiting = state.rows(self.store, "SELECT id, action, target FROM requests WHERE status = 'waiting' AND campaign = ? ORDER BY number LIMIT 5", c["id"])
        missing += [f"waiting for a person: {w['id']} {w['action'].replace('_', ' ')} {w['target']}" for w in waiting]
        return missing

    def _drive(self, alerts: list[dict[str, Any]]) -> None:
        """Run the campaign's defense again, from its latest real alert: containment, repair and the repair checks, under the plan."""
        latest = dict(alerts[-1])
        latest["subjects"] = json.loads(latest["subjects"]) if isinstance(latest["subjects"], str) else latest["subjects"]
        latest["evidence"] = json.loads(latest["evidence"]) if isinstance(latest["evidence"], str) else latest["evidence"]
        try:
            self.responder._respond(latest)
        except Exception:  # noqa: BLE001  the record shows what ran; the next drive tries again
            self.errors += 1

    def _escalate(self, campaign: str, missing: list[str]) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE recovery SET escalated = ? WHERE campaign = ?", (state.stamp(), campaign))
        self.responder._record(ACTOR, "recovery_escalated", campaign, {}, "; ".join(missing)[:300], "not needed", "done",
                               f"Two thirds of the {self.minutes()} minutes are gone and the campaign is not recovered. Still missing: "
                               f"{'; '.join(missing)}"[:1000], campaign)

    def _save(self, campaign: str, started: str, deadline: str, status: str, recovered_at: str | None, missing: list[str],
              took: float | None = None) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("""INSERT INTO recovery (campaign, started, deadline, status, recovered_at, seconds, missing, updated)
                                     VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (campaign) DO UPDATE SET started = excluded.started,
                                     deadline = excluded.deadline, status = excluded.status, recovered_at = excluded.recovered_at,
                                     seconds = excluded.seconds, missing = excluded.missing, updated = excluded.updated""",
                                  (campaign, started, deadline, status, recovered_at, took, json.dumps(missing), time.time()))

    # --- Reading ---

    def overview(self) -> dict[str, Any]:
        rows = state.rows(self.store, "SELECT * FROM recovery WHERE status != 'before_clock' ORDER BY started DESC LIMIT 60")
        now = time.time()
        for r in rows:
            r["missing"] = json.loads(r["missing"])
            r["left_seconds"] = round(seconds(r["deadline"]) - now) if r["status"] == "running" else None
        done = [r for r in rows if r["status"] == "recovered" or r["status"] == "missed" and r["recovered_at"]] + \
               [r for r in rows if r["status"] == "missed" and not r["recovered_at"]]
        met = [r for r in done if r["status"] == "recovered"]
        times = sorted(r["seconds"] for r in done if r["seconds"] is not None)
        return {"minutes": self.minutes(), "campaigns": rows, "running": [r for r in rows if r["status"] == "running"],
                "met": len(met), "missed": len(done) - len(met), "met_share": round(100 * len(met) / len(done), 1) if done else None,
                "median_seconds": times[len(times) // 2] if times else None,
                "thread": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
