"""Recovery within a deadline: a clock for every attack, and the SOC driving its own repair until the clock is met.

The response plan sets the deadline (`recover_within_minutes`, 15). For every campaign with at least one alert the Verifier rates
real, the clock starts at the first suspicious event (the first event in the evidence of its first alert, by the sensor's own time)
and counts, in code:

- contained: every attacking address is refused or slowed at the gateway, each for itself, or the account it took is held;
- covered: each hosted application it went to answers, and the gateway refuses there the kind of request that was sent, unless the
  application itself is proven repaired;
- repaired: every system or account the campaign's attack types must prove (soc_app/defense.py) has passed its repair check since
  the campaign began;
- nothing left isolated or locked;
- over: for SETTLE seconds after all that, nothing of the attack got through. What the gateway refuses does not count, what it lets
  pass does. The time to recover is the moment everything was in place and the last such request, not the end of this watch.

An attack that gets through again after that is open again (`recovery_reopened`): on the same clock while its deadline has not passed,
on a new one after it. One that missed its deadline stays missed.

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
SETTLE = 60           # seconds in which nothing of the attack may get through before it counts as recovered
OLD = 30 * 60         # a campaign already quiet this long when the clock first sees it started before the clock: not timed
CONTAINING = ("block_indicator", "disable_account", "isolate_host", "block_behavior", "force_recheck")
ACTOR = "soc recovery"
REFUSED_KINDS = ("login_blocked", "account_locked", "upload_refused", "second_step_failure")  # a system already said no


class RecoveryClock:
    def __init__(self, store: Store, detector: Any, responder: Any, every: float = 5.0, settle: float = SETTLE):
        self.store, self.detector, self.responder, self.every, self.settle = store, detector, responder, every, settle
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.driven: dict[str, float] = {}
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS recovery (
                campaign TEXT PRIMARY KEY, started TEXT NOT NULL, deadline TEXT NOT NULL, status TEXT NOT NULL, recovered_at TEXT, seconds REAL,
                missing TEXT NOT NULL DEFAULT '[]', escalated TEXT, updated REAL NOT NULL)""")
            have = {r["name"] for r in store.db.execute("PRAGMA table_info(recovery)")}
            for column in ("ready REAL", "reopened INTEGER NOT NULL DEFAULT 0"):  # when everything was in place, and how often it came back
                if column.split()[0] not in have:
                    store.db.execute(f"ALTER TABLE recovery ADD COLUMN {column}")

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
            if row and row["status"] == "before_clock":
                continue
            settled = row["recovered_at"] if row else None  # a missed campaign is still driven and timed until it does recover
            if settled and not (c["last_time"] and seconds(c["last_time"]) > seconds(settled)):
                continue
            alerts = state.rows(self.store, """SELECT a.* FROM alerts a JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ? AND v.verdict = 'real'
                                               ORDER BY a.number""", c["id"])
            if not alerts:
                continue  # not a confirmed attack: nothing to recover from yet
            started = row["started"] if row and row["reopened"] else self._started(c["id"], alerts[0]) or c["first_time"]
            if row is None and c["last_time"] and time.time() - seconds(c["last_time"]) > OLD:
                self._save(c["id"], started, started, "before_clock", None, [])
                continue
            limit = 60 * self.minutes()
            deadline = state.stamp(seconds(started) + limit)
            missing, now = self._missing(c, alerts, gateway, portal, unresolved, started), time.time()
            through = self._through(c, gateway, seconds(settled) if settled else row["ready"] if row and row["ready"] else seconds(started))
            if settled:
                if not missing and not through:
                    continue  # it tried again, and nothing of it got anywhere
                started, deadline = self._reopen(c, row, through, missing, limit, now)
                row = {**row, "recovered_at": None, "ready": None}
            ready = None if missing else row["ready"] if row and row["ready"] else now
            going = ready is not None and through is not None and through["at"] >= ready
            if going:  # also an address that was joined to this attack only later: what it got through before that counts
                ready = through["at"]
            if not missing and now - ready >= self.settle:
                took = round(ready - seconds(started), 1)
                status = "recovered" if took <= limit else "missed"
                self._save(c["id"], started, deadline, status, state.stamp(now), [], took, ready)
                self.responder._record(ACTOR, "recovered", c["id"], {}, f"Within {self.minutes()} minutes: {'yes' if status == 'recovered' else 'no'}",
                                       "not needed", "done", f"Contained, every repair proven and nothing left isolated or locked, "
                                       f"{self._span(took)} after the first suspicious event. Nothing of it got through in the "
                                       f"{round(now - ready)} seconds after that.", c["id"])
                out.append({"campaign": c["id"], "status": status, "seconds": took})
                continue
            if not missing:
                missing = [f"still going on: {through['address']} got through to {through['where']} {max(0, round(now - through['at']))} seconds ago" if going else
                           f"everything is in place; watching that nothing more gets through, {max(1, round(self.settle - (now - ready)))} seconds left"]
                if not going:  # nothing to drive or to escalate: only time has to pass, and it does not count against the deadline
                    status = "missed" if ready > seconds(deadline) else "running"
                    self._save(c["id"], started, deadline, status, None, missing, ready=ready)
                    out.append({"campaign": c["id"], "status": status, "missing": missing})
                    continue
            status = "missed" if now > seconds(deadline) else "running"
            self._save(c["id"], started, deadline, status, None, missing, ready=ready)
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

    @staticmethod
    def _span(took: float) -> str:
        return f"{round(took)} seconds" if took < 90 else f"{round(took / 60, 1)} minutes"

    def _reopen(self, c: dict[str, Any], row: dict[str, Any], through: dict[str, Any] | None, missing: list[str], limit: float, now: float) -> tuple[str, str]:
        """The attack came back after it counted as recovered. Returns when its clock started and its deadline."""
        started = row["started"]
        if row["status"] == "recovered" and now > seconds(row["deadline"]):
            started = state.stamp(through["at"] if through else min(now, seconds(c["last_time"])))  # a new round; the first one was met
        deadline = state.stamp(seconds(started) + limit)
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE recovery SET reopened = reopened + 1, recovered_at = NULL, ready = NULL, started = ?, deadline = ? WHERE campaign = ?",
                                  (started, deadline, c["id"]))
        why = f"{through['address']} got through to {through['where']} again" if through else "; ".join(missing)
        self.responder._record(ACTOR, "recovery_reopened", c["id"], {}, why[:300], "not needed", "done",
                               f"The attack went on after it counted as recovered: {why}"[:1000], c["id"])
        self.driven.pop(c["id"], None)
        return started, deadline

    def _through(self, c: dict[str, Any], gateway: dict[str, Any], since: float) -> dict[str, Any] | None:
        """The last thing of this attack after `since` that nobody refused: when, from which address, and where. Counted from the events themselves, each
        with what became of it, and not from who is blocked now: an address can be joined to the attack and blocked after it got through. The SOC's own
        decoy ports hold nothing, so reaching one is not getting through."""
        addresses = [s.split(":", 1)[1] for s in c["subjects"] if s.startswith("address:")][:200]
        if not addresses:
            return None
        guarded, after = gateway.get("apps", {}), state.stamp(since)
        marks = ",".join("?" * len(addresses))
        found = {e["id"]: e for e in state.rows(self.store, f"""SELECT id, time, component, kind, client_address, path, status, data FROM events
                     WHERE client_address IN ({marks}) AND time > ? AND kind IN ('shield', 'prediction', 'login_failure') ORDER BY id DESC LIMIT 200""", *addresses, after)}
        ids = {i for a in state.rows(self.store, "SELECT evidence FROM alerts WHERE campaign = ? AND last_time > ? ORDER BY number DESC LIMIT 50", c["id"], after)
               for i in json.loads(a["evidence"]) if isinstance(i, int) and i not in found}
        if some := sorted(ids)[-500:]:
            found.update({e["id"]: e for e in state.rows(self.store, f"""SELECT id, time, component, kind, client_address, path, status, data FROM events
                              WHERE id IN ({','.join('?' * len(some))}) AND client_address IN ({marks}) AND time > ?""", *some, *addresses, after)})
        for e in sorted(found.values(), key=lambda e: -e["id"]):
            d = json.loads(e["data"] or "{}")
            app = str(d.get("app") or "")
            unguarded = e["component"] == "applog" and app not in guarded
            if e["component"] == "decoys" or e["kind"] in REFUSED_KINDS or d.get("refused_by"):
                continue
            if e["kind"] in ("shield", "prediction") and not unguarded:
                if d.get("action") in ("refused", "held"):
                    continue
                answer = state.rows(self.store, "SELECT data FROM events WHERE id > ? AND client_address = ? AND path IS ? AND kind = 'request' AND component = ? "
                                    "ORDER BY id LIMIT 1", e["id"], e["client_address"], e["path"], e["component"])
                if not answer or json.loads(answer[0]["data"]).get("outcome", "forwarded") != "forwarded":
                    continue  # a virtual patch, a limit or a block stopped it after it was recognized
            elif e["kind"] == "request" and d.get("outcome", "forwarded") != "forwarded":
                continue
            return {"at": seconds(e["time"]), "address": e["client_address"], "where": app or e["component"]}
        return None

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
        mine = [s.split(":", 1)[1] for s in c["subjects"] if s.startswith("address:")]
        held = {str(r["target"]).removeprefix("address:") for r in state.rows(
            self.store, f"SELECT DISTINCT target FROM actions WHERE campaign = ? AND outcome = 'done' AND action IN ({','.join('?' * len(CONTAINING))})",
            c["id"], *CONTAINING)}
        # One address held says nothing about the next one. An account locked, a client refused or a service cut off holds whoever used it.
        loose = [] if held - set(mine) else [a for a in mine if a not in held and f"address:{a}" not in blocked]
        if loose:
            missing.append(f"not contained: {', '.join(loose[:3])} can still reach the gateway")
        prove: list[str] = []
        touched: dict[str, set[str]] = {}
        apps = getattr(self.responder, "apps", None)
        for a in alerts:
            a = {**a, "subjects": json.loads(a["subjects"]) if isinstance(a["subjects"], str) else a["subjects"]}
            for app, patches in (apps.of({**a, "evidence": json.loads(a["evidence"])}) if apps is not None else {}).items():
                touched.setdefault(app, set()).update(patches)
            for target in plan_for(a, portal).prove:
                if target not in prove:
                    prove.append(target)
        for target in prove:
            raw = state.rows(self.store, "SELECT value FROM response_state WHERE name = ?", f"check:{target}")
            check = json.loads(raw[0]["value"]) if raw else {}
            if not check.get("passed") or seconds(check.get("time") or started) < seconds(started):
                missing.append(f"repair of {target} not proven")
        for app, patches in touched.items():
            missing += self._application(app, patches, gateway.get("apps", {}).get(app), apps)
        missing += [f"{u}" for u in unresolved]
        waiting = state.rows(self.store, "SELECT id, action, target FROM requests WHERE status = 'waiting' AND campaign = ? ORDER BY number LIMIT 5", c["id"])
        missing += [f"waiting for a person: {w['id']} {w['action'].replace('_', ' ')} {w['target']}" for w in waiting]
        return missing

    def _application(self, ident: str, patches: set[str], guarded: dict[str, Any] | None, apps: Any) -> list[str]:
        """What still stands open at a hosted application this attack went to. One with only its log read cannot be covered: there the attack is over
        when it stops, which `_through` watches."""
        if guarded is None or not apps.known(ident):
            return []
        found = apps.findings(ident)
        out = []
        if (apps.seen.get(ident) or {}).get("answers") is False:
            out.append(f"{ident} does not answer")
        for patch in sorted(patches):
            about = [f for f in found if f["patch"] == patch]
            if patch not in guarded["patches"]:
                if not about or any(f["status"] != "closed" for f in about):
                    out.append(f"{ident} is not covered against what was sent ({patch})")
            elif any(f["status"] == "open" for f in about):
                out.append(f"the cover of {ident} is not proven ({patch})")
        return out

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
              took: float | None = None, ready: float | None = None) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("""INSERT INTO recovery (campaign, started, deadline, status, recovered_at, seconds, missing, updated, ready)
                                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (campaign) DO UPDATE SET started = excluded.started,
                                     deadline = excluded.deadline, status = excluded.status, recovered_at = excluded.recovered_at,
                                     seconds = excluded.seconds, missing = excluded.missing, updated = excluded.updated, ready = excluded.ready""",
                                  (campaign, started, deadline, status, recovered_at, took, json.dumps(missing), time.time(), ready))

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
