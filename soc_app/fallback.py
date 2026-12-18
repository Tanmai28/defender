"""When nobody answers: the lesser step that the approved plan allows, so an unanswered request does not mean nothing happens.

A request the playbook raised for a real attack waits for a person when the plan or a code rule sends it there. An attack that comes
at night is not paused while it waits. Past a deadline that depends on the severity, the SOC takes the lesser step that stops the
attack's speed without the harm the big step could do:

- block an address -> limit its speed (block_behavior): a person still gets through at a person's pace, a program does not;
- lock or reset an account -> make it prove itself again (force_recheck): the owner signs in with the second step, a stolen
  password alone does not.

The lesser step goes through `Responder.request` like every other: it runs only if the approved plan allows it, and every code rule
that sends something to a person (the stop switch, the change limit, established customers) still holds. The request itself stays
waiting for the person; the fallback is recorded once, beside it. Nothing here acts on an alert the Verifier has not rated real:
only requests the playbook, the defense or the owner's "no" raised are looked at.
"""

import threading
import time
from typing import Any

from soc_factory.tools import Refused

from .response import SERVICE_ACCOUNT, Responder, indicator, stamp

DEADLINE = {"critical": 5 * 60, "high": 10 * 60, "medium": 15 * 60, "low": 30 * 60}  # seconds a request may wait before the lesser step
ACTORS = ("soc playbook", "soc defense", "soc behavior")  # raised for an attack the Verifier rated real, or the owner said was not expected
ACTOR = "soc fallback"
EVERY = 5
AUTONOMOUS_AFTER = 5  # seconds in autonomous mode: one round, so a person who is there can still say no first
GO_AHEAD_AFTER = 0   # seconds after which a request the SOC raised and nobody answered runs as proposed; 0 is off. A person sets it (Response page)


class Fallback:
    def __init__(self, responder: Responder, every: float = EVERY):
        self.responder, self.store, self.every = responder, responder.store, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.noted: set[str] = set()  # requests whose overdue lesser step was not allowed, recorded once
        with self.store.lock, self.store.db:
            self.store.db.execute("""CREATE TABLE IF NOT EXISTS fallbacks (
                                       request TEXT PRIMARY KEY, time TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, outcome TEXT NOT NULL,
                                       detail TEXT)""")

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
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1

    @staticmethod
    def lesser(action: str, target: str) -> tuple[str, dict[str, str]] | None:
        """The lesser step for a waiting request, or None when there is none."""
        if action == "block_indicator":
            found = indicator(target)
            if found.startswith("address:") or found.startswith("client:"):
                return "block_behavior", {"target": target, "behavior": "an attack whose block waits for a person"}
        if action in ("disable_account", "reset_credentials") and target != SERVICE_ACCOUNT:
            return "force_recheck", {"target": target}
        return None

    def go_ahead(self, now: float | None = None) -> int:
        """Chosen by the user on 2026-12-18 for the live demo, where the attack comes straight at the application and nobody may be at the
        Response page: a request the SOC itself raised (its playbook, defense, behavior, predictor or patcher) that no person answered within
        GO_AHEAD_AFTER seconds runs as proposed. The code rules that keep an action for a person (`Responder.only_a_person`: rules and lessons,
        the Records/Payments API, lifting a block, outside tools, failed repairs, the stop switch, the change limit, established customers, a
        restart) and the plan's `never` list still hold. Requests an agent waits on are left to the person. Returns how many ran."""
        seconds_ = state_get(self.store, "go_ahead_after", GO_AHEAD_AFTER)
        auto = getattr(self.responder, "autonomous", None)
        if auto is not None and auto():  # autonomous mode: no waiting beyond one round
            seconds_ = min(seconds_ or AUTONOMOUS_AFTER, AUTONOMOUS_AFTER)
        if not seconds_:
            return 0
        now = time.time() if now is None else now
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(
                "SELECT * FROM requests WHERE status = 'waiting' AND waits = 0 AND actor LIKE 'soc %' ORDER BY number LIMIT 50")]
        ran = 0
        for row in rows:
            waited = now - _seconds(row["created"])
            if waited < seconds_:
                continue
            try:
                self.responder.go_ahead(row["id"], waited)
                ran += 1
            except Refused as e:
                if row["id"] not in self.noted:
                    self.noted.add(row["id"])
                    self.responder._record(ACTOR, "request_overdue", row["target"], {"request": row["id"]}, f"{row['id']} {row['action']} unanswered",
                                           "not needed", "not allowed", f"It still waits for a person: {e}"[:400], row["campaign"], row["alert"], row["id"])
            except Exception:  # noqa: BLE001  the request stays approved and recorded by _run; the next round goes on
                self.errors += 1
        return ran

    def step(self, now: float | None = None) -> int:
        """Take the lesser step for every request past its deadline. Returns how many were handled."""
        self.go_ahead(now)
        now = time.time() if now is None else now
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(
                f"""SELECT r.* FROM requests r LEFT JOIN fallbacks f ON f.request = r.id
                    WHERE r.status = 'waiting' AND r.waits = 0 AND f.request IS NULL AND r.actor IN ({','.join('?' * len(ACTORS))})
                    AND r.action IN ('block_indicator', 'disable_account', 'reset_credentials') ORDER BY r.number LIMIT 100""", ACTORS)]
        handled = 0
        for row in rows:
            waited = now - _seconds(row["created"])
            if waited < DEADLINE.get(row["severity"] or "low", DEADLINE["low"]):
                continue
            handled += 1
            step = self.lesser(row["action"], row["target"])
            if step is None:
                self._done(row, "-", "none", "No lesser step exists; the request still waits for a person.")
                continue
            action, args = step
            if self.responder.plan.never(row["action"], row["target"]):
                self._done(row, action, "skipped", "The plan names this target as one a person decides about: no lesser step either.")
                continue
            if self.responder.verifier is not None and action == "block_behavior" and indicator(row["target"]).startswith("address:"):
                try:
                    if self.responder.verifier.established(indicator(row["target"]).removeprefix("address:")):
                        self._done(row, action, "skipped", "An established customer: slowing it is a person's decision too.")
                        continue
                except Refused:
                    pass
            why = self.responder.why_ask(action, row["target"], row["severity"])
            if why:  # the lesser step would wait for a person too: not asked twice. Tried again later, as the plan may be approved by then
                if row["id"] not in self.noted:
                    self.noted.add(row["id"])
                    self.responder._record(ACTOR, "request_overdue", row["target"], {"request": row["id"]},
                                           f"{row['id']} {row['action']} waited past its deadline", "not needed", "not allowed",
                                           f"The lesser step {action} needs a person as well: {why}"[:400], row["campaign"], row["alert"], row["id"])
                continue
            reason = f"{row['id']} waited {round(waited / 60)} minutes for a person: {row['reason'] or row['action']}"[:290]
            try:
                done = self.responder.request(action, {**args, "reason": reason}, ACTOR, row["severity"], row["campaign"], row["alert"])
                outcome = done["outcome"]
                detail = (f"{action} {row['target']}: {outcome}" + (f" ({done.get('why', '')})" if outcome == "waiting" else ""))[:400]
            except Refused as e:
                outcome, detail = "refused", str(e)[:400]
            except Exception as e:  # noqa: BLE001  recorded; the request still waits for the person
                outcome, detail = "failed", type(e).__name__
            self._done(row, action, outcome, detail)
        return handled

    def _done(self, row: dict[str, Any], action: str, outcome: str, detail: str) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT OR IGNORE INTO fallbacks VALUES (?, ?, ?, ?, ?, ?)", (row["id"], stamp(), action, row["target"], outcome, detail))
        self.responder._record(ACTOR, "request_overdue", row["target"], {"request": row["id"]}, f"{row['id']} {row['action']} waited past its deadline",
                               "not needed", outcome, detail, row["campaign"], row["alert"], row["id"])

    def set_go_ahead(self, seconds_: int, who: str) -> dict[str, Any]:
        """A person turns the go-ahead on (30 seconds or more) or off (0). Recorded like every other decision."""
        if seconds_ != 0 and not 30 <= seconds_ <= 3600:
            raise Refused("The go-ahead waits 30 seconds to an hour, or is off (0).")
        from .state import put
        put(self.store, "go_ahead_after", seconds_)
        self.responder._record(who, "set_go_ahead", "response", {"seconds": str(seconds_)}, "A person chose how long a request waits for an answer",
                               who, "done", f"Requests nobody answers run as proposed after {seconds_} s" if seconds_ else "Requests wait for a person")
        return {"go_ahead_after": seconds_}

    def overview(self) -> dict[str, Any]:
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute("SELECT * FROM fallbacks ORDER BY time DESC LIMIT 50")]
            waiting = self.store.db.execute(
                f"SELECT COUNT(*) FROM requests WHERE status = 'waiting' AND waits = 0 AND actor IN ({','.join('?' * len(ACTORS))})", ACTORS).fetchone()[0]
        return {"deadlines_minutes": {k: v // 60 for k, v in DEADLINE.items()}, "recent": rows, "waiting": waiting,
                "go_ahead_after": state_get(self.store, "go_ahead_after", GO_AHEAD_AFTER),
                "done": sum(r["outcome"] == "done" for r in rows), "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}


def state_get(store: Any, name: str, default: Any) -> Any:
    from .state import get
    return get(store, name, default)


def _seconds(when: str) -> float:
    from .state import seconds
    try:
        return seconds(when)
    except (TypeError, ValueError):
        return time.time()
