"""Restarting the whole organization after an attack that may have reached everything: close it, clean it in order, prove it, and open it again.

Bringing systems back one by one while the attacker still holds a password or a file only brings the attacker back. So the order is fixed here:

1. close          every service answers visitors with 503. The gateway, the SOC and the record go on.
2. sign_ins       every session ends; every account a real attack touched, or that is locked, gets a new password; the services get a new password between them.
3. data           the Records API answers, and it and the Portal hold the same new password.
4. applications   the Portal's files are put back from the approved copy, scripts are quarantined and its weak points closed. Each hosted application is tested and
                  covered at the gateway.
5. ready          nothing opens by itself. A person looks at the proofs and opens what was proven. What was not proven stays closed.

A stage that cannot be proven stops the restart there, except that one hosted application with an open weak point does not hold up the others.

Only a person starts it and only a person opens the doors: each is their yes to the actions the page names (approved by: person). Every action goes through
the Responder's own tools, so it is recorded, and nothing here can do what the Response page could not.

What it does not do: it cannot rebuild a hosted application itself or the computer under it (their owner restores those from a backup), and it does not compare the
customers' records with a backup, because there is none here.
"""

import json
import threading
import time
from pathlib import PurePosixPath
from typing import Any

from . import state
from .defense import SERVICE_ACCOUNT, SCRIPT_SUFFIXES
from .response import ControlError
from .telemetry import Store

ACTOR = "soc restart"
RECENT = 24 * 3600     # seconds in which an account touched by a real attack gets a new password
MAX_ACCOUNTS = 60
STAGES = (("close", "Close every door", "Visitors get a notice that the service is closed. Nobody, attacker or customer, changes anything meanwhile."),
          ("sign_ins", "Sign-ins first", "Every session ends. Accounts that an attack touched get new passwords, and so do the services between them."),
          ("data", "Then the data", "The customer records answer, and only with the new password."),
          ("applications", "Then the applications", "The Portal's files come from the approved copy, and its weak points are closed. Hosted applications are tested and covered."),
          ("ready", "A person opens the doors", "Only what was proven clean can open."))
IDS = [s[0] for s in STAGES]


class Unproven(Exception):
    """A stage that could not be proven. The words are for a person."""


class Restart:
    def __init__(self, store: Store, responder: Any, detector: Any = None, apps: Any = None):
        self.store, self.responder, self.detector, self.apps = store, responder, detector, apps
        self.lock, self.thread = threading.Lock(), None
        state.prepare(store)

    # --- Memory ---

    def now(self) -> dict[str, Any]:
        return state.get(self.store, "restart", {"status": "never"})

    def _save(self, **changes: Any) -> dict[str, Any]:
        value = {**self.now(), **changes}
        state.put(self.store, "restart", value)
        return value

    def start(self) -> None:
        """When the SOC itself starts: a restart that was under way when it stopped is not continued by itself."""
        if self.now()["status"] == "running":
            self._save(status="stopped", problem="The SOC was stopped in the middle of it. What was closed is still closed: start it again.")

    def stop(self) -> None:
        if self.thread:
            self.thread.join(timeout=20)

    def holds(self) -> bool:
        """Whether everything is closed for a restart. Then the plan opens nothing by itself (Responder._why_ask)."""
        return self.now()["status"] in ("running", "ready", "stopped")

    def cancel(self) -> dict[str, Any]:
        """A person ends a restart without opening anything. Each system is then opened on the Response page, once its repair is proven."""
        with self.lock:
            if self.now()["status"] not in ("ready", "stopped"):
                raise ValueError("No restart is waiting.")
            self.responder._record("person", "restart_ended", "organization", {}, "", "person", "done", "Ended without opening anything.")
            return self._save(status="ended", ended=state.stamp())

    # --- What it would do ---

    def accounts(self) -> list[str]:
        """The Portal accounts that a real attack of the last day touched, and those locked now."""
        portal = self.responder.controls.call("portal", "status")
        known, found = portal.get("accounts") or {}, set(portal.get("locked") or [])
        for c in state.rows(self.store, """SELECT DISTINCT c.id, c.subjects FROM campaigns c JOIN alerts a ON a.campaign = c.id JOIN verdicts v ON v.alert = a.id
                                           WHERE v.verdict = 'real' AND c.updated >= ?""", time.time() - RECENT):
            found |= set(state.users(json.loads(c["subjects"])))
        return sorted(u for u in found if known.get(u) not in (None, "decoy"))[:MAX_ACCOUNTS]

    def hosted(self) -> list[str]:
        return sorted(self.apps.guarded()) if self.apps is not None else []

    def preview(self) -> dict[str, Any]:
        return {"services": ["records", "portal"], "applications": self.hosted(), "accounts": self.accounts()}

    # --- Running ---

    def begin(self, wait: bool = False) -> dict[str, Any]:
        """A person's yes to closing everything and to the steps up to the opening."""
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError("A restart is running already.")
            state.put(self.store, "restart", {"status": "running", "started": state.stamp(), "stage": "close", "stages": {}, "problem": "", "held": []})
            self.responder._record("person", "restart_started", "organization", {}, "A person restarts the whole organization.", "person", "done", "")
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()
        if wait:
            self.thread.join()
        return self.now()

    def _run(self) -> None:
        try:
            for ident, work in (("close", self._close), ("sign_ins", self._sign_ins), ("data", self._data), ("applications", self._applications)):
                began = time.time()
                self._save(stage=ident)
                did = work()
                self._note(ident, {"done": state.stamp(), "seconds": round(time.time() - began, 1), "did": did})
            self._save(status="ready", stage="ready", ready=state.stamp())
            self.responder._record(ACTOR, "restart_ready", "organization", {}, "", "not needed", "done", "Every stage is proven. A person opens the doors.")
        except (Unproven, ControlError, ValueError) as e:
            self._fail(str(e))
        except Exception as e:  # noqa: BLE001  the doors stay closed, and the page says why
            self._fail(f"An error in the SOC itself ({type(e).__name__}).")

    def _fail(self, why: str) -> None:
        self._save(status="stopped", problem=why[:400])
        self.responder._record(ACTOR, "restart_stopped", "organization", {}, "", "not needed", "failed", why[:400])

    def _note(self, ident: str, value: dict[str, Any]) -> None:
        self._save(stages={**self.now().get("stages", {}), ident: value})

    def _do(self, action: str, target: str, reason: str, **args: str) -> Any:
        found = self.responder.execute(action, {"target": target, **args, "reason": f"Restart of the organization: {reason}"} if action != "verify_repair" else {"target": target},
                                       ACTOR, "person")
        if found["outcome"] != "done":
            raise Unproven(f"{action.replace('_', ' ')} of {target}: {found['result']}")
        return found["result"]

    def _proven(self, target: str) -> None:
        result = self._do("verify_repair", target, "")
        if not result.get("passed"):
            raise Unproven(f"{target} is not proven: {'; '.join(result.get('problems') or ['the check failed'])}")

    # --- The stages. Each returns what it did, for the page, and raises Unproven when it cannot be shown to be true ---

    def _close(self) -> list[str]:
        for service in ("portal", "records", *self.hosted()):
            self._do("isolate_host", service, "closed while it is cleaned")
        closed = set(self.responder.controls.call("gateway", "status")["isolated"])
        if open_ := {"portal", "records", *self.hosted()} - closed:
            raise Unproven(f"Still open: {', '.join(sorted(open_))}")
        return [f"Closed: {', '.join(sorted(closed))}"]

    def _sign_ins(self) -> list[str]:
        accounts = self.accounts()
        ended = self.responder.controls.call("portal", "end_sessions", {"user": "*", "reason": "Restart of the organization"})["result"]
        self.responder._record(ACTOR, "end_sessions", "portal", {}, "Restart of the organization", "person", "done", str(ended))
        for user in accounts:
            self._do("reset_credentials", user, "an attack touched this account")
            self._proven(user)
        self._do("reset_credentials", SERVICE_ACCOUNT, "the old password may be known")
        if left := self.responder.controls.call("portal", "status")["sessions"]:
            raise Unproven(f"{left} sessions are still open.")
        return ["All sessions ended", f"New passwords for {len(accounts)} account(s){': ' + ', '.join(accounts[:8]) if accounts else ''}", "New password between the Portal and the Records API"]

    def _data(self) -> list[str]:
        self._proven("records")
        held = self.responder.controls.call("records", "status")
        if not held.get("customers"):
            raise Unproven("The Records API holds no customers.")
        return [f"The records of {held['customers']} customers are there", "Only the new password opens them"]

    def _applications(self) -> list[str]:
        did, portal = [], self.responder.controls.call("portal", "status")
        scripts = sorted(p for p in portal["uploads"] if PurePosixPath(p).suffix.lower() in SCRIPT_SUFFIXES)
        for name in scripts:
            self._do("remove_persistence", "portal", "a script among the uploads", item=f"uploads/{name}")
        cleaned = self._do("clean_host", "portal", "its files come from the approved copy")
        opened = [w["id"] for w in portal["weaknesses"] if w["open"]]
        for weakness in opened:
            self._do("close_weakness", "portal", "closed before it opens again", weakness_id=weakness)
        self._proven("portal")
        if left := [w["id"] for w in self.responder.controls.call("portal", "status")["weaknesses"] if w["open"]]:
            raise Unproven(f"Weak points of the Portal are still open: {', '.join(left)}")
        did.append(f"Portal: {len(cleaned['restored'])} file(s) restored, {len(cleaned['quarantined']) + len(scripts)} quarantined, {len(opened)} weak point(s) closed")
        held = []
        for app in self.hosted():  # one application that cannot be proven stays closed, and the others go on
            try:
                self._proven(app)
                did.append(f"{app}: answers, and nothing serious stands open")
            except Unproven as e:
                held.append({"name": app, "why": str(e)[:300]})
        self._save(held=held)
        return did

    # --- Opening ---

    def reopen(self) -> dict[str, Any]:
        """A person opens the doors: the data first, then the Portal, then each application that was proven."""
        with self.lock:
            at = self.now()
            if at["status"] != "ready":
                raise ValueError("Nothing is ready to open: every stage must be proven first.")
            held = {h["name"] for h in at.get("held", [])}
            try:
                for service in ("records", "portal", *(a for a in self.hosted() if a not in held)):
                    self._do("reconnect_host", service, "proven clean")
                left = set(self.responder.controls.call("gateway", "status")["isolated"]) - held
                if left:
                    raise Unproven(f"Still closed: {', '.join(sorted(left))}")
            except (Unproven, ControlError) as e:
                raise ValueError(str(e)) from None
            took = round(time.time() - state.seconds(at["started"]))
            self.responder._record("person", "restart_finished", "organization", {}, "", "person", "done", f"Open again after {round(took / 60, 1)} minutes.")
            past = [{"started": at["started"], "seconds": took, "held": sorted(held)}, *state.get(self.store, "restarts", [])][:20]
            state.put(self.store, "restarts", past)
            return self._save(status="open", opened=state.stamp(), seconds=took)

    # --- Reading ---

    def overview(self) -> dict[str, Any]:
        at = self.now()
        try:
            would, problem = self.preview(), ""
            isolated = sorted(self.responder.controls.call("gateway", "status")["isolated"])
        except ControlError as e:
            would, problem, isolated = None, str(e), []
        stages = [{"id": i, "title": title, "about": about, **at.get("stages", {}).get(i, {}),
                   "state": "done" if i in at.get("stages", {}) or at["status"] == "open" else
                            {"running": "running", "stopped": "failed", "ready": "waiting"}.get(at["status"], "next") if at.get("stage") == i else "next"}
                  for i, title, about in STAGES]
        return {**{k: at.get(k) for k in ("status", "started", "ready", "opened", "seconds", "problem", "held")}, "stages": stages, "would": would,
                "unreachable": problem, "closed_now": isolated, "past": state.get(self.store, "restarts", [])}

