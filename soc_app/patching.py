"""Patching before the attack: the SOC's self-scan, and the patches it makes with no attack under way.

Every SCAN_EVERY seconds, in code:

1. It asks the Portal to test itself (`self_test`): for each planted weak point, the Portal runs the very check that real requests go
   through, with a harmless made-up input, and says whether the door is open. Nothing is changed and nothing is sent through the
   gateway, so the scan raises no alert and touches no customer.
2. It asks the Portal for real secrets in the files it serves (`scan_secrets`): only the file, the kind and a short fingerprint come
   back, never the value.
3. If the response plan says `patch_before_attack` and no person has paused it, each open weak point is closed (close_weakness) and
   each exposed secret is quarantined and the service password changed, through the plan like every other action: unapproved, they
   wait for a person; the stop switch and the change limit hold them too.
4. The next scan proves each patch on the Portal itself. Once a weak point is proven closed, a virtual patch that stood in for it at
   the gateway is lifted.

During an attack, the playbook covers a weak point at the gateway first and then closes it (soc_app/defense.py). This module is the
same idea with no attack: the door is shut before anyone tries it.
"""

import json
import threading
import time
from typing import Any

from . import state
from .detection import LEAK_RULE
from .telemetry import Store

SCAN_EVERY = 30   # seconds between self-scans
ACTOR = "soc patcher"
LEAK_TEXT = "{key} holds {kind}, which anyone who downloads the file can read. Found by the SOC's self-scan; the value is not shown here."


class Patcher:
    def __init__(self, store: Store, responder: Any, detector: Any = None, every: float = SCAN_EVERY):
        self.store, self.responder, self.detector, self.every = store, responder, detector, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.last: dict[str, Any] = {}
        self.busy = threading.RLock()  # the scan and the asset register may both want to patch
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS patches (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, weakness TEXT NOT NULL, how TEXT NOT NULL, action TEXT NOT NULL,
                    outcome TEXT NOT NULL, request TEXT, reason TEXT, proven TEXT, proof TEXT);
                CREATE TABLE IF NOT EXISTS scans (number INTEGER PRIMARY KEY, time TEXT NOT NULL, open TEXT NOT NULL, findings TEXT NOT NULL, ms INTEGER);
            """)

    # --- Running ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        while not self.stopped.is_set():
            try:
                self.step()
            except Exception:  # noqa: BLE001  the Portal may be restarting; the next scan tries again
                self.errors += 1
            self.stopped.wait(self.every)

    # --- Settings ---

    def settings(self) -> dict[str, Any]:
        return {"paused": False, **state.get(self.store, "patching", {})}

    def enabled(self) -> bool:
        return bool(self.responder.plan.playbook.get("patch_before_attack")) and not self.settings()["paused"]

    def set_paused(self, paused: bool, by: str = "person") -> dict[str, Any]:
        """A person pauses patching before the attack, for example so that a round's attacker finds the planted weak points open."""
        value = {**self.settings(), "paused": paused, "time": state.stamp()}
        state.put(self.store, "patching", value)
        self.responder._record(by, "patching_paused" if paused else "patching_resumed", "self-scan", {}, "", "person", "done",
                               "The self-scan still reports, but closes nothing by itself." if paused else "The self-scan closes what it finds again.")
        return value

    # --- The scan ---

    def step(self) -> dict[str, Any]:
        with self.busy:
            return self._step()

    def secure(self, weaknesses: list[str], why: str) -> list[str]:
        """Called by the asset register for a door that attackers asked for: shield its open weak points at the gateway at once, then close
        them. Only while patching before an attack is on and a person has approved the plan; without that, the self-scan asks a person.
        Every step is a request to the plan like any other. The next self-scan proves the fix and lifts the shield."""
        if not self.enabled() or self.responder.approval() is None:
            return []
        with self.busy:
            tests = self.responder.controls.call("portal", "self_test", {})["tests"]
            gateway = self.responder.controls.call("gateway", "status")
            done = []
            for weakness in weaknesses:
                if not tests.get(weakness, {}).get("open"):
                    continue
                if weakness in gateway.get("patchable", []) and weakness not in gateway.get("patches", {}) and \
                        not self._recorded(weakness, "virtual_patch", None, None, since=time.time() - 300):
                    reason = f"{why}: shielded while the fix goes in."
                    shield = self.responder.request("virtual_patch", {"target": "portal", "weakness_id": weakness, "reason": reason}, ACTOR, "high")
                    self._note(weakness, "attackers_asked", "virtual_patch", shield["outcome"], shield.get("request"), reason)
                self._patch(weakness, tests[weakness]["proof"], "attackers_asked", why)
                done.append(weakness)
            return done

    def _step(self) -> dict[str, Any]:
        started = time.perf_counter()
        tests = self.responder.controls.call("portal", "self_test", {})["tests"]
        findings = self.responder.controls.call("portal", "scan_secrets", {})["findings"]
        opened = sorted(w for w, t in tests.items() if t["open"])
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO scans (time, open, findings, ms) VALUES (?, ?, ?, ?)",
                                  (state.stamp(), json.dumps(opened), json.dumps(findings), round(1000 * (time.perf_counter() - started))))
            self.store.db.execute("DELETE FROM scans WHERE number <= (SELECT MAX(number) FROM scans) - 500")  # keep the last few hours
        self._prove(tests)
        for finding in findings:
            self._leak(finding)
        if self.enabled():
            for weakness in opened:
                self._patch(weakness, tests[weakness]["proof"])
        self.last = {"time": state.stamp(), "tests": tests, "findings": findings, "open": opened}
        return self.last

    def _patch(self, weakness: str, proof: str, how: str = "before_attack", why: str = "") -> None:
        reason = f"{why}: {proof}." if why else f"Self-scan: {proof}. Closed before any attack uses it."
        if self._recorded(weakness, "close_weakness", "refused", None, since=time.time() - 300) or \
                self._recorded(weakness, "close_weakness", "failed", None, since=time.time() - 300):
            return  # tried a moment ago and it did not work: the record shows why; try again in a few minutes, not every scan
        result = self.responder.request("close_weakness", {"target": "portal", "weakness_id": weakness, "reason": reason}, ACTOR, "high")
        if result["outcome"] == "waiting" and self._recorded(weakness, "close_weakness", "waiting", result.get("request")):
            return  # already shown as waiting for a person; asking again would only repeat it
        self._note(weakness, how, "close_weakness", result["outcome"], result.get("request"), reason)

    def _leak(self, finding: dict[str, Any]) -> None:
        """A real secret where the Portal serves files: an alert, the file quarantined, and the service password changed if it is that."""
        key = f"{finding['file']}#{finding['fingerprint']}"
        if self._recorded(key, "secret", None, None):
            return
        if self.detector is not None:
            self.detector.raise_in_code(LEAK_RULE, "file", finding["file"], {"kind": finding["kind"], "component": "portal"}, [], 1,
                                        LEAK_TEXT.replace("{kind}", finding["kind"]))
        reason = f"Self-scan: {finding['kind']} in {finding['file']} (fingerprint {finding['fingerprint']})."
        self._note(key, "secret", "secret", "found", None, reason)
        if not self.enabled():
            return
        moved = self.responder.request("remove_persistence", {"target": "portal", "item": finding["file"], "reason": reason}, ACTOR, "critical")
        self._note(key, "secret", "remove_persistence", moved["outcome"], moved.get("request"), reason)
        if finding.get("live_service_password"):
            changed = self.responder.request("reset_credentials", {"target": "records-service", "reason": reason}, ACTOR, "critical")
            self._note(key, "secret", "reset_credentials", changed["outcome"], changed.get("request"), reason)

    def _prove(self, tests: dict[str, dict[str, Any]]) -> None:
        """Each patch made, proven on the Portal itself. A weak point proven closed no longer needs its stand-in at the gateway."""
        # A patch that waited for a person (or for the plan's approval) and then ran is proven the same way.
        for row in state.rows(self.store, "SELECT number, weakness FROM patches WHERE action = 'close_weakness' AND outcome IN ('done', 'waiting') "
                              "AND proven IS NULL"):
            test = tests.get(row["weakness"])
            if test and not test["open"]:
                with self.store.lock, self.store.db:
                    self.store.db.execute("UPDATE patches SET outcome = 'done', proven = ?, proof = ? WHERE number = ?",
                                          (state.stamp(), test["proof"], row["number"]))
        try:
            patches = self.responder.controls.call("gateway", "status").get("patches", {})
        except Exception:  # noqa: BLE001  the gateway may be restarting; lifted at the next scan
            return
        for weakness in patches:
            if weakness in tests and not tests[weakness]["open"]:
                self.responder.lift_virtual_patch(weakness, f"Self-scan proves it closed: {tests[weakness]['proof']}.")

    # --- The record ---

    def _recorded(self, weakness: str, action: str, outcome: str | None, request: str | None, since: float | None = None) -> bool:
        sql, args = "SELECT 1 FROM patches WHERE weakness = ? AND action = ?", [weakness, action]
        if outcome is not None:
            sql, args = sql + " AND outcome = ?", [*args, outcome]
        if request is not None:
            sql, args = sql + " AND request = ?", [*args, request]
        if since is not None:
            sql, args = sql + " AND time >= ?", [*args, state.stamp(since)]
        return bool(state.rows(self.store, sql + " LIMIT 1", *args))

    def _note(self, weakness: str, how: str, action: str, outcome: str, request: str | None, reason: str) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO patches (time, weakness, how, action, outcome, request, reason) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                  (state.stamp(), weakness, how, action, outcome, request, reason[:300]))

    def overview(self) -> dict[str, Any]:
        patches = state.rows(self.store, "SELECT * FROM patches ORDER BY number DESC LIMIT 100")
        scans = state.rows(self.store, "SELECT number, time, open, ms FROM scans ORDER BY number DESC LIMIT 20")
        for s in scans:
            s["open"] = json.loads(s["open"])
        made = [p for p in patches if p["action"] == "close_weakness" and p["outcome"] == "done"]
        return {"enabled": self.enabled(), "settings": self.settings(), "plan_says": bool(self.responder.plan.playbook.get("patch_before_attack")),
                "every_seconds": self.every, "last": self.last, "scans": scans, "patches": patches,
                "closed_before_attack": len({p["weakness"] for p in made if p["how"] == "before_attack"}),
                "proven": len({p["weakness"] for p in made if p["proven"]}),
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
