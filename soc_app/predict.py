"""Prediction: where an attack is on its path, what it will most likely try next, and closing that door first.

The attack graph below is this infrastructure's own: each step an attacker can take here, what it needs before it
(earlier steps, and a weak point that must still be open), which detection rules see it, and what closes it.

For every campaign the Predictor works out, in code:
- the steps already seen (from the campaign's alerts),
- the steps now possible, each with a probability. The probability comes from what earlier campaigns in this SOC's
  own database did after the same step, mixed with the graph's order while there is little history,
- the hardening that closes the most likely next steps. It is requested through the response plan like any other
  action, so the plan and the code rules decide whether it runs or waits for a person.

Every prediction is stored and later marked against what really happened, so the hit rate shown is measured, not claimed. A
prediction counts as right only when it was made before the attacker's own request, and the warning time runs to that request.

An alert whose rule no step names (a client unlike the customers, a flood, a bait key, another tool's alert, a rule the agents wrote)
is shown as what it is. It is no step, so nothing is predicted from it and no door is closed because of it.

The applications that a person added have a graph of their own (`APP_STEPS`), since the Portal's weak points say nothing about them. An
alert whose evidence is about such an application shows steps of that graph, at that application, and never one of the Portal's. What comes
next is then looked for only on the graphs the attack was seen on, and a door is closed only at the applications it went to: with a virtual
patch at the gateway, under the plan. The application's own code stays the owner's to repair.
"""

import json
import sqlite3
import statistics
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from . import state
from .detection import STAGES
from .state import seconds
from .tactics import Tactics
from .telemetry import Store

QUIET = 30 * 60     # seconds after which a campaign's open predictions end: the attack went no further
HARDEN_FROM = 0.25  # probability from which a predicted step is closed in advance
SHOWN = 12          # campaigns on the page, newest first; any other is shown when it is asked for
PRIOR = 2.0         # how much the graph's order counts against observed history


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    stage: str
    technique: str
    rules: tuple[str, ...]
    needs: tuple[str, ...] = ()           # any one of these steps must have happened; empty: possible from the start
    weakness: tuple[str, ...] = ()        # possible only while every one of these weak points is open; empty: none needed
    harden: tuple[tuple[str, str], ...] = ()  # (action, weakness id or target) that closes the step
    impact: str = ""                      # what closing it costs the business, for the person who reads the plan
    patches: tuple[str, ...] = ()         # for a hosted application: the virtual patches that refuse this step there


STEPS: tuple[Step, ...] = (
    Step("scan_ports", "Scan for open ports", "reconnaissance", "T1046", ("DET-002",)),
    Step("explore", "Crawl the Portal for hidden pages", "reconnaissance", "T1595.003", ("DET-001", "DET-003")),
    Step("decoy_login", "Try the login found in the page source", "credential_access", "T1552", ("DET-007",), ("explore",)),
    Step("find_secret", "Read the service password from the diagnostics page", "credential_access", "T1552", ("DET-015", "DET-107"), (),
         ("W-DEBUG-PAGE",), (("close_weakness", "W-DEBUG-PAGE"),), "None for customers: the diagnostics page is not for them."),
    Step("guess_passwords", "Guess or spray passwords", "credential_access", "T1110", ("DET-005", "DET-006", "DET-105", "DET-111"), (), ("W-NO-LOCKOUT",),
         (("close_weakness", "W-NO-LOCKOUT"),), "A customer who mistypes a password five times waits a few minutes."),
    Step("take_account", "Sign in with a guessed password", "initial_access", "T1078", ("DET-009", "DET-108", "DET-113"), ("guess_passwords",),
         ("W-WEAK-PASSWORD", "W-NO-SECOND-STEP"), (("close_weakness", "W-WEAK-PASSWORD"), ("close_weakness", "W-NO-SECOND-STEP")),
         "The staff account with the common password gets a new one, and every sign-in needs a code from the user's app."),
    Step("upload_script", "Upload a script", "persistence", "T1505.003", ("DET-010",), ("take_account",), ("W-UPLOAD-TYPE",),
         (("close_weakness", "W-UPLOAD-TYPE"),), "Only documents and pictures can be uploaded."),
    Step("plant_file", "Place a file among the Portal's own files", "persistence", "T1505.003", ("DET-011", "DET-013", "DET-014"),
         ("take_account",), ("W-UPLOAD-NAME",), (("close_weakness", "W-UPLOAD-NAME"),), "None: honest file names are unaffected."),
    Step("drive_script", "Call the uploaded file", "persistence", "T1505.003", ("DET-012",), ("upload_script", "plant_file")),
    Step("use_service_password", "Call the Records API with the service password", "lateral_movement", "T1550.001",
         ("DET-016",), ("find_secret",), (), (("reset_credentials", "records-service"),),
         "None: the Portal receives the new service password in the same step."),
    Step("take_data", "Read customer records in bulk", "collection", "T1213", ("DET-017",), ("use_service_password",), (),
         (("reset_credentials", "records-service"),), "None: the Portal receives the new service password in the same step."),
    Step("evade", "Go around the gateway or tamper with the controls", "defense_evasion", "T1599",
         ("DET-019", "DET-020", "DET-021", "DET-022", "DET-023")),
)
# A hosted application's own weak points are not known beforehand, so each of these is possible from the start unless it says otherwise.
APP_STEPS: tuple[Step, ...] = (
    Step("app_search", "Search an application for hidden pages and files", "reconnaissance", "T1595.003", ("DET-003", "DET-109"),
         impact="None for visitors: developers' pages, settings and backup files are not for them.", patches=("A-DEVELOPER-PAGE", "A-EXPOSED-FILE")),
    Step("app_guess", "Guess passwords at an application", "credential_access", "T1110", ("DET-005", "DET-006", "DET-105", "DET-111"),
         impact="A visitor who mistypes a password five times waits a few minutes.", patches=("A-NO-LOCKOUT",)),
    Step("app_account", "Sign in to an application with a guessed password", "initial_access", "T1078", ("DET-009", "DET-108"), ("app_guess",),
         impact="A visitor who mistypes a password five times waits a few minutes.", patches=("A-NO-LOCKOUT",)),
    Step("app_inject", "Send an application text made to be run", "initial_access", "T1190", ("DET-109", "DET-128"),
         impact="A visitor who writes database or script code into a field is refused.", patches=("A-INJECTION",)),
    Step("app_upload", "Upload a script to an application", "persistence", "T1505.003", ("DET-109",),
         impact="Scripts, and file names that hold a folder, can no longer be uploaded there.", patches=("A-SCRIPT-UPLOAD",)),
    Step("app_files", "Read files outside an application's folder", "collection", "T1005", ("DET-109", "DET-128"),
         impact="None for visitors: addresses that climb out of their folder are not theirs.", patches=("A-TRAVERSAL",)),
)
APP_IDS = {s.id for s in APP_STEPS}
BY_PATCH = {p: s.id for s in APP_STEPS if not s.needs for p in s.patches}
BY_ID = {s.id: s for s in (*STEPS, *APP_STEPS)}
BY_RULE = {r: s.id for s in STEPS for r in s.rules}
TARGET = "take_data"  # what the attacker is after: every customer's records


def step_of(rule: str) -> str | None:
    """The step an alert shows, or None: a rule that says less, or something else, than a step of the graph is never taken for one."""
    return BY_RULE.get(rule)


class Predictor:
    def __init__(self, store: Store, detector: Any, responder: Any = None, verifier: Any = None, every: float = 2.0):
        self.store, self.detector, self.responder, self.verifier, self.every = store, detector, responder, verifier, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self._portal: tuple[float, dict[str, Any]] = (0.0, {})
        self._gateway: tuple[float, dict[str, Any]] = (0.0, {})
        self._history: tuple[Any, Any] = (None, None)
        self._known: dict[str, tuple[int, tuple[str | None, list[tuple[str, str, str]]]]] = {}  # alert -> its hits when read, and what it shows
        self.tactics = Tactics(store)  # for the attacks that connected tools report
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS predictions (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, at REAL NOT NULL, campaign TEXT NOT NULL, after_alert TEXT, after_step TEXT,
                    step TEXT NOT NULL, probability REAL NOT NULL, rank INTEGER NOT NULL, basis TEXT, hardening TEXT, status TEXT NOT NULL,
                    resolved TEXT, lead_seconds REAL);
                CREATE INDEX IF NOT EXISTS predictions_campaign ON predictions (campaign, number);
                CREATE TABLE IF NOT EXISTS prediction_outcomes (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, campaign TEXT NOT NULL, alert TEXT, step TEXT NOT NULL, rank INTEGER NOT NULL,
                    probability REAL, lead_seconds REAL);
                CREATE TABLE IF NOT EXISTS alert_steps (
                    alert TEXT NOT NULL, step TEXT NOT NULL, app TEXT NOT NULL, time TEXT NOT NULL, PRIMARY KEY (alert, step, app));
            """)
            try:  # outcomes from before the lead was measured to the attacker's request are kept, and not counted
                store.db.execute("ALTER TABLE prediction_outcomes ADD COLUMN measured TEXT NOT NULL DEFAULT 'alert'")
            except sqlite3.OperationalError:
                pass

    # --- Running ---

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

    # --- What is known ---

    def portal(self) -> dict[str, Any]:
        """The Portal's own account of its weak points, asked at most every few seconds."""
        at, value = self._portal
        if self.responder is not None and time.time() - at > 4:
            try:
                value = self.responder.controls.call("portal", "status")
            except Exception:  # noqa: BLE001  the Portal may be restarting; the last answer is used
                pass
            self._portal = (time.time(), value)
        return value

    def gateway(self) -> dict[str, Any]:
        """The gateway's own account of what it refuses, asked at most every few seconds."""
        at, value = self._gateway
        if self.responder is not None and time.time() - at > 4:
            try:
                value = self.responder.controls.call("gateway", "status")
            except Exception:  # noqa: BLE001  the gateway may be restarting; the last answer is used
                pass
            self._gateway = (time.time(), value)
        return value

    def refused_now(self) -> set[str]:
        """Who the gateway refuses at this moment, as it says itself: 'address:...' and 'client:...'."""
        return set(self.gateway().get("blocks", {}))

    @property
    def apps(self) -> Any:
        return getattr(self.responder, "apps", None)

    def shows(self, a: dict[str, Any]) -> tuple[str | None, list[tuple[str, str, str]]]:
        """What an alert shows: its step of the Portal's graph, or None, and its steps at hosted applications as (step, application, time).
        An alert keeps only its newest evidence, so what it once showed of an application is written down."""
        known = self._known.get(a["id"])
        if known and known[0] == a["hits"]:
            return known[1]
        stored = {(r["step"], r["app"]): r["time"] for r in state.rows(self.store, "SELECT step, app, time FROM alert_steps WHERE alert = ?", a["id"])}
        sent, only = [], bool(stored)
        if self.apps is not None:
            evidence = json.loads(a["evidence"]) if isinstance(a["evidence"], str) else a["evidence"]
            sent, every = self.apps.sent({**a, "evidence": evidence})
            only = every or only and not evidence
        fresh: dict[tuple[str, str], str] = {}
        for s in sent:
            step = ("app_account" if a["rule"] in BY_ID["app_account"].rules else BY_PATCH.get(s["patch"]) or ("app_search" if a["rule"] == "DET-003" else None))
            if step and (step, s["app"]) not in stored:
                fresh[step, s["app"]] = min(s["time"], fresh.get((step, s["app"]), s["time"]))
        if fresh:
            with self.store.lock, self.store.db:
                self.store.db.executemany("INSERT OR IGNORE INTO alert_steps VALUES (?, ?, ?, ?)", [(a["id"], s, app, t) for (s, app), t in fresh.items()])
        found = (None if only else step_of(a["rule"]), sorted(((s, app, t) for (s, app), t in {**stored, **fresh}.items()), key=lambda x: x[2]))
        if len(self._known) > 20000:
            self._known.clear()
        self._known[a["id"]] = (a["hits"], found)
        return found

    def held_at(self, apps: Any) -> dict[str, set[str]]:
        """The virtual patches in force now at each of these applications that stands behind the gateway. One whose log is only read is left out."""
        guarded = self.gateway().get("apps", {})
        return {a: set(guarded[a].get("patches", {})) for a in apps if a in guarded}

    def senders(self, subjects: list[str]) -> dict[str, Any]:
        """The campaign's addresses, and whether the gateway refuses every one of them now."""
        mine, refused = [s for s in subjects if s.startswith("address:")], self.refused_now()
        free = [s.split(":", 1)[1] for s in mine if s not in refused]
        return {"refused": [s.split(":", 1)[1] for s in mine if s in refused][:50], "free": free[:50], "all_refused": bool(mine) and not free}

    def open_weaknesses(self) -> set[str] | None:
        found = self.portal().get("weaknesses")
        return None if found is None else {w["id"] for w in found if w["open"]}

    def seen(self, campaign: str) -> list[dict[str, Any]]:
        """The campaign's steps in the order they were first seen."""
        steps: dict[str, dict[str, Any]] = {}
        for a in state.rows(self.store, "SELECT id, rule, name, stage, severity, first_time, last_time, created, hits, evidence FROM alerts "
                            "WHERE campaign = ? ORDER BY number", campaign):
            portal, hosted = self.shows(a)
            for ident, app, when in [*([(portal, "", "")] if portal else []), *hosted]:
                found = steps.setdefault(ident, {"step": ident, "title": BY_ID[ident].title, "stage": BY_ID[ident].stage, "time": when or a["first_time"],
                                                 "created": a["created"], "alert": a["id"], "alerts": [], "severity": a["severity"],
                                                 "evidence": json.loads(a["evidence"]), "rule": a["rule"], "apps": [], "at": when})
                if a["id"] not in found["alerts"]:
                    found["alerts"].append(a["id"])
                if app and app not in found["apps"]:
                    found["apps"].append(app)
                found["last_time"] = a["last_time"]
        return sorted(steps.values(), key=lambda s: seconds(s["time"])) if any(s["apps"] for s in steps.values()) else list(steps.values())

    def others(self, campaign: str) -> list[dict[str, Any]]:
        """The campaign's alerts that show no step of the graph, each as what it is."""
        found = state.rows(self.store, "SELECT id, rule, name, stage, severity, first_time, last_time, hits, evidence FROM alerts WHERE campaign = ? "
                           "ORDER BY number", campaign)
        return [{**{k: v for k, v in a.items() if k != "evidence"}, "stage_label": STAGES.get(a["stage"], a["stage"])} for a in found
                if self.shows(a) == (None, [])]

    def happened(self, came: dict[str, Any]) -> float:
        """When the attacker took a step: the time of its first request, by the sensor's own clock. A rule that waits for a second thing after
        a first one (failures, then a sign-in) is about the second, which is the alert's own time."""
        if came.get("at"):
            return seconds(came["at"])  # a step at a hosted application: the time of the very event that shows it
        rule = next((r for r in self.detector.rules if r.id == came["rule"]), None)
        ids = [i for i in came["evidence"] if isinstance(i, int)]
        if not ids or rule is not None and rule.kind == "sequence":
            return seconds(came["time"])
        found = state.rows(self.store, f"SELECT time FROM events WHERE id IN ({','.join('?' * len(ids))})", *ids)
        return min([seconds(came["time"]), *(seconds(r["time"]) for r in found)])

    def history(self) -> tuple[dict[str, Counter], dict[tuple[str, str], list[float]], int]:
        """What followed what in every campaign this SOC has stored: counts, and the seconds between. Worked out again when an alert is new."""
        newest = state.rows(self.store, "SELECT MAX(number) AS n FROM alerts")[0]["n"]
        if self._history[0] != (newest,):
            self._history = ((newest,), self._learn())
        return self._history[1]

    def _learn(self) -> tuple[dict[str, Counter], dict[tuple[str, str], list[float]], int]:
        follows: dict[str, Counter] = defaultdict(Counter)
        gaps: dict[tuple[str, str], list[float]] = defaultdict(list)
        order: dict[str, list[tuple[str, str]]] = defaultdict(list)
        hosted: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for r in state.rows(self.store, "SELECT alert, step, MIN(time) AS time FROM alert_steps GROUP BY alert, step ORDER BY time"):
            hosted[r["alert"]].append((r["step"], r["time"]))
        for a in state.rows(self.store, "SELECT id, campaign, rule, first_time, hits, evidence FROM alerts WHERE campaign IS NOT NULL ORDER BY number"):
            # An alert that showed only a hosted application says nothing about what follows what at the Portal.
            portal = step_of(a["rule"]) if a["id"] not in hosted else self.shows(a)[0]
            for ident, when in [*([(portal, a["first_time"])] if portal else []), *hosted.get(a["id"], [])]:
                if ident not in [s for s, _ in order[a["campaign"]]]:
                    order[a["campaign"]].append((ident, when))
        for steps in order.values():
            if any(s in APP_IDS for s, _ in steps):  # one alert can show several, each with its own time
                steps.sort(key=lambda s: seconds(s[1]))
            for (one, when), (two, then) in zip(steps, steps[1:]):
                follows[one][two] += 1
                gaps[(one, two)].append(max(0.0, seconds(then) - seconds(when)))
        return follows, gaps, sum(len(s) > 1 for s in order.values())

    def closed_off(self, step: Step, done: set[str], weak: set[str] | None, campaign: str = "", held: dict[str, set[str]] | None = None) -> str:
        """Why a step is not possible now, or an empty string. `held`: the patches in force at the applications this attack went to."""
        if step.needs and not set(step.needs) & done:
            return "needs " + " or ".join(BY_ID[n].title.lower() for n in step.needs) + " first"
        if step.patches and held and all(set(step.patches) <= on for on in held.values()):
            return f"closed: the gateway refuses it at {', '.join(sorted(held))}"
        if step.weakness and weak is not None and not set(step.weakness) <= weak:
            return "closed: " + ", ".join(sorted(set(step.weakness) - weak)) + " fixed"
        if step.id in ("use_service_password", "take_data") and campaign and self._password_changed_since(campaign):
            return "closed: the service password was changed after it was exposed"
        return ""

    def _password_changed_since(self, campaign: str) -> bool:
        found = state.rows(self.store, "SELECT MIN(first_time) AS t FROM alerts WHERE campaign = ? AND rule = 'DET-015'", campaign)
        if not found or not found[0]["t"]:
            return False
        return bool(state.rows(self.store, "SELECT 1 FROM actions WHERE action = 'reset_credentials' AND target = 'records-service' AND outcome = 'done' "
                               "AND time > ? LIMIT 1", found[0]["t"]))

    def next_steps(self, campaign: str, seen: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """The steps now possible for this campaign, most likely first."""
        seen = self.seen(campaign) if seen is None else seen
        if not seen:
            return []  # nothing on the graph was seen: whatever came next would be a guess
        done, weak = {s["step"] for s in seen}, self.open_weaknesses()
        went, held = self._went(seen)
        last = seen[-1]["step"] if seen else ""
        follows, gaps, campaigns = self.history()
        scored = []
        for step in (*(STEPS if done - APP_IDS else ()), *(APP_STEPS if went else ())):  # only the graphs it was seen on
            if step.id in done or self.closed_off(step, done, weak, campaign, held if len(held) == len(went) else None):
                continue
            order = 1.0 if last in step.needs else 0.5 if step.needs else 0.25
            count = follows[last][step.id] if last else 0
            scored.append((step, count + PRIOR * order, count))
        total = sum(score for _, score, _ in scored) or 1.0
        after = sum(follows[last].values()) if last else 0
        out = []
        for rank, (step, score, count) in enumerate(sorted(scored, key=lambda x: -x[1]), 1):
            wait = gaps.get((last, step.id))
            basis = (f"Followed '{BY_ID[last].title}' in {count} of {after} earlier campaigns here." if count else
                     f"From the attack graph: possible now{' and the direct next step' if last in step.needs else ''}. "
                     f"{'No earlier campaign has gone on from here yet.' if not after else 'Not seen after this step before.'}")
            out.append({"step": step.id, "title": step.title, "stage": step.stage, "stage_label": STAGES[step.stage], "technique": step.technique,
                        "probability": round(score / total, 3), "rank": rank, "basis": basis, "seen_before": count,
                        "usual_seconds": round(statistics.median(wait)) if wait else None,
                        "harden": [{"action": a, "what": w} for a, w in step.harden] +
                                  [{"action": "virtual_patch", "what": f"{p} at {a}", "patch": p, "app": a} for a, on in held.items() for p in step.patches
                                   if p not in on],
                        "apps": went if step.id in APP_IDS else [], "impact": step.impact,
                        "watched_by": list(step.rules)})
        return out

    def _went(self, seen: list[dict[str, Any]]) -> tuple[list[str], dict[str, set[str]]]:
        """The hosted applications an attack was seen at, and the patches in force at those behind the gateway."""
        went = list(dict.fromkeys(a for s in seen for a in s["apps"]))
        return went, self.held_at(went) if went else {}

    # --- Predicting, checking the predictions, and closing the door first ---

    def step(self) -> None:
        positions: dict[str, Any] = state.get(self.store, "predictor_positions", {})
        changed = False
        for c in self.detector.campaigns():
            if c["status"] == "closed" and c["id"] not in positions:
                continue
            seen = self.seen(c["id"])
            if not seen:
                continue
            known = positions.get(c["id"], {"steps": []})
            fresh = [s for s in seen if s["step"] not in known["steps"]]
            if fresh:
                for s in fresh:  # mark the open predictions against what really came
                    self._resolve(c["id"], s)
                self._predict(c, seen)
                positions[c["id"]] = {"steps": [s["step"] for s in seen]}
                changed = True
            else:
                self._harden(c, None)  # a prediction's hardening may have had to wait for the alert to be rated real
            if c["last_time"] and time.time() - seconds(c["last_time"]) > QUIET:
                with self.store.lock, self.store.db:
                    self.store.db.execute("UPDATE predictions SET status = 'did_not_happen', resolved = ? WHERE campaign = ? AND status = 'open'",
                                          (state.stamp(), c["id"]))
        if changed:
            state.put(self.store, "predictor_positions", positions)
        self.tactics.step()

    def _resolve(self, campaign: str, came: dict[str, Any]) -> None:
        open_ = state.rows(self.store, "SELECT * FROM predictions WHERE campaign = ? AND status = 'open' ORDER BY rank", campaign)
        if not open_:
            return  # the campaign's first step: nothing was predicted before it
        when = self.happened(came)
        named = next((p for p in open_ if p["step"] == came["step"]), None)
        hit = named if named and named["at"] < when else None  # named only after the attacker had begun: no prediction
        lead = round(when - hit["at"], 3) if hit else None
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO prediction_outcomes (time, campaign, alert, step, rank, probability, lead_seconds, measured) "
                                  "VALUES (?, ?, ?, ?, ?, ?, ?, 'request')",
                                  (state.stamp(), campaign, came["alert"], came["step"], hit["rank"] if hit else 0, hit["probability"] if hit else None, lead))
            for p in open_:
                self.store.db.execute("UPDATE predictions SET status = ?, resolved = ?, lead_seconds = ? WHERE number = ?",
                                      ("came_true" if p is hit else "named_too_late" if p is named else "something_else_came", state.stamp(), lead if p is hit else None, p["number"]))

    def _predict(self, c: dict[str, Any], seen: list[dict[str, Any]]) -> None:
        found = self.next_steps(c["id"], seen)[:5]
        with self.store.lock, self.store.db:
            for p in found:
                self.store.db.execute("""INSERT INTO predictions (time, at, campaign, after_alert, after_step, step, probability, rank, basis, hardening,
                                         status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', 'open')""",
                                      (state.stamp(), time.time(), c["id"], seen[-1]["alert"], seen[-1]["step"], p["step"], p["probability"], p["rank"],
                                       p["basis"]))
        self._harden(c, found)

    def _real(self, campaign: str) -> bool:
        """Hardening changes the application for everyone, so it waits until the Verifier rates the campaign as a real attack."""
        if self.verifier is None:
            return True
        return bool(state.rows(self.store, "SELECT 1 FROM alerts a JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ? AND v.verdict = 'real' LIMIT 1",
                               campaign))

    def _harden(self, c: dict[str, Any], found: list[dict[str, Any]] | None) -> None:
        if self.responder is None or c["status"] == "closed" or not self._real(c["id"]):
            return
        if c["last_time"] and time.time() - seconds(c["last_time"]) > QUIET:
            return  # the attack went no further: there is nothing left to get ahead of
        open_ = state.rows(self.store, "SELECT * FROM predictions WHERE campaign = ? AND status = 'open' AND hardening = '[]' AND probability >= ? "
                           "ORDER BY rank", c["id"], HARDEN_FROM)
        weak = self.open_weaknesses() or set()
        went = self._went(self.seen(c["id"]))[0] if any(p["step"] in APP_IDS for p in open_) else []
        for p in open_:
            step, done = BY_ID[p["step"]], []
            for app, patch in self._uncovered(step, went):
                reason = f"Predicted next step of {c['id']} at {app}: {step.title} ({round(100 * p['probability'])}% likely). Covered before it is tried."
                note = {"action": "virtual_patch", "what": f"{patch} at {app}", "patch": patch, "app": app, "time": state.stamp()}
                try:
                    result = self.responder.request("virtual_patch", {"target": app, "weakness_id": patch, "reason": reason[:290]}, "soc predictor", c["severity"],
                                                    c["id"], p["after_alert"])
                    done.append({**note, "outcome": result["outcome"], "request": result.get("request")})
                except Exception as e:  # noqa: BLE001  shown with the prediction
                    done.append({**note, "outcome": f"failed ({type(e).__name__})"})
                self._gateway = (0.0, self._gateway[1])
            for action, what in step.harden:
                if action == "close_weakness" and what not in weak:
                    continue
                reason = f"Predicted next step of {c['id']}: {step.title} ({round(100 * p['probability'])}% likely). Closed before it is tried."
                args = ({"target": "portal", "weakness_id": what, "reason": reason} if action == "close_weakness" else {"target": what, "reason": reason})
                try:
                    result = self.responder.request(action, args, "soc predictor", c["severity"], c["id"], p["after_alert"])
                    done.append({"action": action, "what": what, "outcome": result["outcome"], "request": result.get("request"), "time": state.stamp()})
                    weak.discard(what)
                except Exception as e:  # noqa: BLE001  shown with the prediction
                    done.append({"action": action, "what": what, "outcome": f"failed ({type(e).__name__})", "time": state.stamp()})
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE predictions SET hardening = ? WHERE number = ?", (json.dumps(done or [{"outcome": "nothing to close"}]),
                                                                                             p["number"]))
            self._portal = (0.0, self._portal[1])

    def _uncovered(self, step: Step, went: list[str]) -> list[tuple[str, str]]:
        """What would refuse this step at the applications the attack went to, and is not in force there. What a person took back today stays off."""
        if not step.patches or self.apps is None:
            return []
        return [(a, p) for a, on in self.held_at(went).items() for p in step.patches if p not in on and p not in self.apps._taken_back(a)]

    # --- Reading ---

    def routes(self) -> list[dict[str, Any]]:
        """Every route through the graph to the customers' records, and whether it is open right now."""
        weak = self.open_weaknesses()
        paths: list[list[str]] = []

        def walk(ident: str, tail: list[str]) -> None:
            step = BY_ID[ident]
            if not step.needs:
                paths.append([ident, *tail])
            for need in step.needs:
                walk(need, [ident, *tail])

        for goal in (TARGET, "drive_script"):
            walk(goal, [])
        out = []
        for path in paths:
            closed = [(BY_ID[s].title, [w for w in BY_ID[s].weakness]) for s in path
                      if BY_ID[s].weakness and weak is not None and not set(BY_ID[s].weakness) <= weak]
            out.append({"steps": [{"id": s, "title": BY_ID[s].title, "stage": BY_ID[s].stage, "weakness": list(BY_ID[s].weakness),
                                   "closed": bool(BY_ID[s].weakness and weak is not None and not set(BY_ID[s].weakness) <= weak)} for s in path],
                        "goal": BY_ID[path[-1]].title, "open": not closed,
                        "closed_at": closed[0][0] if closed else ""})
        return out

    def paths_for_agents(self, campaign: str) -> dict[str, Any]:
        seen = self.seen(campaign)
        return {"steps_seen": [{"step": s["title"], "time": s["time"], "alerts": s["alerts"][:5]} for s in seen],
                "outside_tools": self.tactics.of(campaign),
                "likely_next": [{k: p[k] for k in ("title", "technique", "probability", "basis", "harden")} for p in self.next_steps(campaign, seen)[:4]],
                "routes_to_customer_records": [{"route": " > ".join(s["title"] for s in r["steps"]), "open": r["open"], "closed_at": r["closed_at"]}
                                               for r in self.routes()]}

    def accuracy(self) -> dict[str, Any]:
        found = state.rows(self.store, "SELECT rank, lead_seconds FROM prediction_outcomes WHERE measured = 'request'")
        leads = [r["lead_seconds"] for r in found if r["rank"] and r["lead_seconds"] is not None]
        made = state.rows(self.store, "SELECT status, COUNT(*) AS n FROM predictions GROUP BY status")
        return {"checked": len(found), "first_choice_right": sum(r["rank"] == 1 for r in found), "in_top_three": sum(1 <= r["rank"] <= 3 for r in found),
                "not_predicted": sum(r["rank"] == 0 for r in found), "median_lead_seconds": round(statistics.median(leads), 1) if leads else None,
                "predictions": {r["status"]: r["n"] for r in made}}

    def prevented(self) -> list[dict[str, Any]]:
        """Hardening the Predictor asked for, and what the campaign's own senders ran into there afterwards. Counted from real events: what
        customers meet at the same door, such as the second sign-in step, is no attack stopped."""
        refusals = {"W-UPLOAD-TYPE": ("kind = 'upload_refused'", "uploads refused"), "W-UPLOAD-NAME": ("kind = 'upload_refused'", "uploads refused"),
                    "W-NO-LOCKOUT": ("kind IN ('account_locked', 'login_blocked')", "sign-ins stopped by the lockout"),
                    "W-DEBUG-PAGE": ("component = 'portal' AND kind = 'request' AND path = '/debug' AND status = 404", "requests for the closed page"),
                    "W-NO-SECOND-STEP": ("kind IN ('second_step_failure', 'login_password_ok')", "right passwords that the second step stopped"),
                    "W-WEAK-PASSWORD": ("kind = 'login_failure' AND username = 'j.doe'", "failed sign-ins with the old password"),
                    "records-service": ("component = 'records' AND kind = 'auth_failure'", "calls refused with the old service password")}
        out: list[dict[str, Any]] = []
        senders: dict[str, list[str]] = {}
        def ran_into(h: dict[str, Any]) -> tuple[str, str, list[Any]] | None:
            if h.get("patch"):
                return "kind = 'virtual_patch' AND json_extract(data, '$.app') = ? AND json_extract(data, '$.weakness') = ?", "requests refused there", [h["app"], h["patch"]]
            return (*refusals[h["what"]], []) if h.get("what") in refusals else None
        for p in state.rows(self.store, "SELECT * FROM predictions WHERE hardening LIKE '%\"outcome\": \"done\"%' ORDER BY number DESC LIMIT 40"):
            for h in json.loads(p["hardening"]):
                if h.get("outcome") != "done" or (about := ran_into(h)) is None:
                    continue
                where, words, values = about
                if p["campaign"] not in senders:
                    found = self.detector.campaign(p["campaign"])
                    senders[p["campaign"]] = state.addresses(found["subjects"]) if found else []
                mine = senders[p["campaign"]]
                count = state.rows(self.store, f"SELECT COUNT(*) AS n FROM events WHERE client_address IN ({','.join('?' * len(mine))}) AND {where} "
                                   "AND time > ?", *mine, *values, h["time"])[0]["n"] if mine else 0
                out.append({"campaign": p["campaign"], "step": BY_ID[p["step"]].title, "closed": h["what"], "time": h["time"],
                            "probability": p["probability"], "attempts_stopped": count, "what": words, "came": p["status"]})
        return out

    def overview(self, asked: str = "") -> dict[str, Any]:
        """The newest campaigns, and the one asked for however old it is."""
        weak = self.open_weaknesses()
        campaigns, shown = [], self.detector.campaigns()[:SHOWN]
        if asked and not any(c["id"] == asked for c in shown) and (older := self.detector.campaign(asked)):
            shown.append(older)
        with self.store.lock:
            followed = self.store.db.execute("SELECT COUNT(*) FROM campaigns WHERE status != 'joined'").fetchone()[0]
            moving = self.store.db.execute("SELECT COUNT(*) FROM campaigns WHERE status NOT IN ('joined', 'closed') AND last_time > ?",
                                           (state.stamp(time.time() - QUIET),)).fetchone()[0]
        for c in shown:
            seen, others = self.seen(c["id"]), self.others(c["id"])
            if not seen and not others:
                continue
            done = {s["step"] for s in seen}
            went, held = self._went(seen)
            active = c["status"] != "closed" and bool(c["last_time"]) and time.time() - seconds(c["last_time"]) < QUIET
            for s in seen:
                del s["evidence"]
            campaigns.append({"id": c["id"], "status": c["status"], "severity": c["severity"], "first_time": c["first_time"], "last_time": c["last_time"],
                              "subjects": c["subjects"][:8], "active": active, "seen": seen, "others": others, "outside": self.tactics.of(c["id"]), "senders": self.senders(c["subjects"]), "apps": went, "portal": bool(done - APP_IDS),
                              "next": self.next_steps(c["id"], seen)[:5] if c["status"] != "closed" else [],
                              "closed_off": [{"step": s.id, "title": s.title, "why": why}
                                             for s in (*(STEPS if done - APP_IDS or not went else ()), *(APP_STEPS if went else ()))
                                             if s.id not in done and (why := self.closed_off(s, done, weak, c["id"], held if len(held) == len(went) else None)).startswith("closed")],
                              "predictions": state.rows(self.store, "SELECT * FROM predictions WHERE campaign = ? ORDER BY number DESC LIMIT 30", c["id"])})
        for c in campaigns:
            for p in c["predictions"]:
                p["hardening"], p["title"] = json.loads(p["hardening"] or "[]"), BY_ID[p["step"]].title
        follows, _, learned = self.history()
        guarded = self.held_at(self.gateway().get("apps", {}))
        stages = [s for s in STAGES if any(a.stage == s for a in APP_STEPS)]
        return {"app_graph": {"steps": [{"id": s.id, "title": s.title, "stage": s.stage, "stage_label": STAGES[s.stage], "technique": s.technique,
                                         "needs": list(s.needs), "weakness": list(s.patches), "rules": list(s.rules), "patched": True,
                                         "open": not guarded or not all(set(s.patches) <= on for on in guarded.values())} for s in APP_STEPS],
                              "stages": stages, "stage_labels": {s: STAGES[s] for s in stages}, "target": "", "apps": sorted(guarded)},
                "graph": {"steps": [{"id": s.id, "title": s.title, "stage": s.stage, "stage_label": STAGES[s.stage], "technique": s.technique,
                                     "needs": list(s.needs), "weakness": list(s.weakness), "rules": list(s.rules),
                                     "open": not (s.weakness and weak is not None and not set(s.weakness) <= weak)} for s in STEPS],
                          "stages": list(STAGES), "stage_labels": STAGES, "target": TARGET},
                "campaigns": campaigns, "followed": followed, "moving": moving, "routes": self.routes(), "accuracy": self.accuracy(), "outside_accuracy": self.tactics.accuracy(), "prevented": self.prevented(),
                "learned_from": {"campaigns": learned, "transitions": sum(sum(c.values()) for c in follows.values())},
                "harden_from": HARDEN_FROM, "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
