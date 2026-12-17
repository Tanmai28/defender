"""The Verifier: decides, in code, whether each alert is a real attack, probably a false alarm, or not yet clear.

A detection rule only says that something matched. The Verifier adds what a careful analyst would check next, from the
stored events themselves: how reliable the rule is, who the client is (an established customer or a newcomer), whether
other rules and other sensors saw the same client, whether a decoy was touched, whether the requests look like guessing,
and what the application's owner answered when asked. Every point it adds or takes away is kept with its reason.

The verdict steers the response: only a real alert sets off the automatic playbook. An unclear one is held, the owner
is asked (soc_app/ueba.py), and it is judged again as more evidence arrives. Held never means dropped.

No AI decides here, and no text from an event is ever treated as an instruction.
"""

import json
import re
import threading
import time
from typing import Any

from . import state
from .state import addresses, seconds, users
from .telemetry import Store

REAL, UNSURE, FALSE = "real", "unsure", "false_alarm"
REAL_FROM, FALSE_UP_TO = 70, 35
RECENT = 30 * 60        # seconds in which an alert that is not yet real is judged again
ESTABLISHED_AFTER = 600  # seconds a client must have been known, with clean sign-ins, to count as an established customer
WEIGHT = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
DECOY_KINDS = ("decoy_touched", "decoy_port_touched", "decoy_credential_used")
TOOL_AGENT = re.compile(r"curl|wget|python|httpx|aiohttp|go-http|java/|libwww|nmap|nikto|sqlmap|masscan|zgrab|gobuster|ffuf|hydra|scrapy|^$", re.I)

# How much a rule's match means by itself, before anything else is known. From what the rule looks at:
# a decoy has no legitimate use; a count of requests or failed sign-ins can also come from a busy or forgetful person.
FIDELITY: dict[str, tuple[int, str]] = {
    "DET-001": (85, "A decoy page has no legitimate visitor."),
    "DET-002": (85, "A decoy port has no legitimate use."),
    "DET-003": (55, "Many different pages in a minute is unusual, but a fast or scripted customer can do it."),
    "DET-004": (45, "A request count alone says little: a reloading browser can reach it."),
    "DET-005": (65, "Failed sign-ins to several accounts from one address is rarely a mistake."),
    "DET-006": (40, "Failed sign-ins on one account are most often its own user."),
    "DET-007": (95, "The decoy login is hidden in a page comment; only someone reading the source finds it."),
    "DET-008": (95, "The decoy API key exists only in a decoy file."),
    "DET-009": (60, "A sign-in after failures is an attack or a forgotten password; who it was decides."),
    "DET-010": (85, "A script has no place in a document upload."),
    "DET-011": (90, "A file name that leaves the upload folder is deliberate."),
    "DET-012": (75, "Calling an uploaded file with parameters is how a planted script is driven."),
    "DET-013": (85, "The Portal's own files changed without an approved release."),
    "DET-014": (70, "An approved Portal file was removed."),
    "DET-015": (60, "The diagnostics page is public by mistake; curiosity also finds it."),
    "DET-016": (90, "Only the Portal holds the service password."),
    "DET-017": (75, "A customer reads their own record, not hundreds."),
    "DET-018": (50, "A few refused calls can be a misconfigured client."),
    "DET-019": (80, "Nothing legitimate calls a service around the gateway."),
    "DET-020": (90, "Only the SOC uses the security controls."),
    "DET-021": (90, "The sign-in link is printed once where the SOC starts; nobody who has it needs to guess."),
    "DET-022": (75, "The SOC's own page never sends another site's name; a stale browser tab can."),
    "DET-023": (90, "The infrastructure's own log shipper always has the collector's token."),
    "DET-100": (40, "A sensor can fail by itself; it can also be stopped."),
    "DET-101": (50, "Behaving like no customer is not proof of an attack: a lost visitor or a broken program can do the same."),
    **{f"DET-{n:03d}": (60, "Wazuh's own rules raised it, at its level 7 or more; how reliable each of them is here is not yet measured.")
       for n in range(24, 31)},
    "DET-031": (55, "Wazuh rates it high, but names no ATT&CK tactic, so what it means for this attack is open."),
    "DET-032": (80, "Nobody writes instructions for an AI analyst into a web address, a browser name or a file name by accident."),
}
DEFAULT = (55, "A rule the SOC's agents wrote; its reliability is not yet known.")


class Verifier:
    def __init__(self, store: Store, detector: Any, responder: Any = None, behavior: Any = None, every: float = 1.0):
        self.store, self.detector, self.responder, self.behavior, self.every = store, detector, responder, behavior, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.judging = threading.Lock()
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS verdicts (
                    alert TEXT PRIMARY KEY, number INTEGER, time TEXT, verdict TEXT NOT NULL, confidence INTEGER NOT NULL, risk INTEGER NOT NULL,
                    reasons TEXT NOT NULL, updated REAL NOT NULL, held INTEGER NOT NULL DEFAULT 0, first_verdict TEXT, changes INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS verdict_overrides (alert TEXT PRIMARY KEY, said TEXT NOT NULL, by TEXT NOT NULL, time TEXT NOT NULL, note TEXT);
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
        while not self.stopped.wait(self.every):
            try:
                self.step()
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1

    def step(self) -> int:
        """Judge alerts that are new, have grown, or are recent and not yet real (new evidence may have arrived elsewhere)."""
        found = state.rows(self.store, """SELECT a.* FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                          WHERE v.alert IS NULL OR a.updated > v.updated OR (v.verdict != 'real' AND a.created > ?)
                                          ORDER BY a.number LIMIT 200""", time.time() - RECENT)
        for a in found:
            a["evidence"], a["subjects"] = json.loads(a["evidence"]), json.loads(a["subjects"])
            self.judge(a)
        return len(found)

    # --- What the Verifier looks at ---

    def profile(self, address: str, before: str) -> dict[str, Any]:
        """What the stored events say about one address before a moment."""
        with self.store.lock:
            row = self.store.db.execute(
                """SELECT MIN(time) AS first, COUNT(*) AS events, COALESCE(SUM(kind = 'login_success'), 0) AS sign_ins,
                          COUNT(DISTINCT CASE WHEN kind = 'login_success' THEN username END) AS accounts,
                          COALESCE(SUM(kind = 'login_failure'), 0) AS failures,
                          COUNT(DISTINCT CASE WHEN kind = 'login_failure' THEN username END) AS accounts_failed
                   FROM events WHERE client_address = ? AND time < ?""", (address, before)).fetchone()
            decoys = self.store.db.execute(
                f"SELECT COUNT(*) FROM events WHERE client_address = ? AND kind IN ({','.join('?' * len(DECOY_KINDS))})",
                (address, *DECOY_KINDS)).fetchone()[0]
        found = dict(row)
        found["decoys"] = decoys
        found["known_for"] = round(seconds(before) - seconds(found["first"])) if found["first"] else 0
        found["established"] = bool(found["sign_ins"] >= 2 and found["accounts"] == 1 and found["accounts_failed"] <= 1 and not decoys
                                    and found["known_for"] >= ESTABLISHED_AFTER)
        return found

    def established(self, address: str) -> bool:
        """Whether an address is an established customer now: blocking it would hit a real user."""
        return self.profile(address, state.stamp())["established"]

    def _usual(self, user: str, address: str, before: str) -> int:
        with self.store.lock:
            return self.store.db.execute("SELECT COUNT(*) FROM events WHERE kind = 'login_success' AND username = ? AND client_address = ? AND time < ?",
                                         (user, address, before)).fetchone()[0]

    def _sources(self, campaign: str, rule: str) -> tuple[list[str], set[str]]:
        """Other rules that fired in the same campaign, and the sensors their evidence came from."""
        others = state.rows(self.store, "SELECT DISTINCT rule FROM alerts WHERE campaign = ? AND rule != ?", campaign, rule)
        where = {r.id: (r.where or r.then or {}).get("component") or (r.first.get("where", {}) if r.first else {}).get("component")
                 for r in self.detector.rules}
        rules = [o["rule"] for o in others]
        return rules, {w for r in [*rules, rule] if isinstance(w := where.get(r), str)}

    def _seen_before(self, a: dict[str, Any]) -> dict[str, str] | None:
        """An earlier attack, rated real and over before this alert, that came from the same address or the same browser."""
        mine = {s for s in a["subjects"] if s.startswith(("address:", "client:"))}
        if not mine:
            return None
        earlier = state.rows(self.store, """SELECT c.id, c.subjects, c.last_time FROM campaigns c
                                            WHERE c.id != ? AND c.status != 'joined' AND c.last_time < ?
                                              AND EXISTS (SELECT 1 FROM alerts x JOIN verdicts v ON v.alert = x.id
                                                          WHERE x.campaign = c.id AND v.verdict = 'real')
                                            ORDER BY c.number DESC LIMIT 50""", a.get("campaign") or "", a["first_time"])
        for c in earlier:
            if shared := sorted(mine & set(json.loads(c["subjects"]))):
                ago = max(0.0, seconds(a["first_time"]) - seconds(c["last_time"]))
                return {"subject": shared[0].split(":", 1)[1] if shared[0].startswith("address:") else f"The browser {shared[0]}",
                        "campaign": c["id"], "ago": f"{ago / 3600:.1f} hours" if ago >= 5400 else f"{round(ago / 60)} minutes"}
        return None

    # --- The verdict ---

    def judge(self, alert: dict[str, Any]) -> dict[str, Any]:
        with self.judging:
            return self._judge(alert)

    def _judge(self, a: dict[str, Any]) -> dict[str, Any]:
        base, why = FIDELITY.get(a["rule"], DEFAULT)
        reasons: list[dict[str, Any]] = [{"points": base, "text": f"Starts at {base}. {why}"}]

        def add(points: int, text: str) -> None:
            reasons.append({"points": points, "text": text})

        events = self.detector.evidence(a["evidence"])
        first = events[0]["time"] if events else a["first_time"]
        clients, accounts = addresses(a["subjects"]), users(a["subjects"])
        profiles = {c: self.profile(c, first) for c in clients[:3]}
        for client, p in profiles.items():
            if p["established"]:
                add(-25, f"{client} is an established customer: {p['sign_ins']} clean sign-ins as one account over {p['known_for'] // 60} minutes.")
            elif p["known_for"] < 300 and a["rule"] != "DET-100":
                add(10, f"{client} was first seen {p['known_for']} seconds before this.")
            if p["decoys"] and a["rule"] not in ("DET-001", "DET-002", "DET-007", "DET-008"):
                add(20, f"{client} also touched a decoy ({p['decoys']} times). No customer does.")
            if p["accounts_failed"] >= 3 and a["rule"] not in ("DET-005",):
                add(10, f"{client} had failed sign-ins to {p['accounts_failed']} different accounts before this.")

        if a.get("campaign"):
            rules, sources = self._sources(a["campaign"], a["rule"])
            if rules:
                add(min(24, 8 * len(rules)), f"{len(rules)} other rule(s) fired on the same client or file: {', '.join(sorted(rules)[:6])}.")
            if len(sources) >= 2:
                add(10, f"Seen by {len(sources)} independent sensors: {', '.join(sorted(sources))}.")

        if back := self._seen_before(a):
            add(20, f"{back['subject']} was part of {back['campaign']}, an earlier attack rated real, {back['ago']} before this.")

        requests = [e for e in events if e["kind"] == "request"]
        if len(requests) >= 5:
            missing = sum(e["status"] in (404, 403, 401) for e in requests)
            if missing * 2 >= len(requests):
                add(15, f"{missing} of {len(requests)} requests in the evidence were refused or found nothing: guessing, not browsing.")
            elif not missing and a["rule"] in ("DET-003", "DET-004"):
                add(-10, "Every request in the evidence was for a page that exists and was served.")
        agents = {str(e["data"].get("user_agent", "")) for e in events if "user_agent" in e["data"]}
        if agents and all(TOOL_AGENT.search(x) for x in agents):
            add(10, "The requests came from a program, not a browser.")

        if a["rule"] in ("DET-006", "DET-009"):  # who failed to sign in: the account's own user, or someone else?
            account = a["key"] if a["rule"] == "DET-006" else (accounts[0] if accounts else str(events[-1]["username"]) if events else "")
            sources = sorted({e["client_address"] for e in events if e["client_address"]})
            if account and sources:
                usual = [s for s in sources if self._usual(account, s, first)]
                if len(usual) == len(sources):
                    add(-30, f"Every attempt came from {', '.join(usual[:3])}, where {account} has signed in before: probably a forgotten password.")
                else:
                    strangers = [s for s in sources if s not in usual]
                    add(15, f"{account} never signed in from {', '.join(strangers[:3])} before.")

        if self.behavior is not None:
            for name in [*clients[:2], *accounts[:2]]:
                risk = self.behavior.risk(name)
                if risk >= 60:
                    add(10, f"Behavior analytics rates {name} at {round(risk)} of 100.")
                    break

        score = max(0, min(100, sum(r["points"] for r in reasons)))
        said = state.rows(self.store, "SELECT said, by FROM verdict_overrides WHERE alert = ?", a["id"])
        if said:
            score = 100 if said[0]["said"] == REAL else 5
            reasons.append({"points": 0, "text": f"{said[0]['by']} said this is {'real' if said[0]['said'] == REAL else 'expected activity'}. "
                                                 "That settles it."})
        verdict = REAL if score >= REAL_FROM else FALSE if score <= FALSE_UP_TO else UNSURE
        asset = 1.0 if a["stage"] in ("lateral_movement", "collection") or a["rule"] in ("DET-016", "DET-017", "DET-020") else 0.85
        risk = round(score * WEIGHT.get(a["severity"], 0.5) * asset)
        return self._store(a, verdict, score, risk, reasons)

    def _store(self, a: dict[str, Any], verdict: str, score: int, risk: int, reasons: list[dict[str, Any]]) -> dict[str, Any]:
        with self.store.lock, self.store.db:
            old = self.store.db.execute("SELECT verdict, held, first_verdict, changes FROM verdicts WHERE alert = ?", (a["id"],)).fetchone()
            changed = bool(old) and old["verdict"] != verdict
            self.store.db.execute(
                """INSERT INTO verdicts (alert, number, time, verdict, confidence, risk, reasons, updated, held, first_verdict, changes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0)
                   ON CONFLICT (alert) DO UPDATE SET verdict = excluded.verdict, confidence = excluded.confidence, risk = excluded.risk,
                   reasons = excluded.reasons, updated = excluded.updated, time = CASE WHEN verdicts.verdict != excluded.verdict THEN excluded.time
                   ELSE verdicts.time END, changes = verdicts.changes + ?""",
                (a["id"], a["number"], state.stamp(), verdict, score, risk, json.dumps(reasons), time.time(), verdict, int(changed)))
        result = {"alert": a["id"], "verdict": verdict, "confidence": score, "risk": risk, "reasons": reasons}
        held = bool(old and old["held"])
        if verdict == REAL and held and self.responder is not None:  # it was held; now it is clear: act
            self.release(a)
        elif verdict == UNSURE and self.behavior is not None and (not old or changed):
            try:
                self.behavior.ask_about_alert(a, result)
            except Exception:  # noqa: BLE001  asking is extra; the verdict stands without it
                self.errors += 1
        return result

    def hold(self, alert: str) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE verdicts SET held = 1 WHERE alert = ?", (alert,))

    def release(self, a: dict[str, Any]) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE verdicts SET held = 0 WHERE alert = ?", (a["id"],))
        threading.Thread(target=self.responder.respond_now, args=(a, "The Verifier now rates this alert as real."), daemon=True).start()

    def say(self, alert: str, real: bool, by: str, note: str = "") -> dict[str, Any]:
        """A person's answer about one alert: the application's owner, or an analyst on the Signals page. It settles the verdict."""
        found = state.rows(self.store, "SELECT * FROM alerts WHERE id = ?", alert)
        if not found:
            raise KeyError(alert)
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO verdict_overrides VALUES (?, ?, ?, ?, ?) ON CONFLICT (alert) DO UPDATE SET said = excluded.said, "
                                  "by = excluded.by, time = excluded.time, note = excluded.note",
                                  (alert, REAL if real else FALSE, by[:60], state.stamp(), note[:300]))
        a = found[0]
        a["evidence"], a["subjects"] = json.loads(a["evidence"]), json.loads(a["subjects"])
        return self.judge(a)

    # --- Reading ---

    def get(self, alert: str) -> dict[str, Any] | None:
        found = state.rows(self.store, "SELECT * FROM verdicts WHERE alert = ?", alert)
        if not found:
            return None
        found[0]["reasons"] = json.loads(found[0]["reasons"])
        return found[0]

    def for_campaign(self, campaign: str) -> list[dict[str, Any]]:
        found = state.rows(self.store, """SELECT a.id AS alert, a.rule, a.name, a.severity, v.verdict, v.confidence, v.reasons FROM alerts a
                                          JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ? ORDER BY a.number""", campaign)
        for r in found:
            r["reasons"] = [x["text"] for x in json.loads(r["reasons"])]
        return found

    def overview(self, size: int = 150) -> dict[str, Any]:
        found = state.rows(self.store, """
            SELECT a.id, a.number, a.rule, a.name, a.severity, a.technique, a.stage, a.key, a.explanation, a.first_time, a.last_time, a.hits,
                   a.campaign, a.subjects, a.created, v.verdict, v.confidence, v.risk, v.reasons, v.held, v.time AS judged, v.first_verdict, v.changes
            FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id ORDER BY a.number DESC LIMIT ?""", size)
        for r in found:
            r["reasons"] = json.loads(r["reasons"]) if r["reasons"] else []
            r["subjects"] = json.loads(r["subjects"])
        counts = {r["verdict"]: r["n"] for r in state.rows(self.store, "SELECT verdict, COUNT(*) AS n FROM verdicts GROUP BY verdict")}
        overrides = state.rows(self.store, "SELECT * FROM verdict_overrides ORDER BY time DESC LIMIT 50")
        queue = sorted((r for r in found if r["verdict"] in (REAL, UNSURE)), key=lambda r: (-(r["risk"] or 0), -r["number"]))
        return {"counts": {REAL: counts.get(REAL, 0), UNSURE: counts.get(UNSURE, 0), FALSE: counts.get(FALSE, 0)},
                "queue": queue[:60], "noise": [r for r in found if r["verdict"] == FALSE][:60], "alerts": found, "overrides": overrides,
                "thresholds": {"real_from": REAL_FROM, "false_up_to": FALSE_UP_TO}, "running": bool(self.thread and self.thread.is_alive()),
                "errors": self.errors}
