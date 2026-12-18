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
import math
import re
import sqlite3
import threading
import time
from typing import Any

from infra.mlgate import STOP_AT

from . import audit, state
from .state import addresses, seconds, users
from .telemetry import Store
from .wire import STOPPED

REAL, UNSURE, FALSE = "real", "unsure", "false_alarm"
REAL_FROM, FALSE_UP_TO = 70, 35
# What someone else says: a list's mark, another tool's alert. Without anything this SOC saw itself, such an alert is never rated real.
HEARSAY = {"DET-119", "DET-127"}
RECENT = 30 * 60        # seconds in which an alert that is not yet real is judged again at every step
LONG_RECENT = 6 * 3600  # seconds in which an unsure alert is still judged again, every LONG_EVERY seconds: a slow attacker's evidence arrives late
LONG_EVERY = 60
FOCUS_CONTAINED = 30 * 60  # seconds a contained attack stays in the focus queue after its last event
ESTABLISHED_AFTER = 600  # seconds a client must have been known, with clean sign-ins, to count as an established customer
WEIGHT = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
DECOY_RULES = ("DET-001", "DET-002", "DET-007", "DET-008")  # rules no customer can raise: the model never second-guesses them
DECOY_KINDS = ("decoy_touched", "decoy_port_touched", "decoy_credential_used")
TOOL_AGENT = re.compile(r"curl|wget|python|httpx|aiohttp|go-http|java/|libwww|nmap|nikto|sqlmap|masscan|zgrab|gobuster|ffuf|hydra|scrapy|"
                        r"headless|phantomjs|puppeteer|playwright|selenium|webdriver|^$", re.I)
HEADLESS_AGENT = re.compile(r"headless|phantomjs|puppeteer|playwright|selenium|webdriver", re.I)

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
    "DET-102": (60, "A service that appeared outside any release is how a backdoor listens; it can also be a change nobody recorded."),
    "DET-103": (65, "An account that appeared outside the Portal's own sign-up is rarely legitimate here: there is no sign-up."),
    "DET-104": (55, "A steady timer is a program's mark; a monitoring tool or a partner's integration keeps one too."),
    "DET-105": (70, "Failing on several accounts from one address is a spray, however slowly; a forgetful customer fails on one."),
    "DET-106": (60, "Alerts in a flood are meant to bury the real one; a broken sensor can also repeat itself."),
    "DET-107": (90, "A real secret in a served file can be read by anyone who downloads it."),
    "DET-108": (70, "A client that tried other accounts, probed or was flagged before it got in is not the account's owner; a shared office can look alike."),
    "DET-109": (65, "The shield recognizes an attack in one request; a customer rarely writes text that looks like one."),
    "DET-110": (60, "Addresses that share a client, a program and the same targets are one operator; a shared network can look alike."),
    "DET-111": (75, "One account failing from many addresses at once is a distributed spray; one person has one or two places."),
    "DET-112": (55, "Bursts on a schedule are a program's mark; a cron job of a partner keeps one too."),
    "DET-113": (70, "The second step finished from another address, or long after the password, is how a code is relayed; a slow phone can do it too."),
    "DET-114": (60, "A headless browser is a program, not a person; monitoring tools use them too."),
    "DET-116": (70, "A company service connecting out to a place nobody declared is how data leaves; an unrecorded update can do it too."),
    "DET-117": (85, "A real secret in the project's files is published with them."),
    "DET-118": (60, "The AI key used far beyond its pattern can be stolen or a loop gone wrong."),
    "DET-119": (70, "A mark that was listed as an attack tool's; a list can be old or too broad, so who carries it still counts."),
    "DET-120": (80, "A dependency that differs from the one pinned by its hash was changed after it was installed, or was never the pinned one."),
    "DET-121": (55, "A service that asks a public resolver itself goes around the company's own; a library with its own resolver does that too."),
    "DET-122": (85, "No company service has a reason to talk to a request-capture, paste or chat service."),
    "DET-123": (55, "The same request repeated on a fixed or doubling schedule is a program's retry loop; a partner's integration retries too."),
    "DET-124": (45, "Going silent at the first refusal, after a steady stream, is what a program does; a person who is refused also leaves."),
    "DET-125": (70, "A service meant for this computer only that listens on a network address can be reached by others on that network."),
    "DET-126": (35, "A new device is common on an office network; on a network of servers it is not."),
    "DET-128": (55, "A model saw an attack in one request. On attacks it had not seen it finds a part of them, and it is rarely wrong about a customer."),
    "DET-127": (55, "Another tool's alert is that tool's opinion; how reliable it is here is not yet measured."),
    **{f"DET-{n:03d}": (60, "Wazuh's own rules raised it, at its level 7 or more; how reliable each of them is here is not yet measured.")
       for n in range(24, 31)},
    "DET-031": (55, "Wazuh rates it high, but names no ATT&CK tactic, so what it means for this attack is open."),
    "DET-032": (80, "Nobody writes instructions for an AI analyst into a web address, a browser name or a file name by accident."),
}
DEFAULT = (55, "A rule the SOC's agents wrote; its reliability is not yet known.")


class Verifier:
    def __init__(self, store: Store, detector: Any, responder: Any = None, behavior: Any = None, every: float = 1.0):
        self.store, self.detector, self.responder, self.behavior, self.every = store, detector, responder, behavior, every
        self.fpmodel: Any = None  # the false-alarm model (soc_app/fpmodel.py), set by App.attach
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.judging = threading.Lock()
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS verdicts (
                    alert TEXT PRIMARY KEY, number INTEGER, time TEXT, verdict TEXT NOT NULL, confidence INTEGER NOT NULL, risk INTEGER NOT NULL,
                    reasons TEXT NOT NULL, updated REAL NOT NULL, held INTEGER NOT NULL DEFAULT 0, first_verdict TEXT, changes INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS verdict_overrides (alert TEXT PRIMARY KEY, said TEXT NOT NULL, by TEXT NOT NULL, time TEXT NOT NULL, note TEXT);
                CREATE TABLE IF NOT EXISTS verdict_words (number INTEGER PRIMARY KEY, alert TEXT NOT NULL, said TEXT NOT NULL, by TEXT NOT NULL,
                    time TEXT NOT NULL, note TEXT);
                INSERT INTO verdict_words (alert, said, by, time, note) SELECT o.alert, o.said, o.by, o.time, o.note FROM verdict_overrides o
                    WHERE NOT EXISTS (SELECT 1 FROM verdict_words w WHERE w.alert = o.alert) ORDER BY o.time;
                CREATE TABLE IF NOT EXISTS fp_features (alert TEXT PRIMARY KEY, features TEXT NOT NULL, updated REAL NOT NULL);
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
        if time.time() - getattr(self, "_long_judged", 0) >= LONG_EVERY:  # older unsure alerts: evidence from a slow attacker still arrives
            self._long_judged = time.time()
            known = {a["id"] for a in found}
            found += [a for a in state.rows(self.store, """SELECT a.* FROM alerts a JOIN verdicts v ON v.alert = a.id
                                                          WHERE v.verdict = 'unsure' AND a.created <= ? AND a.created > ?
                                                          ORDER BY a.number DESC LIMIT 200""", time.time() - RECENT, time.time() - LONG_RECENT)
                      if a["id"] not in known]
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
            # Before its first sign-in: an attacker with a guessed or stolen password got in after failures or after the shield saw it;
            # a customer who later forgets a password fails after many clean sign-ins, which does not count here.
            entry = self.store.db.execute(
                """SELECT COALESCE(SUM(kind = 'login_failure'), 0), COALESCE(SUM(kind = 'shield'), 0) FROM events
                   WHERE client_address = ? AND time < COALESCE((SELECT MIN(time) FROM events WHERE client_address = ? AND kind = 'login_success'), ?)""",
                (address, address, before)).fetchone()
        found = dict(row)
        found["decoys"] = decoys
        found["failed_before_entry"], found["shield"] = entry[0], entry[1]
        found["known_for"] = round(seconds(before) - seconds(found["first"])) if found["first"] else 0
        found["established"] = bool(found["sign_ins"] >= 2 and found["accounts"] == 1 and found["accounts_failed"] <= 1 and not decoys
                                    and found["known_for"] >= ESTABLISHED_AFTER and entry[0] <= 2 and not entry[1])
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

    def _tools(self, campaign: str) -> list[str]:
        """The separate products whose alerts are in a campaign. One product connected twice is one voice."""
        found: dict[str, str] = {}
        for r in state.rows(self.store, "SELECT evidence FROM alerts WHERE campaign = ? AND rule = 'DET-127'", campaign):
            for e in self.detector.evidence(json.loads(r["evidence"])):
                ident = str(e["data"].get("connector") or "")
                found.setdefault(ident if ident.startswith("mcp-") else ident.rsplit("-", 1)[0], str(e["data"].get("tool") or ident)[:60])
        return sorted(found.values())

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
        # The same facts as numbers, for the false-alarm model (soc_app/fpmodel.py). Its labels never come from these verdicts.
        feats: dict[str, Any] = {"fidelity": base / 100, "severity": WEIGHT.get(a["severity"], 0.5),
                                 "hits": min(1.0, math.log1p(a.get("hits") or 1) / math.log(50)),
                                 "established": int(any(p["established"] for p in profiles.values())),
                                 "new_client": int(any(p["known_for"] < 300 for p in profiles.values())),
                                 "decoys": int(a["rule"] not in DECOY_RULES and any(p["decoys"] for p in profiles.values())),
                                 "failed_accounts": int(any(p["accounts_failed"] >= 3 for p in profiles.values())),
                                 "known_hours": min(1.0, max((p["known_for"] for p in profiles.values()), default=0) / 86400)}
        for client, p in profiles.items():
            if p["established"]:
                add(-25, f"{client} is an established customer: {p['sign_ins']} clean sign-ins as one account over {p['known_for'] // 60} minutes.")
            elif p["known_for"] < 300 and a["rule"] not in ("DET-100", "DET-127"):
                add(10, f"{client} was first seen {p['known_for']} seconds before this.")
            if p["decoys"] and a["rule"] not in ("DET-001", "DET-002", "DET-007", "DET-008"):
                add(20, f"{client} also touched a decoy ({p['decoys']} times). No customer does.")
            if p["accounts_failed"] >= 3 and a["rule"] not in ("DET-005",):
                add(10, f"{client} had failed sign-ins to {p['accounts_failed']} different accounts before this.")

        seen_here: set[str] = set()  # this SOC's own rules in the same campaign
        if a.get("campaign"):
            rules, sources = self._sources(a["campaign"], a["rule"])
            feats["other_rules"], feats["sensors"] = min(3, len(rules)) / 3, min(3, len(sources)) / 3
            seen_here = set(rules) - HEARSAY
            if rules:
                add(min(24, 8 * len(rules)), f"{len(rules)} other rule(s) fired on the same client or file: {', '.join(sorted(rules)[:6])}.")
            if len(sources) >= 2:
                add(10, f"Seen by {len(sources)} independent sensors: {', '.join(sorted(sources))}.")

            if a["rule"] == "DET-127" and len(tools := self._tools(a["campaign"])) > 1:
                add(15, f"{len(tools)} separate tools report the same computer, account or address: {', '.join(tools)}.")
        if a["rule"] == "DET-127" and any(STOPPED.match(str(e["data"].get("handled") or "")) for e in events):
            add(0, "The tool that reported it says it stopped this by itself.")

        if back := self._seen_before(a):
            feats["seen_before"] = 1
            add(20, f"{back['subject']} was part of {back['campaign']}, an earlier attack rated real, {back['ago']} before this.")

        requests = [e for e in events if e["kind"] == "request"]
        if len(requests) >= 5:
            missing = sum(e["status"] in (404, 403, 401) for e in requests)
            feats["refused_share"], feats["all_served"] = missing / len(requests), int(not missing)
            if missing * 2 >= len(requests):
                add(15, f"{missing} of {len(requests)} requests in the evidence were refused or found nothing: guessing, not browsing.")
            elif not missing and a["rule"] in ("DET-003", "DET-004"):
                add(-10, "Every request in the evidence was for a page that exists and was served.")
        agents = {str(e["data"].get("user_agent", "")) for e in events if "user_agent" in e["data"]}
        if agents and all(TOOL_AGENT.search(x) for x in agents):
            add(10, "The requests came from a program, not a browser.")
            feats["tool_agent"] = 1

        if a["rule"] == "DET-128" and (sure := max((float(e["data"].get("confidence") or 0) for e in events if e["kind"] == "prediction"), default=0)) >= STOP_AT:
            add(15, f"The model is {sure:.1%} sure. At {STOP_AT:.0%} and above it was never wrong about the ordinary requests it was measured on.")
        if a["rule"] in ("DET-006", "DET-009"):  # who failed to sign in: the account's own user, or someone else?
            account = a["key"] if a["rule"] == "DET-006" else (accounts[0] if accounts else str(events[-1]["username"]) if events else "")
            sources = sorted({e["client_address"] for e in events if e["client_address"]})
            if account and sources:
                usual = [s for s in sources if self._usual(account, s, first)]
                feats["usual_place"] = int(len(usual) == len(sources))
                if len(usual) == len(sources):
                    add(-30, f"Every attempt came from {', '.join(usual[:3])}, where {account} has signed in before: probably a forgotten password.")
                else:
                    strangers = [s for s in sources if s not in usual]
                    add(15, f"{account} never signed in from {', '.join(strangers[:3])} before.")

        if self.behavior is not None:
            for name in [*clients[:2], *accounts[:2]]:
                risk = self.behavior.risk_from_elsewhere(name, a)  # what this alert's own finding added is already in its score
                feats["risk"] = max(feats.get("risk", 0), min(1.0, risk / 100))
                if risk >= 60:
                    add(10, f"Behavior analytics rates {name} at {round(risk)} of 100 for other things it did.")
                    break

        said = state.rows(self.store, "SELECT said, by FROM verdict_overrides WHERE alert = ?", a["id"])
        model_may = not said and a["rule"] not in DECOY_RULES and not (a["severity"] == "critical" and a["stage"] in ("lateral_movement", "collection"))
        if self.fpmodel is not None and model_may:
            try:
                if found := self.fpmodel.points(feats):
                    add(*found)
            except Exception:  # noqa: BLE001  the model is extra; the verdict stands without it
                self.errors += 1
        score = max(0, min(100, sum(r["points"] for r in reasons)))
        if a["rule"] in HEARSAY and score >= REAL_FROM and not seen_here and not back and not any(p["decoys"] or p["accounts_failed"] >= 3 for p in profiles.values()):
            reasons.append({"points": REAL_FROM - 1 - score, "text": "Nothing this SOC saw itself supports it yet, so it is not called real on another's word."})
            score = REAL_FROM - 1
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO fp_features VALUES (?, ?, ?) ON CONFLICT (alert) DO UPDATE SET features = excluded.features, "
                                  "updated = excluded.updated", (a["id"], json.dumps(feats), time.time()))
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
            self.store.db.execute("INSERT INTO verdict_words (alert, said, by, time, note) VALUES (?, ?, ?, ?, ?)",  # every word is kept
                                  (alert, REAL if real else FALSE, by[:60], state.stamp(), note[:300]))
            audit.prepare(self.store.db)
            audit.append(self.store.db, by, "verdict_said", alert, {"said": REAL if real else FALSE, "note": note[:300]})
        a = found[0]
        a["evidence"], a["subjects"] = json.loads(a["evidence"]), json.loads(a["subjects"])
        result = self.judge(a)
        if not real:
            try:
                result["unblock"] = self._offer_unblock(a, by)
            except Exception:  # noqa: BLE001  the gateway may be away: the block can be lifted on the Response page
                self.errors += 1
        return result

    def _offer_unblock(self, a: dict[str, Any], by: str) -> list[str]:
        """A person said an alert was no attack. If its sender is still refused and no other alert about it is rated real, lifting the
        block is put before a person: lifting one is always a person's decision."""
        if self.responder is None:
            return []
        senders = [s for s in a["subjects"] if s.startswith("address:")]
        blocked = set(self.responder.controls.call("gateway", "status").get("blocks", {})) if senders else set()
        asked = []
        for s in senders:
            if s not in blocked or state.rows(self.store, "SELECT 1 FROM alerts x JOIN verdicts v ON v.alert = x.id WHERE x.id != ? AND "
                                              "v.verdict = 'real' AND x.subjects LIKE ? LIMIT 1", a["id"], f'%"{s}"%'):
                continue
            done = self.responder.request("unblock_indicator", {"target": s.split(":", 1)[1], "reason": f"{by} said {a['id']} {a['name']} was no attack"[:300]},
                                          "soc verifier", a["severity"], a.get("campaign"), a["id"])
            asked.append(done.get("request", ""))
        return asked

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

    def unclear_now(self) -> int:
        """Alerts not clear that are still being judged: older ones stay on record as never cleared up."""
        return state.rows(self.store, "SELECT COUNT(*) AS n FROM verdicts v JOIN alerts a ON a.id = v.alert WHERE v.verdict = 'unsure' "
                          "AND a.status NOT IN ('over', 'shadow') AND a.created > ?", time.time() - LONG_RECENT)[0]["n"]

    def _stands(self, found: list[dict[str, Any]]) -> None:
        """Where each alert stands: what the SOC did about it, and whether it still needs somebody's attention. From the record only."""
        def rows(sql: str, *args: Any) -> list[dict[str, Any]]:
            try:
                return state.rows(self.store, sql, *args)
            except sqlite3.OperationalError:  # this SOC runs without that part
                return []

        now = time.time()
        campaigns = sorted({r["campaign"] for r in found if r["campaign"]})
        marks = ",".join("?" * len(campaigns))
        requests: dict[str, dict[str, Any]] = {}
        done: dict[str, list[dict[str, Any]]] = {}
        for r in rows("SELECT id, action, target FROM requests WHERE status = 'waiting' ORDER BY number"):
            requests.setdefault(r["target"].removeprefix("address:"), r)
        for r in rows("SELECT action, target, time, approved_by FROM actions WHERE outcome = 'done' AND time >= ? AND action IN "
                      "('block_indicator', 'block_behavior', 'disable_account', 'isolate_host', 'force_recheck') ORDER BY number",
                      min((r["first_time"] for r in found), default="")):
            done.setdefault(r["target"].removeprefix("address:"), []).append(r)
        checks: dict[str, dict[str, Any]] = {r["alert"]: r for r in rows("SELECT id, alert, status FROM checks WHERE alert != '' ORDER BY number")}
        closed = {r["id"] for r in rows(f"SELECT id FROM campaigns WHERE status = 'closed' AND id IN ({marks})", *campaigns)}
        words = {"block_indicator": "blocked", "block_behavior": "slowed down", "disable_account": "locked", "isolate_host": "isolated",
                 "force_recheck": "made to prove itself again"}
        for r in found:
            names = {s.split(":", 1)[1] for s in r["subjects"] if ":" in s}
            quiet = now - seconds(r["last_time"])
            ask = next((requests[n] for n in sorted(names) if n in requests), None)
            acted = sorted((d for n in names for d in done.get(n, []) if d["time"] >= r["first_time"]), key=lambda d: d["time"])
            check = checks.get(r["id"])
            if r["status"] == "shadow":
                at, text, focus = "shadow", "Its rule is on probation: nothing acts on it.", False
            elif r["status"] == "over":
                at, text, focus = "over", "Over: the sensor reports again.", False
            elif r["verdict"] == FALSE:
                at, text, focus = "dismissed", "Rated a false alarm: no response.", False
            elif r["campaign"] in closed:
                at, text, focus = "closed", "Its case is closed.", False
            elif r["verdict"] == REAL and ask:
                at, text, focus = "waiting", f"{ask['id']} waits for a person: {ask['action'].replace('_', ' ')} {ask['target']}.", True
            elif r["verdict"] == REAL and acted:
                last = acted[-1]
                at = "contained"
                text = f"{last['target']} was {words[last['action']]} at {last['time'][11:19]} UTC, {'by a person' if last['approved_by'] == 'person' else 'inside the plan'}."
                focus = quiet < FOCUS_CONTAINED
            elif r["verdict"] == REAL:
                at, text, focus = "open", "Rated real; nothing is blocked for it.", quiet < LONG_RECENT
                if quiet >= LONG_RECENT:
                    text = "Rated real; its sender has been quiet for hours and nothing is blocked for it."
            elif check and check["status"] == "waiting":
                at, text, focus = "asked", f"The application's owner is asked ({check['id']}). The response waits.", True
            elif r["verdict"] == UNSURE and now - r["created"] < LONG_RECENT:
                until = state.stamp(r["created"] + LONG_RECENT)[11:16]
                nobody = "Nobody answered the question to the owner. " if check and check["status"] == "expired" else ""
                at, text, focus = "watched", f"{nobody}Judged again as evidence arrives, until {until} UTC. Nothing acts on it until it is clear.", True
            elif r["verdict"] == UNSURE:
                at, text, focus = "unresolved", "Never became clear, and nothing was done. A person can rate it below.", False
            else:
                at, text, focus = "new", "Not judged yet.", True
            r["stand"] = {"state": at, "text": text, "focus": focus}

    def overview(self, size: int = 150) -> dict[str, Any]:
        found = state.rows(self.store, """
            SELECT a.id, a.number, a.rule, a.name, a.severity, a.technique, a.stage, a.key, a.explanation, a.first_time, a.last_time, a.hits, a.status,
                   a.campaign, a.subjects, a.created, v.verdict, v.confidence, v.risk, v.reasons, v.held, v.time AS judged, v.first_verdict, v.changes
            FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id ORDER BY a.number DESC LIMIT ?""", size)
        for r in found:
            r["reasons"] = json.loads(r["reasons"]) if r["reasons"] else []
            r["subjects"] = json.loads(r["subjects"])
        counts = {r["verdict"]: r["n"] for r in state.rows(self.store, "SELECT verdict, COUNT(*) AS n FROM verdicts GROUP BY verdict")}
        overrides = state.rows(self.store, "SELECT * FROM verdict_words ORDER BY number DESC LIMIT 50")
        overruled = state.rows(self.store, "SELECT COUNT(*) AS n FROM verdict_words")[0]["n"]
        self._stands(found)
        order = {"waiting": 0, "open": 1, "asked": 2, "watched": 3, "contained": 4}
        queue = sorted((r for r in found if r["stand"]["focus"]), key=lambda r: (order.get(r["stand"]["state"], 5), -(r["risk"] or 0), -r["number"]))
        still = self.unclear_now()
        return {"counts": {REAL: counts.get(REAL, 0), UNSURE: counts.get(UNSURE, 0), FALSE: counts.get(FALSE, 0)},
                "unclear_now": still, "overruled": overruled,
                "queue": queue[:60], "noise": [r for r in found if r["verdict"] == FALSE][:60], "alerts": found, "overrides": overrides,
                "thresholds": {"real_from": REAL_FROM, "false_up_to": FALSE_UP_TO}, "running": bool(self.thread and self.thread.is_alive()),
                "errors": self.errors}
