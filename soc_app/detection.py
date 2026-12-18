"""Detection: the SOC's rules, applied in code to every event the collector stores. No AI decides here.

The rules are in detections.yaml. The engine reads new events in the order they were stored, keeps
short sliding windows per rule and per client, and raises alerts. Repeats of an alert within a few
minutes update it instead of raising a new one. Alerts that share an address, a browser (the gateway's
client id), a file, or an account that is being taken over are linked into one campaign: the attack
as a whole, with how far it has got.

Event content is untrusted. Values from events appear in alerts only as data, shortened.
"""

import json
import re
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

import yaml

from .telemetry import SILENT_AFTER, SENSORS, Store

RULES_FILE = Path(__file__).with_name("detections.yaml")
STAGES = {"reconnaissance": "Looking around", "credential_access": "Going after passwords", "initial_access": "Breaking in",
          "persistence": "Planted something", "lateral_movement": "Moved to another system", "collection": "Taking data",
          "defense_evasion": "Going around or blinding the defenses"}
SEVERITIES = ("low", "medium", "high", "critical")
KINDS = ("match", "threshold", "sequence")
SUBJECTS = ("client_address", "client_id")
REPEAT = 300          # seconds in which a repeat updates the alert instead of raising a new one
CAMPAIGN_GAP = 1800   # seconds after which a quiet campaign takes no more alerts
EVIDENCE = 20         # event ids kept with an alert
BATCH = 500           # events read at a time
WARM = 600            # seconds of past events read again at start, to refill the windows
SILENT_RULE = {"id": "DET-100", "name": "Sensor went silent", "severity": "high", "technique": "T1562.001", "stage": "defense_evasion"}
# Raised by behavior analytics (ueba.py), not by matching events: it needs no knowledge of the attack, only of the customers.
UNLIKE_RULE = {"id": "DET-101", "name": "Client behaves like no customer", "severity": "medium", "technique": "T1595", "stage": "reconnaissance"}
UNLIKE_TEXT = ("{key} did {value} things no customer does, without ever signing in: {pages} kinds of request that no customer has sent and "
               "that failed or carried extra fields, and failed sign-ins to {accounts} different accounts. No rule names what it is doing; "
               "it was noticed because it does not behave like the customers.")
# Raised by the asset inventory (assets.py): something appeared that nobody declared.
NEW_SERVICE_RULE = {"id": "DET-102", "name": "Service not in the inventory", "severity": "high", "technique": "T1571", "stage": "persistence"}
NEW_ACCOUNT_RULE = {"id": "DET-103", "name": "Account not in the inventory", "severity": "high", "technique": "T1136", "stage": "persistence"}
# Raised by behavior analytics (ueba.py) from timing alone: what a program does and a person does not.
PACED_RULE = {"id": "DET-104", "name": "Machine-paced client", "severity": "medium", "technique": "T1595.002", "stage": "reconnaissance"}
SLOW_SPRAY_RULE = {"id": "DET-105", "name": "Slow password spray", "severity": "high", "technique": "T1110.003", "stage": "credential_access"}
# Raised by the flood guard (guard.py): alerts arriving faster than any one attack makes them, to drown the SOC.
FLOOD_RULE = {"id": "DET-106", "name": "Alert flood", "severity": "high", "technique": "T1499", "stage": "defense_evasion"}
# Raised by the self-scan (patching.py): a real secret found where the Portal serves files.
LEAK_RULE = {"id": "DET-107", "name": "Secret exposed in served files", "severity": "critical", "technique": "T1552.001", "stage": "credential_access"}
# Raised by behavior analytics (ueba.py): valid credentials used by a client that behaved like an attacker before it got in.
STRANGER_RULE = {"id": "DET-108", "name": "Sign-in by a suspicious stranger", "severity": "high", "technique": "T1078", "stage": "initial_access",
                 "link_user": True}
# Raised by behavior analytics from the gateway shield's own reports: one request that is an attack by itself.
SHIELD_RULE = {"id": "DET-109", "name": "Gateway shield recognized an attack", "severity": "medium", "technique": "T1190", "stage": "initial_access"}
# Raised by the operations correlator (operations.py): several addresses that are one operator.
OPERATION_RULE = {"id": "DET-110", "name": "Several addresses, one operation", "severity": "high", "technique": "T1090", "stage": "reconnaissance"}
# Raised by behavior analytics: what a spread-out or relayed attack does that no one address shows.
SPREAD_SPRAY_RULE = {"id": "DET-111", "name": "One account failed from many addresses", "severity": "high", "technique": "T1110.003",
                     "stage": "credential_access", "link_user": True}
WAVES_RULE = {"id": "DET-112", "name": "Attack in timed waves", "severity": "medium", "technique": "T1029", "stage": "reconnaissance"}
RELAY_RULE = {"id": "DET-113", "name": "Second step finished elsewhere or late", "severity": "high", "technique": "T1557", "stage": "credential_access",
              "link_user": True}
HEADLESS_RULE = {"id": "DET-114", "name": "Headless or automated browser", "severity": "medium", "technique": "T1595", "stage": "reconnaissance"}
# Raised by the asset inventory (assets.py): one of the company's own services connects out to a place nobody declared.
EGRESS_RULE = {"id": "DET-116", "name": "Unexpected outbound connection", "severity": "high", "technique": "T1041", "stage": "collection"}
# Raised by the self-scan (patching.py): a secret in the project's own files, where a repository would publish it.
REPO_SECRET_RULE = {"id": "DET-117", "name": "Secret in the project's files", "severity": "high", "technique": "T1552.001", "stage": "credential_access"}
# Raised by the AI spending guard (activity.py): the AI key used far beyond its pattern.
AI_KEY_RULE = {"id": "DET-118", "name": "AI key used beyond its pattern", "severity": "high", "technique": "T1496", "stage": "defense_evasion"}
# Raised by the indicator feed (indicators.py): a mark that a person, a connected tool or this SOC's own real campaigns listed.
INDICATOR_RULE = {"id": "DET-119", "name": "Known mark of an attack tool", "severity": "high", "technique": "T1588.002", "stage": "reconnaissance"}
# Raised by the supply-chain check (supplychain.py): an installed dependency is not the one that was pinned.
DEPENDENCY_RULE = {"id": "DET-120", "name": "Dependency is not what was pinned", "severity": "high", "technique": "T1195.001", "stage": "persistence"}
# Raised by the egress watch (egress.py) from what the company's own services report about their connections out.
DNS_RULE = {"id": "DET-121", "name": "Direct DNS to a public resolver", "severity": "medium", "technique": "T1071.004", "stage": "collection"}
DROP_RULE = {"id": "DET-122", "name": "Service talks to a capture, paste or chat service", "severity": "critical", "technique": "T1567",
             "stage": "collection"}
# Raised by behavior analytics (ueba.py) from timing alone: how a program answers a refusal.
RETRY_RULE = {"id": "DET-123", "name": "Retries on a program's schedule", "severity": "medium", "technique": "T1595.002", "stage": "reconnaissance"}
STOP_RULE = {"id": "DET-124", "name": "Stopped the moment it was refused", "severity": "low", "technique": "T1595.002", "stage": "reconnaissance"}
# Raised by the asset inventory (assets.py): what can be reached from outside this computer, and what is on the network without a sensor.
EXPOSED_RULE = {"id": "DET-125", "name": "Internal service answers from outside", "severity": "high", "technique": "T1133", "stage": "initial_access"}
DEVICE_RULE = {"id": "DET-126", "name": "Device with no sensor on the network", "severity": "medium", "technique": "T1200", "stage": "initial_access"}
# Raised by the connectors (connect.py): an alert of a connected security tool. Its severity and stage are that alert's own.
OUTSIDE_RULE = {"id": "DET-127", "name": "Alert from a connected security tool", "severity": "medium", "technique": "T1190", "stage": "reconnaissance",
                "link_user": True}
# Raised by behavior analytics from what the model at the gateway predicted (infra/mlgate.py): an attack in a form nobody wrote a sign for.
PREDICTION_RULE = {"id": "DET-128", "name": "Model predicted an attack", "severity": "medium", "technique": "T1190", "stage": "initial_access"}
IN_CODE = (SILENT_RULE, UNLIKE_RULE, NEW_SERVICE_RULE, NEW_ACCOUNT_RULE, PACED_RULE, SLOW_SPRAY_RULE, FLOOD_RULE, LEAK_RULE, STRANGER_RULE,
           SHIELD_RULE, OPERATION_RULE, SPREAD_SPRAY_RULE, WAVES_RULE, RELAY_RULE, HEADLESS_RULE, EGRESS_RULE, REPO_SECRET_RULE,
           AI_KEY_RULE, INDICATOR_RULE, DEPENDENCY_RULE, DNS_RULE, DROP_RULE, RETRY_RULE, STOP_RULE, EXPOSED_RULE, DEVICE_RULE,
           OUTSIDE_RULE, PREDICTION_RULE)  # shown beside the rules
SHADOW_SECONDS = 600  # a rule a person approved first runs in shadow: it raises alerts that nothing acts on, then becomes active


EVERY_COMPUTER_HAS = {"system", "local service", "network service", "root", "administrator", "guest", "nobody", "daemon"}  # accounts that link nothing


def computer(value: Any) -> str:
    """A computer's name as every tool means it: PC-7 and pc-7.corp.example are one."""
    name = str(value or "").strip().lower()[:120]
    return name if re.fullmatch(r"[\d.]+|.*:.*", name) else name.split(".")[0]


def person(value: Any) -> str:
    """An account without its domain: CORP\\j.doe is j.doe. Empty for a computer's own account and those that every computer has."""
    name = str(value or "").strip().lower().rsplit("\\", 1)[-1][:64]
    return "" if name in EVERY_COMPUTER_HAS or name.endswith("$") or name.startswith("(") else name


@dataclass
class Rule:
    id: str
    name: str
    kind: str
    key: str
    severity: str
    technique: str
    stage: str
    explain: str
    where: dict[str, Any] = field(default_factory=dict)
    distinct: str = ""
    sum: str = ""
    at_least: int = 1
    within: int = 0
    first: dict[str, Any] = field(default_factory=dict)
    then: dict[str, Any] = field(default_factory=dict)
    link_user: bool = False
    status: str = "active"
    words: list[str] = field(default_factory=list)  # each must appear in the event's text, case ignored. Written by agents' draft rules
    any_words: list[str] = field(default_factory=list)  # one of these phrases must be in what the sender wrote, as whole words


def check_rule(raw: Any) -> Rule:
    """A rule, or ValueError saying what is wrong with it."""
    if not isinstance(raw, dict):
        raise ValueError("A rule must be a mapping.")
    name = raw.get("id", "?")
    known = set(Rule.__dataclass_fields__)
    if unknown := set(raw) - known:
        raise ValueError(f"{name}: unknown fields {sorted(unknown)}")
    try:
        rule = Rule(**raw)
    except TypeError as e:
        raise ValueError(f"{name}: {e}") from None
    text = (rule.id, rule.name, rule.key, rule.technique, rule.explain)
    problems = [
        not all(isinstance(t, str) and t for t in text) and "id, name, key, technique and explain must be text",
        rule.kind not in KINDS and f"kind must be one of {KINDS}",
        rule.severity not in SEVERITIES and f"severity must be one of {SEVERITIES}",
        rule.stage not in STAGES and f"stage must be one of {list(STAGES)}",
        rule.status not in ("active", "draft", "shadow") and "status must be active, shadow or draft",
        (type(rule.at_least) is not int or rule.at_least < 1) and "at_least must be a whole number from 1",
        (type(rule.within) is not int or not 0 <= rule.within <= 86_400) and "within must be 0 to 86400 seconds",
        rule.kind == "sequence" and isinstance(rule.first, dict) and (type(rule.first.get("within")) is not int
                                                                     or type(rule.first.get("at_least", 1)) is not int)
        and "first.within and first.at_least must be whole numbers",
        bool(rule.distinct and rule.sum) and "use distinct or sum, not both",
        rule.kind == "match" and not (rule.where or rule.words or rule.any_words) and "a match rule needs where, words or any_words",
        not (isinstance(rule.any_words, list) and len(rule.any_words) <= 60
             and all(isinstance(w, str) and len(w) <= 100 and plain(w).strip() for w in rule.any_words))
        and "any_words must be up to 60 phrases of up to 100 characters, each with a letter or a digit",
        rule.any_words and rule.kind != "match" and "any_words work only in match rules",
        not (isinstance(rule.words, list) and all(isinstance(w, str) and 0 < len(w) <= 100 for w in rule.words) and len(rule.words) <= 10)
        and "words must be up to 10 phrases of up to 100 characters",
        rule.words and rule.kind != "match" and "words work only in match rules",
        rule.kind == "threshold" and not (rule.where and rule.within) and "a threshold rule needs where and within",
        rule.kind == "sequence" and not (rule.then and isinstance(rule.first, dict) and rule.first.get("where") and rule.first.get("within"))
        and "a sequence rule needs first.where, first.within and then",
    ]
    for where in (rule.where, rule.then, rule.first.get("where", {}) if isinstance(rule.first, dict) else {}):
        if not isinstance(where, dict) or not all(isinstance(k, str) for k in where):
            problems.append("where and then must map field names to values")
    if problems := [p for p in problems if p]:
        raise ValueError(f"{name}: " + "; ".join(problems))
    return rule


def load_rules(file: Path = RULES_FILE) -> list[Rule]:
    raw = yaml.safe_load(file.read_text(encoding="utf-8")) or []
    if not isinstance(raw, list):
        raise ValueError("The rules file must be a list of rules.")
    rules = [check_rule(r) for r in raw]
    ids = [r.id for r in rules]
    if len(set(ids)) != len(ids):
        raise ValueError("Two rules have the same id.")
    return rules


def same(value: Any, wanted: Any) -> bool:
    """Equal and of the same type, so that true never matches 1."""
    return type(value) is type(wanted) and value == wanted


# A rule written for the company's own gateway or Portal also judges the applications behind the gateway and those whose log is read: a failed
# sign-in is a failed sign-in wherever it was seen. `application`: what the gateway sees of an application. `applog`: that application's own log.
STANDS_FOR = {"application": ("application", "portal"), "applog": ("applog", "gateway", "portal")}


def fits(where: dict[str, Any], event: dict[str, Any]) -> bool:
    for name, wanted in where.items():
        value = event.get(name)
        if name == "component" and value in STANDS_FOR:
            if not set(STANDS_FOR[value]) & set(wanted if isinstance(wanted, list) else [wanted]):
                return False
            continue
        if not (any(same(value, w) for w in wanted) if isinstance(wanted, list) else same(value, wanted)):
            return False
    return True


def text(event: dict[str, Any]) -> str:
    """The event as lower-case text, for rules that look for words. Worked out once per event."""
    if "_text" not in event:
        event["_text"] = json.dumps({k: v for k, v in event.items() if k not in ("id", "_text")}).lower()
    return event["_text"]


CHOSEN = ("path", "query", "user_agent", "username", "file", "decoy")  # the fields whose content the sender of a request chose


def plain(value: str) -> str:
    """Text as its words only: URL encoding undone, lower case, and whatever is not a letter or a digit as one space."""
    for _ in range(2):  # a value can be encoded twice
        value = unquote_plus(value)
    return " " + " ".join(re.sub(r"[\W_]+", " ", value.lower()).split()) + " "


@lru_cache(maxsize=64)
def _phrases(phrases: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    return tuple((p, plain(p)) for p in phrases)


def said(phrases: list[str], event: dict[str, Any]) -> str | None:
    """The first of the phrases that the sender wrote in one field of the event, as whole words. For rules with `any_words`."""
    for name in CHOSEN:
        value = event.get(name)
        if isinstance(value, str) and value:
            written = plain(value)
            for phrase, wanted in _phrases(tuple(phrases)):
                if wanted in written:
                    return phrase
    return None


def seconds(when: str) -> float:
    moment = datetime.fromisoformat(when)
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


class Blanks(dict):
    def __missing__(self, key: str) -> str:
        return "?"


def explain(template: str, values: dict[str, Any]) -> str:
    shown = Blanks({k: (str(v)[:80] if not isinstance(v, (int, float)) else v) for k, v in values.items()})
    try:
        return template.format_map(shown)[:500]
    except (ValueError, IndexError, AttributeError, KeyError):
        return template[:500]


@dataclass
class Hit:
    """What a rule found: one alert, before it is stored."""
    rule: Rule
    key: str
    event: dict[str, Any]
    evidence: list[int]
    value: Any = None
    extra: tuple = ()  # more subjects that code worked out, such as the other addresses of one operation

    def subjects(self) -> list[str]:
        e, found = self.event, [s for s in self.extra if isinstance(s, str) and s.partition(":")[0] in ("address", "client", "user")]
        for name in SUBJECTS:
            if e.get(name):
                found.append(f"{name.split('_')[1]}:{e[name]}")
        if self.rule.link_user and e.get("username") and not str(e["username"]).startswith("("):
            found.append(f"user:{e['username']}")
        if e.get("component") == "connector":  # two tools write the same computer and person differently, and half of their alerts name no address
            found = [f for f in found if not f.startswith("user:")]
            found += [f"{kind}:{name}" for kind, name in (("host", computer(e.get("host"))), ("user", person(e.get("username")))) if name]
        # A file links an upload to what the host sensor then saw in the same place.
        if e.get("component") == "host_sensor" and e.get("file"):
            found.append(f"file:{e.get('area')}/{e['file']}")
        elif e.get("kind") == "file_uploaded" and e.get("stored"):
            found.append(f"file:{e['stored']}")
        elif e.get("kind") == "uploaded_file_requested" and e.get("file"):
            found.append(f"file:uploads/{e['file']}")
        return list(dict.fromkeys(found))

    def text(self) -> str:
        values = {**self.event, "key": self.key, "value": self.value, "within": self.rule.within or self.rule.first.get("within"),
                  "at_least": self.rule.first.get("at_least", self.rule.at_least) if self.rule.kind == "sequence" else self.rule.at_least}
        return explain(self.rule.explain, values)


class Engine:
    """The rules and their windows. Feed it events in order; it returns what they set off. Stores nothing itself."""

    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self.windows: dict[tuple[str, str], deque] = defaultdict(deque)

    def feed(self, event: dict[str, Any]) -> list[Hit]:
        hits = []
        try:
            moment = seconds(event["time"])
        except (KeyError, TypeError, ValueError):
            return hits
        for rule in self.rules:
            key = event.get(rule.key)
            if key in (None, "", "(not a valid name)"):
                continue
            key, window = str(key)[:200], self.windows[(rule.id, str(key)[:200])]
            if rule.kind == "match":
                if fits(rule.where, event) and (not rule.words or all(w.lower() in text(event) for w in rule.words)):
                    phrase = said(rule.any_words, event) if rule.any_words else None
                    if phrase or not rule.any_words:
                        hits.append(Hit(rule, key, event, [event["id"]], phrase))
            elif rule.kind == "threshold":
                if not fits(rule.where, event):
                    continue
                value = event.get(rule.distinct) if rule.distinct else event.get(rule.sum) if rule.sum else 1
                if rule.sum and (not isinstance(value, (int, float)) or isinstance(value, bool)):
                    continue
                window.append((moment, value, event["id"]))
                while window and window[0][0] < moment - rule.within:
                    window.popleft()
                measure = (len({str(v) for _, v, _ in window}) if rule.distinct else sum(v for _, v, _ in window) if rule.sum else len(window))
                if measure >= rule.at_least:
                    hits.append(Hit(rule, key, event, [i for _, _, i in window][-EVIDENCE:], measure))
            else:
                first = rule.first
                if fits(first["where"], event):
                    window.append((moment, None, event["id"]))
                while window and window[0][0] < moment - first["within"]:
                    window.popleft()
                if fits(rule.then, event) and len(window) >= first.get("at_least", 1):
                    hits.append(Hit(rule, key, event, [i for _, _, i in window][-(EVIDENCE - 1):] + [event["id"]], len(window)))
                    window.clear()
        return hits


def stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, timezone.utc).isoformat(timespec="milliseconds")


class Detector:
    """The engine on the store: reads each new event once, keeps alerts and campaigns in the same database."""

    def __init__(self, store: Store, rules: list[Rule] | None = None, every: float = 0.25):
        self.store, self.every = store, every
        self.raised = threading.Event()  # set when an alert is stored or grows, so response need not wait for its next round
        self.rules = load_rules() if rules is None else rules
        self.engine = Engine([r for r in self.rules if r.status in ("active", "shadow")])
        self.stopped, self.thread = threading.Event(), None
        self.silent: set[str] = set()
        self.quiet: set[str] = set()  # sources that are alive but stopped sending events
        self.volumes_at = 0.0
        self.back: set[str] = set()  # sensors that report, whose earlier alerts were already marked as over
        self.watching_since = time.time()  # the SOC cannot say a sensor went silent while it was not listening itself
        self.errors = 0
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS detector (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS alerts (
                    number INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, rule TEXT NOT NULL, name TEXT NOT NULL, severity TEXT NOT NULL,
                    technique TEXT, stage TEXT, key TEXT, explanation TEXT, first_time TEXT, last_time TEXT, created REAL, updated REAL,
                    hits INTEGER NOT NULL DEFAULT 1, evidence TEXT NOT NULL, subjects TEXT NOT NULL, campaign TEXT, status TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS alerts_campaign ON alerts (campaign);
                CREATE INDEX IF NOT EXISTS alerts_rule_key ON alerts (rule, key, number);
                CREATE TABLE IF NOT EXISTS campaigns (
                    number INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, first_time TEXT, last_time TEXT, created REAL, updated REAL,
                    severity TEXT, stages TEXT NOT NULL, subjects TEXT NOT NULL, alerts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS reviewed_rules (id TEXT PRIMARY KEY, rule TEXT NOT NULL, gap TEXT, detail TEXT, written TEXT, created TEXT NOT NULL,
                    status TEXT NOT NULL, decided TEXT);
                CREATE TABLE IF NOT EXISTS deployed_rules (id TEXT PRIMARY KEY, rule TEXT NOT NULL, deployed TEXT NOT NULL, reason TEXT);
            """)
            for change in ("ALTER TABLE campaigns ADD COLUMN cases TEXT NOT NULL DEFAULT '[]'",  # stores from before cases existed
                           "ALTER TABLE deployed_rules ADD COLUMN stage TEXT NOT NULL DEFAULT 'active'"):  # from before the shadow stage
                try:
                    store.db.execute(change)
                except sqlite3.OperationalError:
                    pass
            row = store.db.execute("SELECT value FROM detector WHERE name = 'last_event'").fetchone()
            deployed = [check_rule({**json.loads(r[0]), "status": r[1]}) for r in store.db.execute("SELECT rule, stage FROM deployed_rules ORDER BY deployed")]
        self.last = int(row[0]) if row else 0
        known = {r.id for r in self.rules}
        self.rules += [r for r in deployed if r.id not in known]  # rules that a person approved after agents wrote and replayed them
        self.engine = Engine([r for r in self.rules if r.status in ("active", "shadow")])
        self._warm()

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
                while self.step() and not self.stopped.is_set():
                    pass
                self.check_sensors()
                self.check_volumes()
                self.promote_due()
            except sqlite3.Error:
                self.errors += 1  # the store is busy or closing; the next round tries again from the same event
            self.stopped.wait(self.every)

    def _warm(self) -> None:
        """Refill the windows with recent events already checked, so a restart does not forget an attack under way. Raises nothing."""
        with self.store.lock:
            rows = self.store.db.execute("SELECT id, data FROM events WHERE id <= ? AND received >= ? ORDER BY id",
                                         (self.last, time.time() - WARM)).fetchall()
        for row in rows:
            self.engine.feed({**json.loads(row["data"]), "id": row["id"]})

    def step(self) -> int:
        """Check the next events. Returns how many were read."""
        with self.store.lock:
            rows = self.store.db.execute("SELECT id, data FROM events WHERE id > ? ORDER BY id LIMIT ?", (self.last, BATCH)).fetchall()
        if not rows:
            return 0
        hits = []
        for row in rows:
            hits += self.engine.feed({**json.loads(row["data"]), "id": row["id"]})
        with self.store.lock, self.store.db:
            for hit in hits:
                self._save(hit)
            self.last = rows[-1]["id"]
            self.store.db.execute("INSERT INTO detector VALUES ('last_event', ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                                  (str(self.last),))
        if hits:
            self.raised.set()
        return len(rows)

    def check_sensors(self, now: float | None = None) -> None:
        """A sensor that stops reporting is a blind spot: it may have failed, or someone may have stopped it. Nothing is raised
        until the SOC itself has listened for as long as a sensor may stay quiet: after a restart every sensor looks silent."""
        if (time.time() if now is None else now) - self.watching_since < SILENT_AFTER:
            return
        for s in self.store.sensors(now):
            if s["state"] == "silent" and s["component"] not in self.silent:
                self.silent.add(s["component"])
                self.back.discard(s["component"])
                moment = stamp(time.time() if now is None else now)
                rule = Rule(**SILENT_RULE, kind="match", key="component",
                            explain="{title} has not reported for {last_heartbeat_s} seconds. It may have failed, or been stopped.")
                hit = Hit(rule, s["component"], {**s, "time": moment}, [])
                with self.store.lock, self.store.db:
                    self._save(hit)
            elif s["state"] == "reporting" and s["component"] not in self.back and s["component"] not in self.quiet:
                self.silent.discard(s["component"])
                with self.store.lock, self.store.db:  # its alert is over: the blind spot is gone. It stays on record
                    self.store.db.execute("UPDATE alerts SET status = 'over' WHERE rule = ? AND key = ? AND status = 'new'", (SILENT_RULE["id"], s["component"]))
                self.back.add(s["component"])

    def check_volumes(self, now: float | None = None) -> list[str]:
        """A source that says it is alive but stopped sending what it always sends is as blind as a silent one: its log may be cut off.
        Judged against its own last hours, once a minute, and only once this SOC has listened for ten minutes itself. Returns the sources
        that stopped."""
        now = time.time() if now is None else now
        if now - self.volumes_at < 60 or now - self.watching_since < 600:
            return []
        self.volumes_at = now
        stopped = {n: v for n, v in self.store.volumes(now).items() if v["stopped"] and n not in self.silent}
        for name in self.quiet - set(stopped):
            self.back.discard(name)  # it sends again: check_sensors marks its alert as over
        for name in set(stopped) - self.quiet:
            rule = Rule(**SILENT_RULE, kind="match", key="component",
                        explain="{component} still reports that it is alive, but sent no event for ten minutes. It usually sends about {typical} in that time.")
            with self.store.lock, self.store.db:
                self._save(Hit(rule, name, {"component": name, "typical": stopped[name]["typical"], "time": stamp(now)}, []))
        self.quiet = set(stopped)
        return sorted(stopped)

    def unlike_customers(self, address: str, event: dict[str, Any], evidence: list[int], pages: int, accounts: int) -> None:
        """Behavior analytics found a client that never signed in doing things no customer does. Stored like any alert, so it gets a
        verdict, a campaign and, when it is rated real, the response."""
        self.raise_in_code(UNLIKE_RULE, "client_address", address, {**event, "client_address": address, "pages": pages, "accounts": accounts},
                           evidence, pages + accounts, UNLIKE_TEXT)

    def raise_in_code(self, raw: dict[str, Any], key: str, value: str, event: dict[str, Any], evidence: list[int], measure: Any, text: str,
                      extra: tuple | list = ()) -> None:
        """An alert that another part of the SOC worked out in code (IN_CODE). Stored like any alert: it gets a verdict, a campaign and,
        when it is rated real, the response. `text` is the SOC's own wording; values from events fill it in only as data."""
        rule = Rule(**raw, kind="match", key=key, explain=text)
        event = {**event, key: value, "time": event.get("time") or stamp(time.time())}
        with self.store.lock, self.store.db:
            self._save(Hit(rule, str(value)[:200], event, [i for i in evidence if isinstance(i, int)][-EVIDENCE:], measure, tuple(extra)[:30]))
        self.raised.set()

    # --- Alerts and campaigns ---

    def _save(self, hit: Hit) -> None:
        db, now, rule = self.store.db, time.time(), hit.rule
        when = hit.event["time"]
        old = db.execute("SELECT * FROM alerts WHERE rule = ? AND key = ? ORDER BY number DESC LIMIT 1", (rule.id, hit.key)).fetchone()
        if old and seconds(when) - seconds(old["last_time"]) <= REPEAT:
            evidence = (json.loads(old["evidence"]) + [i for i in hit.evidence if i not in json.loads(old["evidence"])])[-EVIDENCE:]
            db.execute("UPDATE alerts SET hits = hits + 1, last_time = ?, updated = ?, evidence = ?, explanation = ?, "
                       "status = CASE status WHEN 'over' THEN 'new' ELSE status END WHERE number = ?",
                       (max(when, old["last_time"], key=seconds), now, json.dumps(evidence), hit.text(), old["number"]))
            if old["campaign"]:
                self._grow(old["campaign"], hit, when, new_alert=False)
            return
        subjects = hit.subjects()
        number = (db.execute("SELECT COALESCE(MAX(number), 0) FROM alerts").fetchone()[0]) + 1
        shadow = rule.status == "shadow"  # seen and judged, but joins no campaign, so nothing acts on it
        campaign = self._campaign(subjects, hit, when) if subjects and not shadow else None
        db.execute("""INSERT INTO alerts (number, id, rule, name, severity, technique, stage, key, explanation, first_time, last_time, created,
                      updated, hits, evidence, subjects, campaign, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                   (number, f"AL-{number:06d}", rule.id, rule.name, rule.severity, rule.technique, rule.stage, hit.key, hit.text(), when, when,
                    now, now, json.dumps(hit.evidence), json.dumps(subjects), campaign, "shadow" if shadow else "new"))

    def _campaign(self, subjects: list[str], hit: Hit, when: str) -> str:
        """The campaign this alert belongs to. Campaigns that it shows to be one attack are joined into the oldest."""
        db, moment = self.store.db, seconds(when)
        found = [r for r in db.execute("SELECT * FROM campaigns WHERE status NOT IN ('joined', 'closed') ORDER BY number")
                 if set(json.loads(r["subjects"])) & set(subjects) and moment - seconds(r["last_time"]) <= CAMPAIGN_GAP]
        if not found:
            number = db.execute("SELECT COALESCE(MAX(number), 0) FROM campaigns").fetchone()[0] + 1
            ident = f"CMP-{number:04d}"
            db.execute("""INSERT INTO campaigns (number, id, first_time, last_time, created, updated, severity, stages, subjects, alerts, status)
                          VALUES (?, ?, ?, ?, ?, ?, ?, '[]', '[]', 0, 'open')""", (number, ident, when, when, time.time(), time.time(), hit.rule.severity))
            self._grow(ident, hit, when, new_alert=True, subjects=subjects)
            return ident
        keep = found[0]
        for other in found[1:]:
            db.execute("UPDATE alerts SET campaign = ? WHERE campaign = ?", (keep["id"], other["id"]))
            db.execute("UPDATE campaigns SET status = 'joined' WHERE id = ?", (other["id"],))
            self._merge(keep["id"], other)
        self._grow(keep["id"], hit, when, new_alert=True, subjects=subjects)
        return keep["id"]

    def _merge(self, ident: str, other: sqlite3.Row) -> None:
        row = self.store.db.execute("SELECT * FROM campaigns WHERE id = ?", (ident,)).fetchone()
        self._write(row, json.loads(other["subjects"]), json.loads(other["stages"]), other["severity"], other["first_time"],
                    other["last_time"], other["alerts"])

    def _grow(self, ident: str, hit: Hit, when: str, new_alert: bool, subjects: list[str] | None = None) -> None:
        row = self.store.db.execute("SELECT * FROM campaigns WHERE id = ?", (ident,)).fetchone()
        self._write(row, subjects or [], [hit.rule.stage], hit.rule.severity, when, when, 1 if new_alert else 0)

    def _write(self, row: sqlite3.Row, subjects: list[str], stages: list[str], severity: str, first: str, last: str, alerts: int) -> None:
        known = json.loads(row["subjects"])
        known += [s for s in subjects if s not in known]
        stages = [s for s in STAGES if s in set(json.loads(row["stages"])) | set(stages)]
        worst = max(row["severity"], severity, key=SEVERITIES.index)
        self.store.db.execute("""UPDATE campaigns SET subjects = ?, stages = ?, severity = ?, first_time = ?, last_time = ?, alerts = alerts + ?,
                                 updated = ? WHERE id = ?""",
                              (json.dumps(known[:50]), json.dumps(stages), worst, min(row["first_time"], first, key=seconds),
                               max(row["last_time"], last, key=seconds), alerts, time.time(), row["id"]))

    # --- Reading ---

    def alerts(self, campaign: str = "", after: int = 0, size: int = 200, oldest_first: bool = False) -> list[dict[str, Any]]:
        where, args = ["number > ?"], [after]
        if campaign:
            where.append("campaign = ?")
            args.append(campaign)
        order = "ASC" if oldest_first else "DESC"
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(f"SELECT * FROM alerts WHERE {' AND '.join(where)} ORDER BY number {order} LIMIT ?",
                                                           [*args, size])]
        for r in rows:
            r["evidence"], r["subjects"] = json.loads(r["evidence"]), json.loads(r["subjects"])
        return rows

    def campaigns(self) -> list[dict[str, Any]]:
        return self._campaigns("status != 'joined'")

    def _campaigns(self, where: str, *args: Any) -> list[dict[str, Any]]:
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(f"SELECT * FROM campaigns WHERE {where} ORDER BY number DESC LIMIT 100", args)]
        for r in rows:
            r["stages"], r["subjects"] = json.loads(r["stages"]), json.loads(r["subjects"])
            r["stage_labels"] = [STAGES[s] for s in r["stages"]]
            r["furthest"] = STAGES[r["stages"][-1]] if r["stages"] else ""
            r["cases"] = json.loads(r.get("cases") or "[]")
        return rows

    def evidence(self, ids: list[int]) -> list[dict[str, Any]]:
        ids = [i for i in ids if isinstance(i, int)][:EVIDENCE]
        if not ids:
            return []
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id", ids)]
        for r in rows:
            r["data"] = json.loads(r["data"])
        return rows

    def overview(self) -> dict[str, Any]:
        with self.store.lock:
            counts = {r["rule"]: (r["alerts"], r["hits"]) for r in self.store.db.execute(
                "SELECT rule, COUNT(*) AS alerts, SUM(hits) AS hits FROM alerts GROUP BY rule")}
            pending = self.store.db.execute("SELECT COUNT(*) FROM events WHERE id > ?", (self.last,)).fetchone()[0]
            wazuh = self.store.db.execute("SELECT 1 FROM events WHERE component = 'wazuh' LIMIT 1").fetchone() is not None
        rules = [{"id": r.id, "name": r.name, "kind": r.kind, "severity": r.severity, "technique": r.technique, "stage": r.stage,
                  "stage_label": STAGES[r.stage], "status": r.status, "alerts": counts.get(r.id, (0, 0))[0], "hits": counts.get(r.id, (0, 0))[1],
                  "needs": "wazuh" if r.where.get("component") == "wazuh" and not wazuh else "",
                  "in_code": any(raw["id"] == r.id for raw in IN_CODE)}
                 for r in [*self.rules, *(Rule(**raw, kind="match", key="component", explain="") for raw in IN_CODE)]]
        return {"rules": rules, "campaigns": self.campaigns(), "checked_up_to": self.last, "waiting": pending, "errors": self.errors,
                "stages": STAGES, "running": bool(self.thread and self.thread.is_alive()), "deployed": self.shadow_rules(), "reviewed": self.reviewed(),
                "shadow_minutes": SHADOW_SECONDS // 60}

    def deploy(self, rule: Rule, reason: str, shadow: bool = True) -> None:
        """Turn on a draft rule, from the next event on. Only after a person said yes; the caller checks that.

        It runs in shadow first, for SHADOW_SECONDS: its alerts are stored and judged, but join no campaign, so nothing acts on them. Then
        promote_due makes it active by itself, unless the Verifier rated one of its shadow alerts a false alarm: then it stays in shadow
        and a person decides. The person's yes covers both stages; the shadow only proves the rule on live traffic first."""
        if any(r.id == rule.id for r in self.rules):
            raise ValueError(f"A rule {rule.id} already exists.")
        stage = "shadow" if shadow else "active"
        live = check_rule({**{k: getattr(rule, k) for k in Rule.__dataclass_fields__}, "status": stage})
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO deployed_rules (id, rule, deployed, reason, stage) VALUES (?, ?, ?, ?, ?)",
                                  (live.id, json.dumps({k: getattr(live, k) for k in Rule.__dataclass_fields__}), stamp(time.time()), reason[:300], stage))
        self.rules.append(live)
        self.engine.rules.append(live)

    def keep_reviewed(self, rule: Rule, gap: str, detail: str, written: str) -> None:
        """A rule that passed its review and waits for a person. Kept in the database, so a restart loses neither the rule nor the review."""
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT OR REPLACE INTO reviewed_rules VALUES (?, ?, ?, ?, ?, ?, 'waiting', NULL)",
                                  (rule.id, json.dumps({k: getattr(rule, k) for k in Rule.__dataclass_fields__}), gap, detail[:600], written[:200], stamp(time.time())))

    def reviewed(self, ident: str = "") -> Any:
        """One reviewed rule, or every one that still waits for a person."""
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute("SELECT * FROM reviewed_rules WHERE id = ?" if ident else
                                                           "SELECT * FROM reviewed_rules WHERE status = 'waiting' ORDER BY created", (ident,) if ident else ())]
        for r in rows:
            r["rule"] = json.loads(r["rule"])
        return (rows[0] if rows else None) if ident else rows

    def decide_reviewed(self, ident: str, status: str) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE reviewed_rules SET status = ?, decided = ? WHERE id = ? AND status = 'waiting'", (status, stamp(time.time()), ident))

    def promote_due(self, now: float | None = None) -> list[str]:
        """Shadow rules whose time is up become active, if none of their shadow alerts was rated a false alarm. Returns those promoted."""
        now = time.time() if now is None else now
        with self.store.lock:
            due = [dict(r) for r in self.store.db.execute("SELECT id, deployed FROM deployed_rules WHERE stage = 'shadow'")]
        promoted = []
        for d in due:
            if now - seconds(d["deployed"]) < SHADOW_SECONDS:
                continue
            with self.store.lock:
                try:
                    noisy = self.store.db.execute("""SELECT COUNT(*) FROM alerts a JOIN verdicts v ON v.alert = a.id
                                                     WHERE a.rule = ? AND a.status = 'shadow' AND v.verdict = 'false_alarm'""", (d["id"],)).fetchone()[0]
                except sqlite3.OperationalError:  # no Verifier in this SOC: nothing has been rated
                    noisy = 0
            if noisy:
                continue  # a person looks at it on the Detection page; it keeps running in shadow meanwhile
            rule = next((r for r in self.rules if r.id == d["id"]), None)
            if rule is None:
                continue
            rule.status = "active"
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE deployed_rules SET stage = 'active' WHERE id = ?", (d["id"],))
            promoted.append(d["id"])
        return promoted

    def shadow_rules(self) -> list[dict[str, Any]]:
        with self.store.lock:
            found = [dict(r) for r in self.store.db.execute("SELECT id, deployed, stage, reason FROM deployed_rules ORDER BY deployed DESC LIMIT 50")]
            for d in found:
                d["shadow_alerts"] = self.store.db.execute("SELECT COUNT(*) FROM alerts WHERE rule = ? AND status = 'shadow'", (d["id"],)).fetchone()[0]
        for d in found:
            d["active_from"] = stamp(seconds(d["deployed"]) + SHADOW_SECONDS) if d["stage"] == "shadow" else None
        return found

    def campaign(self, ident: str) -> dict[str, Any] | None:
        """One campaign, however old: the list of campaigns holds only the newest."""
        return next(iter(self._campaigns("id = ? AND status != 'joined'", ident)), None)

    def senders(self) -> set[str]:
        """Every address in any campaign."""
        with self.store.lock:
            rows = self.store.db.execute("SELECT subjects FROM campaigns WHERE status != 'joined'").fetchall()
        return {s.split(":", 1)[1] for r in rows for s in json.loads(r["subjects"]) if s.startswith("address:")}

    def set_campaign(self, ident: str, status: str | None = None, case: str | None = None) -> None:
        """A case's outcome on its campaign. A closed campaign takes no more alerts: a return is a new campaign."""
        with self.store.lock, self.store.db:
            row = self.store.db.execute("SELECT cases FROM campaigns WHERE id = ?", (ident,)).fetchone()
            if row is None:
                return
            cases = json.loads(row["cases"])
            if case and case not in cases:
                cases.append(case)
            self.store.db.execute("UPDATE campaigns SET status = COALESCE(?, status), cases = ?, updated = ? WHERE id = ?",
                                  (status, json.dumps(cases), time.time(), ident))

    def replay(self, rule_id: str | Rule, limit: int = 200_000) -> dict[str, Any]:
        """What one rule, active, draft or not yet saved, would have raised on the stored events. Changes nothing."""
        rule = rule_id if isinstance(rule_id, Rule) else next((r for r in self.rules if r.id == rule_id), None)
        if rule is None:
            raise KeyError(rule_id)
        engine, hits, read, after = Engine([rule]), [], 0, 0
        while read < limit:
            with self.store.lock:
                rows = self.store.db.execute("SELECT id, data FROM events WHERE id > ? ORDER BY id LIMIT 2000", (after,)).fetchall()
            if not rows:
                break
            for row in rows:
                hits += engine.feed({**json.loads(row["data"]), "id": row["id"]})
            read, after = read + len(rows), rows[-1]["id"]
        keys = defaultdict(int)
        for h in hits:
            keys[h.key] += 1
        return {"rule": rule.id, "events_read": read, "hits": len(hits), "keys": dict(sorted(keys.items(), key=lambda k: -k[1])[:50]),
                "examples": [{"key": h.key, "time": h.event["time"], "explanation": h.text()} for h in hits[:10]]}
