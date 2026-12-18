"""The connectors: this SOC working to and fro with the security tools a company already has.

A person chooses a tool on the Settings page (soc_app/connectors.py is the catalog), connects it through its own API or through an MCP
server, tests it, says which exchanges it takes part in, and turns it on. From then on, in code and without any AI:

- in: the tool's alerts (pulled, or pushed to /hook/<connector> with that connector's own token) become events and the alert DET-127,
  judged by the Verifier like any other. An outside alert alone is never rated real, so it alone blocks nobody. Marks of attack tools
  go into the indicator feed. What a ticket's state became is shown, and is never taken as a person's word.
- out: alerts the Verifier rated real, one message and one case for each such campaign (a note for what the SOC did, closed with the
  campaign), the campaign's indicators, and the verdict on an alert the tool itself had sent.
- an action in the outside tool (block an address at the edge, isolate a host, suspend a user, end sessions) always waits for a
  person's yes on the Response page, whatever the response plan says, and is taken back there.

Settings with their secrets are kept in local/connectors.json only. The API says whether a secret is set, never what it is.
"""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from soc_factory.tools import Refused

from . import audit, state
from .connectors import CATALOG, McpServer
from .detection import EXPOSED_RULE, OUTSIDE_RULE, STAGES
from .response import ControlError, Responder
from .telemetry import Store
from .wazuh import STAGE
from .wire import HOST, MARK, STOPPED, USER, Adapter, ConnectorError, items_of, loose, text

FILE = Path(__file__).resolve().parent.parent / "local" / "connectors.json"
EVERY = 30             # seconds between two rounds of the same exchange
SLOW = {"indicators_in": 3600, "usage_in": 3600, "exposure_in": 86400}
STATE_EVERY = 300      # seconds between asking for the state of the open cases
LONGEST_WAIT = 1800    # seconds between tries of an exchange that keeps failing
OVERLAP = 120          # seconds pulled again each time: an alert can be indexed late. What was seen is not raised twice
MAX_CONNECTORS = 30
MAX_IN, WINDOW = 500, 600      # outside alerts taken from one connector in ten minutes
MAX_OUT = 20                   # alerts, cases or notes sent in one round
MAX_MESSAGES = 30              # messages to one pager or channel in an hour
MAX_WAITING = 20               # outside actions waiting for a person at a time
MAX_PUSH = 200                 # alerts in one push
EXCHANGES = {
    "alerts_in": "Take its alerts", "push_in": "Let it push alerts to this SOC", "indicators_in": "Take its indicators",
    "exposure_in": "Take what the internet sees", "usage_in": "Take the AI provider's own count", "alerts_out": "Send alerts rated real",
    "message_out": "Send a message for each real campaign", "case_out": "Keep a case for each real campaign",
    "indicators_out": "Send indicators of real campaigns", "verdict_out": "Send back the verdict on its alerts", "actions": "Ask a person for actions in it"}
ACTIONS = {"block_address": "Block an address", "isolate_host": "Isolate a host", "suspend_user": "Suspend a user", "end_sessions": "End a user's sessions"}
PLACES = ("url", "hec_url", "host", "hook", "tenant")  # settings that say where a secret goes
SAID = {"real": "a real attack", "false_alarm": "a false alarm"}
ACTOR = "soc connectors"
OUTSIDE_TEXT = "{tool} reports about {subject}: {outside_title}. Its severity there: {outside_severity}. An outside alert alone blocks nobody."


class Connectors:
    def __init__(self, store: Store, detector: Any, responder: Responder, verifier: Any = None, feed: Any = None, guard: Any = None,
                 file: Path = FILE, every: float = EVERY):
        self.store, self.detector, self.responder, self.verifier, self.feed, self.guard = store, detector, responder, verifier, feed, guard
        self.file, self.every = file, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.lock = threading.RLock()                 # the settings
        self.working: dict[str, threading.Lock] = {}  # one round at a time for each connector
        self.adapters: dict[str, tuple[str, Adapter]] = {}
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS connector_refs (
                    connector TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, local TEXT, outside TEXT, status TEXT, mark INTEGER NOT NULL DEFAULT 0,
                    at REAL NOT NULL, PRIMARY KEY (connector, kind, key));
                CREATE INDEX IF NOT EXISTS connector_refs_at ON connector_refs (connector, kind, at);
                CREATE TABLE IF NOT EXISTS connector_log (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, connector TEXT NOT NULL, what TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL);
            """)
            audit.prepare(store.db)
        self.saved: dict[str, dict[str, Any]] = self._read()
        self.tactics: Any = None  # soc_app/tactics.py: how far an attack that tools report has moved on
        responder.outside = self

    # --- The settings file ---

    def _read(self) -> dict[str, dict[str, Any]]:
        try:
            raw = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            self.errors += 1
            return {}
        return {k: v for k, v in raw.items() if isinstance(v, dict) and v.get("tool") in CATALOG} if isinstance(raw, dict) else {}

    def _write(self) -> None:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        new = self.file.with_suffix(".new")
        new.write_text(json.dumps(self.saved, indent=1), encoding="utf-8")
        try:
            os.chmod(new, 0o600)
        except OSError:
            pass
        os.replace(new, self.file)

    def _one(self, ident: Any) -> dict[str, Any]:
        with self.lock:
            found = self.saved.get(ident) if isinstance(ident, str) else None
        if found is None:
            raise Refused("There is no such connector.")
        return found

    @staticmethod
    def _class(c: dict[str, Any]) -> type[Adapter]:
        return McpServer if c["how"] == "mcp" else CATALOG[c["tool"]]

    def adapter(self, ident: str) -> Adapter:
        """The connector's adapter, kept until its settings change: it holds a short-lived token or a session."""
        c = self._one(ident)
        mark = hashlib.sha256(json.dumps([c["settings"], c["how"], c.get("steps")], sort_keys=True).encode()).hexdigest()
        with self.lock:
            kept = self.adapters.get(ident)
            if kept is None or kept[0] != mark:
                made = McpServer(c["settings"], steps=c.get("steps")) if c["how"] == "mcp" else CATALOG[c["tool"]](c["settings"])
                kept = self.adapters[ident] = (mark, made)
        return kept[1]

    @staticmethod
    def _offers(tool: str) -> tuple[str, ...]:
        return (*CATALOG[tool].can, "push_in")

    # --- What a person does on the Settings page ---

    def save(self, body: dict[str, Any], by: str = "person") -> dict[str, Any]:
        tool, how, ident = body.get("tool"), body.get("how", "api"), body.get("id")
        if not isinstance(tool, str) or tool not in CATALOG or how not in ("api", "mcp"):
            raise Refused("Choose a tool from the list, and how it is connected: api or mcp.")
        if tool == "mcp":
            how = "mcp"
        fields = (McpServer if how == "mcp" else CATALOG[tool]).fields
        given, wanted = body.get("settings"), body.get("exchanges", [])
        if not isinstance(given, dict) or not isinstance(wanted, list) or not set(map(str, wanted)) <= set(self._offers(tool)):
            raise Refused("The settings or the exchanges are not valid for this tool.")
        with self.lock:
            old = self.saved.get(ident) if isinstance(ident, str) else None
            if ident and old is None or old and old["tool"] != tool:
                raise Refused("There is no such connector.")
            if old is None and len(self.saved) >= MAX_CONNECTORS:
                raise Refused(f"At most {MAX_CONNECTORS} connectors.")
            before = old["settings"] if old and old["how"] == how else {}
            settings = self._settings(fields, given, before)
            levels = {}
            for name, default in (("least_in", "medium"), ("least_out", "high" if "message_out" in wanted else "medium")):
                levels[name] = body.get(name) or (old or {}).get(name) or default
                if levels[name] not in state.SEVERITIES:
                    raise Refused("The lowest severity is low, medium, high or critical.")
            steps = self._steps(body.get("steps", (old or {}).get("steps") or {})) if how == "mcp" else {}
            tested = bool(old and old.get("tested") and before == settings)
            new = {"tool": tool, "how": how, "name": text(body.get("name"), 60) or (old or {}).get("name") or CATALOG[tool].title, "settings": settings,
                   "exchanges": [e for e in EXCHANGES if e in wanted], "steps": steps, **levels,
                   "on": bool(old and old["on"] and tested),  # other settings are another connection: it is tested again first
                   "since": (old or {}).get("since", 0), "created": (old or {}).get("created") or state.stamp(), "tested": tested, "hook": (old or {}).get("hook", "")}
            shown = {}
            if "push_in" in new["exchanges"] and (not new["hook"] or body.get("new_hook") is True):
                word = secrets.token_urlsafe(24)
                new["hook"] = hashlib.sha256(word.encode()).hexdigest()
                shown["hook_token"] = word  # this once: only its fingerprint is kept
            if old is None:
                number = 1
                while f"{tool}-{number}" in self.saved:
                    number += 1
                ident = f"{tool}-{number}"
            self.saved[ident] = new
            self._write()
        self._audit(by, "connector_saved", ident, {"tool": tool, "how": how, "exchanges": new["exchanges"], "on": new["on"]})
        return {"id": ident, "on": new["on"], **shown}

    def _settings(self, fields: tuple[Any, ...], given: dict[str, Any], before: dict[str, str]) -> dict[str, str]:
        """The settings to keep. A secret left empty keeps the one already saved, unless the connector now points somewhere else."""
        settings = {}
        for f in fields:
            value = given.get(f.name, "")
            if not isinstance(value, str) or len(value) > (20_000 if f.name == "ca" else 2000):
                raise Refused(f"{f.label}: not a valid value.")
            value = value.strip()
            if f.choices and value and value not in f.choices:
                raise Refused(f"{f.label}: choose one of the list.")
            settings[f.name] = value or (before.get(f.name, "") if f.secret else f.default)
        moved = [p for p in PLACES if p in before and self._place(before[p]) != self._place(settings.get(p, ""))]
        kept = [f.label for f in fields if f.secret and f.name not in PLACES and before.get(f.name) and not str(given.get(f.name, "")).strip()]
        if moved and kept:  # a saved secret never follows the connector to another place by itself
            raise Refused(f"The address changed, so enter this again: {', '.join(kept)}.")
        if missing := [f.label for f in fields if f.required and not settings[f.name]]:
            raise Refused(f"Still missing: {', '.join(missing)}.")
        for f in fields:
            if f.name in ("url", "hec_url", "hook") and settings[f.name]:
                try:
                    place = urlsplit(settings[f.name])
                    good = place.scheme in ("https", "http") and place.hostname and not place.username and not place.password
                except ValueError:
                    good = False
                if not good:
                    raise Refused(f"{f.label}: it begins with https:// and holds no user name or password.")
        return settings

    @staticmethod
    def _place(value: str) -> str:
        if "://" not in value:
            return value.lower()
        parts = urlsplit(value)
        return f"{parts.scheme}://{parts.netloc}".lower()

    @staticmethod
    def _steps(raw: Any) -> dict[str, Any]:
        """Which tool of the MCP server does which step, and with what arguments."""
        if not isinstance(raw, dict) or len(json.dumps(raw)) > 20_000:
            raise Refused("The choice of MCP tools is not valid.")
        steps = {}
        for step, chosen in raw.items():
            if not chosen:
                continue
            if step not in McpServer.STEPS or not isinstance(chosen, dict) or not isinstance(chosen.get("tool"), str) or not 0 < len(chosen["tool"]) <= 120 \
                    or not isinstance(chosen.get("arguments", {}), dict) or not isinstance(chosen.get("fields", {}), dict):
                raise Refused(f"{str(step)[:40]}: choose a tool, and its arguments as a JSON object.")
            steps[step] = {"tool": chosen["tool"], "arguments": chosen.get("arguments", {}), "list": text(chosen.get("list"), 120),
                           "fields": {str(k): text(v, 120) for k, v in chosen.get("fields", {}).items()}}
        return steps

    def test(self, ident: str, by: str = "person") -> dict[str, Any]:
        c, adapter = self._one(ident), self.adapter(ident)
        try:
            said, good = adapter.test(), True
        except (ConnectorError, Refused) as e:
            said, good = str(e), False
        except Exception as e:  # noqa: BLE001  an answer in a form the adapter does not know
            said, good = f"The tool answered in a form that was not expected ({type(e).__name__}).", False
        with self.lock:
            if self.saved.get(ident) is c:
                c["tested"], c["on"] = good, c["on"] and good
                self._write()
        self._log(ident, "test", "done" if good else "failed", said)
        self._audit(by, "connector_tested", ident, {"passed": good})
        return {"ok": good, "text": said, "tools": getattr(adapter, "seen", []) if good else []}

    def switch(self, ident: str, on: bool, by: str = "person") -> dict[str, Any]:
        c = self._one(ident)
        with self.lock:
            if on and not c.get("tested"):
                raise Refused("Test it first: it is turned on only once a test has passed.")
            if on and not c["exchanges"]:
                raise Refused("Choose at least one exchange first.")
            if on and not c["on"]:  # it begins with what happens from now on
                c["since"] = time.time()
                state.put(self.store, f"connector:{ident}", {})
            c["on"] = on
            self._write()
        self._log(ident, "switch", "done", "Turned on." if on else "Turned off.")
        self._audit(by, "connector_on" if on else "connector_off", ident, {"exchanges": c["exchanges"]})
        return {"on": on}

    def remove(self, ident: str, by: str = "person") -> dict[str, Any]:
        self._one(ident)
        with self.lock:
            del self.saved[ident]
            self.adapters.pop(ident, None)
            self._write()
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM soc_state WHERE name = ?", (f"connector:{ident}",))
            self.store.db.execute("DELETE FROM connector_refs WHERE connector = ?", (ident,))
        self._audit(by, "connector_removed", ident, {})
        return {"ok": True}

    # --- Running ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        while not self.stopped.wait(2):
            with self.lock:
                on = [i for i, c in self.saved.items() if c["on"]]
            for ident in on:  # each in its own thread: a tool that does not answer holds up no other
                if not self.working.setdefault(ident, threading.Lock()).locked():
                    threading.Thread(target=self._quietly, args=(ident,), daemon=True).start()

    def _quietly(self, ident: str) -> None:
        try:
            self.sync(ident)
        except Refused:
            pass  # turned off or removed meanwhile
        except Exception:  # noqa: BLE001  the next round tries again
            self.errors += 1

    def sync(self, ident: str, now: float | None = None, force: bool = False) -> dict[str, Any]:
        """One round of every exchange that is due. Each stands alone: one that fails waits longer, the others go on."""
        with self.working.setdefault(ident, threading.Lock()):
            c = self._one(ident)
            if not c["on"]:
                raise Refused("This connector is off.")
            now, done = time.time() if now is None else now, {}
            kept = state.get(self.store, f"connector:{ident}", {})
            adapter, changed = self.adapter(ident), False
            for what in c["exchanges"]:
                if what == "push_in" or self.stopped.is_set():
                    continue
                mine = kept.setdefault(what, {"next": 0, "fails": 0, "count": 0, "error": ""})
                if not force and now < mine["next"]:
                    continue
                changed = True
                try:
                    count = getattr(self, f"_{what}")(ident, c, adapter, mine, now)
                    if mine["fails"]:
                        self._log(ident, what, "done", "Works again.")
                    mine.update(next=now + SLOW.get(what, self.every), fails=0, error="", last=state.stamp(now), count=mine["count"] + count)
                    done[what] = count
                except (ConnectorError, Refused) as e:
                    done[what] = self._failed(ident, what, mine, str(e), now)
                except Exception as e:  # noqa: BLE001  an answer in a form the adapter does not know
                    done[what] = self._failed(ident, what, mine, f"The tool answered in a form that was not expected ({type(e).__name__}).", now)
            if changed and self.saved.get(ident) is c:
                state.put(self.store, f"connector:{ident}", kept)
        return done

    def _failed(self, ident: str, what: str, mine: dict[str, Any], why: str, now: float) -> str:
        mine["fails"] += 1
        mine["next"] = now + min(LONGEST_WAIT, self.every * 2 ** min(mine["fails"], 10))
        if why[:300] != mine["error"]:  # the same failure again is not news
            self._log(ident, what, "failed", why)
        mine["error"] = why[:300]
        return mine["error"]

    # --- In ---

    def _alerts_in(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        since = max(c["since"], mine.get("at", 0) - (0 if mine.get("full") else OVERLAP))
        found = adapter.pull(state.stamp(since))
        taken = self.take(ident, c, found)
        mine["full"] = len(found) >= 50  # a full page: go on from its end instead of reading the same one again
        mine["at"] = max([mine.get("at", 0) or c["since"], *(state.seconds(a["time"]) for a in found)])
        return taken

    def take(self, ident: str, c: dict[str, Any], alerts: list[dict[str, str]]) -> int:
        """Outside alerts become events and DET-127. Returns how many were new."""
        with self.store.lock:
            recent = self.store.db.execute("SELECT COUNT(*) FROM connector_refs WHERE connector = ? AND kind = 'alert_in' AND at >= ?",
                                           (ident, time.time() - WINDOW)).fetchone()[0]
        tool, new, dropped = c["name"], 0, 0
        here: set[str] = set()  # ids in this delivery: a pull repeats what is known already, which is not the tool's fault
        for a in alerts:
            if MARK in a["title"] or not (a["title"] or a["id"]):
                continue  # this SOC's own alert, come back from the tool it was sent to
            if state.SEVERITIES.index(a["severity"]) < state.SEVERITIES.index(c["least_in"]):
                continue
            # An alert without an id of its own is known by what it says, not by when it was read.
            outside_id = a["id"] or hashlib.sha256(json.dumps({k: v for k, v in a.items() if k != "time"}, sort_keys=True).encode()).hexdigest()[:32]
            uid = f"cx-{ident}-{hashlib.sha256(outside_id.encode()).hexdigest()[:32]}"
            if state.rows(self.store, "SELECT 1 FROM connector_refs WHERE connector = ? AND kind = 'alert_in' AND key = ?", ident, outside_id):
                if outside_id in here and self.store.intake is not None:
                    self.store.intake.translated(tool, 0, 0, 1)
                continue
            here.add(outside_id)
            if recent + new >= MAX_IN:
                dropped += 1
                continue
            about = a["address"] or a["user"] or a["host"] or "no address, user or host"
            named = a["tactic"].replace(" ", "_")
            stage = STAGE.get(a["tactic"], "") or (named if named in STAGES else "")  # empty when the tool names none: not known is not "looking around"
            event = {"uid": uid, "time": a["time"], "component": "connector", "kind": "siem_alert", "client_address": a["address"], "username": a["user"],
                     "connector": ident, "tool": tool, "outside_id": outside_id, "outside_title": a["title"], "outside_severity": a["severity"], "host": a["host"],
                     "technique": a["technique"], "stage": stage, "tactic": a["tactic"], **{k: a[k] for k in ("hash", "program", "command", "device", "handled") if a.get(k)}}
            if self.store.intake is not None:
                self.store.intake.translated(tool, 1, int("time_as_sent" in a), 0)
            self.store.add([event])
            found = state.rows(self.store, "SELECT id FROM events WHERE uid = ?", uid)
            key = f"{tool}, {a['severity']}: {about}"[:200]
            self.detector.raise_in_code({**OUTSIDE_RULE, "severity": a["severity"], "stage": stage, "technique": a["technique"]}, "what", key,
                                        {**event, "subject": about}, [r["id"] for r in found], 1, OUTSIDE_TEXT)
            raised = state.rows(self.store, "SELECT id FROM alerts WHERE rule = ? AND key = ? ORDER BY number DESC LIMIT 1", OUTSIDE_RULE["id"], key)
            self._ref(ident, "alert_in", outside_id, raised[0]["id"] if raised else "", outside_id, "")
            new += 1
        if new or dropped:
            self._log(ident, "alerts_in", "limited" if dropped else "done",
                      f"{new} alert(s) taken." + (f" {dropped} more were left out: at most {MAX_IN} in {WINDOW // 60} minutes." if dropped else ""))
        return new

    def push(self, ident: str, word: str, body: Any) -> tuple[int, dict[str, Any]]:
        """Alerts a tool sends by itself, to the collector's /hook/<connector>. The token is that connector's own."""
        with self.lock:
            c = self.saved.get(ident)
        known = c["hook"] if c and c["on"] and "push_in" in c["exchanges"] else ""
        if not hmac.compare_digest(hashlib.sha256(word.encode()).hexdigest(), known or "-" * 64):
            return 401, {"error": "Not authorized."}
        names = ((c.get("steps") or {}).get("alerts_in") or {}).get("fields")
        items = body if isinstance(body, list) else items_of(body) or ([body] if isinstance(body, dict) else [])
        items = [i for i in items if isinstance(i, dict)]
        if not items or len(items) > MAX_PUSH:
            return 400, {"error": f"Send one alert as a JSON object, or a list of at most {MAX_PUSH}."}
        return 200, {"taken": self.take(ident, c, [loose(i, names) for i in items])}

    def _indicators_in(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        if self.feed is None:
            return 0
        done = self.feed.add_many(adapter.marks(state.stamp(mine.get("at") or now - 30 * 86400)), c["name"])
        mine["at"] = now - SLOW["indicators_in"]
        if done["added"]:
            self._log(ident, "indicators_in", "done", f"{done['added']} new mark(s) in the feed, {done['known']} known, {done['skipped']} not usable.")
        return done["added"]

    def _exposure_in(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        found = adapter.exposed()
        for place in found:
            for port in place["unexpected"]:
                self.detector.raise_in_code(EXPOSED_RULE, "service", f"{place['address']}:{port}", {"component": "connector", "tool": c["name"]}, [], 1,
                                            "{tool} sees {service} open from the internet, and it is not one of the ports meant to be open.")
        count = sum(len(p["unexpected"]) for p in found)
        self._log(ident, "exposure_in", "done", f"{len(found)} of your addresses are known to it, {count} unexpected open port(s).")
        return count

    def _usage_in(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        """Only whole hours that ended an hour ago (the report runs behind), and only hours this connector was on for."""
        since = max(mine.get("at", 0), c["since"])
        found = adapter.usage(state.stamp(since // 3600 * 3600))
        done = [b for b in found if isinstance(b["end"], str) and state.seconds(b["end"]) <= now - 3600 and state.seconds(b["start"]) >= since]
        if done and self.guard is not None:
            self.guard.outside_use(done)
            mine["at"] = max(state.seconds(b["end"]) for b in done)
        return len(done)

    # --- Out ---

    def _least(self, c: dict[str, Any]) -> tuple[str, ...]:
        return state.SEVERITIES[state.SEVERITIES.index(c["least_out"]):]

    def _alerts_out(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        levels = self._least(c)
        found = state.rows(self.store, f"""SELECT a.*, v.verdict, v.confidence FROM alerts a JOIN verdicts v ON v.alert = a.id
            WHERE v.verdict = 'real' AND a.status != 'shadow' AND a.created >= ? AND a.severity IN ({','.join('?' * len(levels))})
              AND NOT EXISTS (SELECT 1 FROM connector_refs r WHERE r.connector = ? AND (r.kind = 'alert_out' AND r.key = a.id OR r.kind = 'alert_in' AND r.local = a.id))
            ORDER BY a.number LIMIT {MAX_OUT}""", c["since"], *levels, ident)
        for a in found:
            subjects = json.loads(a["subjects"])
            outside = adapter.send_alert({
                "id": a["id"], "title": f"{MARK} {a['id']} {a['name']}", "rule": a["rule"], "name": a["name"], "severity": a["severity"], "stage": a["stage"],
                "technique": a["technique"], "campaign": a["campaign"] or "", "time": a["first_time"], "address": (state.addresses(subjects) or [""])[0],
                "user": (state.users(subjects) or [""])[0], "verdict": a["verdict"], "confidence": a["confidence"], "explanation": a["explanation"]})
            self._ref(ident, "alert_out", a["id"], a["id"], outside, "sent")
        if found:
            self._log(ident, "alerts_out", "done", f"{len(found)} alert(s) sent.")
        return len(found)

    def _campaigns(self, c: dict[str, Any]) -> list[dict[str, Any]]:
        """Campaigns with an alert rated real, begun since the connector was turned on."""
        levels = self._least(c)
        found = state.rows(self.store, f"""SELECT * FROM campaigns c WHERE c.created >= ? AND c.status != 'joined' AND c.severity IN ({','.join('?' * len(levels))})
            AND EXISTS (SELECT 1 FROM alerts a JOIN verdicts v ON v.alert = a.id WHERE a.campaign = c.id AND v.verdict = 'real')
            ORDER BY c.number DESC LIMIT 200""", c["since"], *levels)
        for f in found:
            f["stages"], f["subjects"] = json.loads(f["stages"]), json.loads(f["subjects"])
        return found[::-1]

    def _refs(self, ident: str, kind: str) -> dict[str, dict[str, Any]]:
        return {r["key"]: r for r in state.rows(self.store, "SELECT * FROM connector_refs WHERE connector = ? AND kind = ?", ident, kind)}

    def _over(self, campaign: str) -> str:
        """Whether a campaign is closed, or joined into an older one; empty while it goes on."""
        found = state.rows(self.store, "SELECT status FROM campaigns WHERE id = ?", campaign)
        return found[0]["status"] if found and found[0]["status"] in ("joined", "closed") else ""

    def _message_out(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        """One message for each campaign and one when it closes: its id, severity, stage and counts, and nothing an attacker wrote."""
        known, count = self._refs(ident, "message"), 0
        room = min(5, MAX_MESSAGES - sum(r["at"] >= now - 3600 for r in known.values()))
        for campaign in self._campaigns(c):
            if campaign["id"] in known or campaign["status"] == "closed" or count >= room:
                continue
            number = lambda sql: state.rows(self.store, sql, campaign["id"])[0]["n"]  # noqa: E731,B023
            actions = number("SELECT COUNT(*) AS n FROM actions WHERE campaign = ? AND outcome = 'done'")
            waiting = number("SELECT COUNT(*) AS n FROM requests WHERE campaign = ? AND status = 'waiting'")
            stage = STAGES[campaign["stages"][-1]] if campaign["stages"] else "not clear"
            adapter.message({"campaign": campaign["id"], "severity": campaign["severity"], "text":
                             f"{MARK} {campaign['id']}: an attack of {campaign['severity']} severity. Furthest stage: {stage}. {campaign['alerts']} alert(s), "
                             f"{actions} action(s) taken, {waiting} waiting for a person."})
            self._ref(ident, "message", campaign["id"], campaign["id"], "", "open")
            count += 1
        for key, r in known.items():
            if r["status"] == "open" and (over := self._over(key)):
                adapter.message_end({"campaign": key, "severity": "low", "text": f"{MARK} {key} is closed." if over == "closed"
                                     else f"{MARK} {key} turned out to be part of an older campaign."})
                self._ref(ident, "message", key, key, "", "closed")
                count += 1
        if count:
            self._log(ident, "message_out", "done", f"{count} message(s) sent.")
        return count

    def _case_out(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        known, count = self._refs(ident, "case"), 0
        for campaign in self._campaigns(c):
            if campaign["id"] in known or campaign["status"] == "closed" or count >= MAX_OUT:
                continue
            outside = adapter.open(self._case(campaign))
            self._ref(ident, "case", campaign["id"], campaign["id"], outside, "open")
            self._log(ident, "case_out", "done", f"Case {outside} opened for {campaign['id']}.")
            known[campaign["id"]] = {"outside": outside, "status": "open", "mark": 0}
            count += 1
        ask_state = now - mine.get("state_at", 0) >= STATE_EVERY
        for key, r in known.items():
            if r["status"] == "closed":
                continue
            new = state.rows(self.store, "SELECT number, time, action, target, outcome, approved_by FROM actions WHERE campaign = ? AND number > ? ORDER BY number LIMIT 30",
                             key, r["mark"])
            if new:
                adapter.note(r["outside"], "\n".join(f"{n['time'][:19]} UTC {n['action'].replace('_', ' ')} {n['target']}: {n['outcome']} (allowed by: {n['approved_by']})" for n in new))
                r["mark"], count = new[-1]["number"], count + 1
                self._ref(ident, "case", key, key, r["outside"], "open", r["mark"])
            if over := self._over(key):
                adapter.close(r["outside"], f"{key} was closed in the SOC: every repair check passed." if over == "closed"
                              else f"{key} turned out to be part of an older campaign, which has its own case.")
                self._ref(ident, "case", key, key, r["outside"], "closed", r["mark"])
                self._log(ident, "case_out", "done", f"Case {r['outside']} closed with {key}.")
                count += 1
            elif ask_state and (said := adapter.state(r["outside"])):  # shown, and never taken as a person's word on anything here
                self._ref(ident, "case_state", key, key, r["outside"], said[:60])
        if ask_state:
            mine["state_at"] = now
        return count

    def _case(self, campaign: dict[str, Any]) -> dict[str, str]:
        """What a ticket says: the SOC's own words and the addresses. The alerts' explanations, which quote what a sender wrote, stay here."""
        alerts = state.rows(self.store, """SELECT a.id, a.rule, a.name, a.severity, a.technique, a.hits, v.verdict FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                           WHERE a.campaign = ? ORDER BY a.number LIMIT 30""", campaign["id"])
        stages = [STAGES[s] for s in campaign["stages"]]
        lines = [f"Campaign {campaign['id']} in the SOC. Severity {campaign['severity']}. First seen {campaign['first_time'][:19]} UTC.",
                 f"Stages reached: {', '.join(stages) or 'not clear'}.", f"Addresses: {', '.join(state.addresses(campaign['subjects'])[:20]) or 'none'}.", "Alerts:",
                 *(f"{a['id']} {a['rule']} {a['name']} ({a['severity']}, {a['technique']}, seen {a['hits']} time(s), judged {(a['verdict'] or 'not yet').replace('_', ' ')})"
                   for a in alerts), "The evidence and the reasons are in the SOC. Changing this case changes nothing there."]
        return {"campaign": campaign["id"], "severity": campaign["severity"], "text": "\n".join(lines),
                "title": f"{MARK} {campaign['id']}: {campaign['severity']} attack, {stages[-1] if stages else 'stage not clear'}"}

    def _indicators_out(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        known, count = self._refs(ident, "indicator"), 0
        for campaign in self._campaigns(c):
            chosen = [i for i in self.indicators(campaign["id"]) if f"{i['kind']}:{i['value']}" not in known][:50]
            if chosen and count < MAX_OUT:
                adapter.share(campaign, chosen)
                for i in chosen:
                    known[f"{i['kind']}:{i['value']}"] = {}
                    self._ref(ident, "indicator", f"{i['kind']}:{i['value']}", campaign["id"], "", "sent")
                count += len(chosen)
        if count:
            self._log(ident, "indicators_out", "done", f"{count} indicator(s) sent.")
        return count

    def indicators(self, campaign: str) -> list[dict[str, str]]:
        """What may be told to others about a campaign: addresses of the internet that are no customer's, and hashes of files that were
        planted, from its alerts rated real."""
        alerts = state.rows(self.store, "SELECT a.subjects, a.evidence FROM alerts a JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ? AND v.verdict = 'real'", campaign)
        found: dict[str, dict[str, str]] = {}
        for a in alerts:
            for value in state.addresses(json.loads(a["subjects"])):
                if public(value) and not (self.verifier is not None and self.verifier.established(value)):
                    found[value] = {"kind": "address", "value": value}
            for e in self.detector.evidence(json.loads(a["evidence"])):
                mark = str(e["data"].get("sha256", "")).lower()
                if e["kind"] in ("file_created", "file_changed") and e["data"].get("approved") is False and re.fullmatch(r"[0-9a-f]{64}", mark):
                    found[mark] = {"kind": "hash", "value": mark}
        return list(found.values())

    def _verdict_out(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        found = state.rows(self.store, f"""SELECT r.*, v.verdict, v.confidence FROM connector_refs r JOIN verdicts v ON v.alert = r.local WHERE r.connector = ?
            AND r.kind = 'alert_in' AND v.verdict IN ('real', 'false_alarm') AND r.status != v.verdict ORDER BY r.at LIMIT {MAX_OUT}""", ident)
        for r in found:
            adapter.say(r["outside"], f"{MARK} judged this {SAID[r['verdict']]} ({r['confidence']} of 100), as {r['local']}.")
            self._ref(ident, "alert_in", r["key"], r["local"], r["outside"], r["verdict"])
        if found:
            self._log(ident, "verdict_out", "done", f"{len(found)} verdict(s) sent back.")
        return len(found)

    # --- Actions in the outside tool: a person's yes, every time ---

    def _actions(self, ident: str, c: dict[str, Any], adapter: Any, mine: dict[str, Any], now: float) -> int:
        """When the SOC's own step worked, ask a person for the same one in the outside tool."""
        ours, able, count = {"block_indicator": "block_address", "disable_account": "suspend_user"}, self._able(c), 0
        for a in state.rows(self.store, """SELECT action, target, campaign, alert FROM actions WHERE outcome = 'done' AND time >= ? AND action IN ('block_indicator', 'disable_account')
                                           ORDER BY number DESC LIMIT 100""", state.stamp(c["since"])):
            action, target = ours[a["action"]], a["target"].removeprefix("address:")
            if action not in able or (not public(target) if action == "block_address" else "@" not in target):
                continue
            if state.rows(self.store, "SELECT 1 FROM connector_refs WHERE connector = ? AND kind = 'asked' AND key = ?", ident, f"{action}:{target}"):
                continue
            try:
                self.ask({"connector": ident, "action": action, "target": target, "reason": f"The SOC's own step ({a['action'].replace('_', ' ')}) worked; this does the same in {c['name']}."},
                         ACTOR, a["campaign"], a["alert"])
            except Refused:
                break  # too many wait already
            self._ref(ident, "asked", f"{action}:{target}", a["campaign"] or "", "", "asked")
            count += 1
        return count + self._answers(ident, c, able)

    def _answers(self, ident: str, c: dict[str, Any], able: list[str]) -> int:
        """An attack that the tools report happens where this SOC's own controls do not reach: on an endpoint. So a person is asked to act in the tool: to isolate
        the computer, suspend the account or block the address. Asked when the alert is high or critical, rated real, or the attack has moved on to a
        second tactic (tactics.py), and not when the tool says it stopped it by itself."""
        count = 0
        if not able:
            return 0
        for a in state.rows(self.store, """SELECT a.id, a.campaign, a.severity, a.evidence, v.verdict FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                           WHERE a.rule = ? AND a.updated >= ? AND a.status != 'over' AND COALESCE(v.verdict, 'unsure') != 'false_alarm' ORDER BY a.number DESC LIMIT 100""",
                            OUTSIDE_RULE["id"], max(c["since"], time.time() - 86400)):
            moved = [t["tactic"] for t in self.tactics.campaigns().get(a["campaign"], [])] if self.tactics is not None else []
            why = ("it is rated a real attack" if a["verdict"] == "real" else f"its severity is {a['severity']}" if a["severity"] in ("high", "critical") else
                   f"the attack moved on: {', then '.join(moved[:4])}" if len(moved) > 1 else "")
            if not why:
                continue
            for e in self.detector.evidence(json.loads(a["evidence"])):
                d = e["data"]
                if STOPPED.match(str(d.get("handled") or "")):
                    continue
                theirs = d.get("connector") == ident or not any(i == d.get("connector") and "isolate_host" in self._able(o) for i, o in self.saved.items())
                for action, target, fits in (("isolate_host", str(d.get("host") or ""), theirs and HOST.fullmatch(str(d.get("host") or ""))),
                                             ("suspend_user", str(d.get("username") or ""), "@" in str(d.get("username") or "")),
                                             ("block_address", str(e["client_address"] or ""), public(str(e["client_address"] or "")) and not self._customer(e["client_address"]))):
                    if action not in able or not fits or state.rows(self.store, "SELECT 1 FROM connector_refs WHERE connector = ? AND kind = 'asked' AND key = ?", ident, f"{action}:{target}"):
                        continue
                    try:
                        self.ask({"connector": ident, "action": action, "target": target, "reason": f"{d.get('tool')} reported it in {a['id']}, and {why}."}, ACTOR, a["campaign"], a["id"])
                    except Refused:
                        return count  # too many wait already, or not a valid name
                    self._ref(ident, "asked", f"{action}:{target}", a["campaign"] or "", "", "asked")
                    count += 1
        return count

    def _customer(self, address: str) -> bool:
        return bool(self.verifier is not None and self.verifier.established(address))

    def _able(self, c: dict[str, Any]) -> list[str]:
        """The actions this connector can really take."""
        if not c["on"] or "actions" not in c["exchanges"]:
            return []
        return [a for a in CATALOG[c["tool"]].actions if c["how"] != "mcp" or a in (c.get("steps") or {})]

    def check_action(self, connector: str, action: str, target: str) -> dict[str, Any]:
        """Refused unless the connector can do this, and the target is of the right kind."""
        c = self._one(connector)
        if action not in self._able(c):
            raise Refused(f"{c['name']} is not connected for this action.")
        if action == "block_address":
            if not public(target):
                raise Refused("Only an address of the internet can be blocked in an outside tool, never a private, local or reserved one.")
        elif not (HOST if action == "isolate_host" else USER).fullmatch(target):
            raise Refused("That is not a valid host or user name.")
        return c

    def ask(self, body: dict[str, Any], actor: str = "person", campaign: str | None = None, alert: str | None = None) -> dict[str, Any]:
        args = {k: str(body.get(k, "")).strip() for k in ("connector", "action", "target", "reason")}
        self.check_action(args["connector"], args["action"], args["target"])
        waiting = state.rows(self.store, "SELECT COUNT(*) AS n FROM requests WHERE action = 'outside_action' AND status = 'waiting'")[0]["n"]
        if waiting >= MAX_WAITING:
            raise Refused(f"{MAX_WAITING} outside actions already wait for a person. Decide those first.")
        found = state.rows(self.store, "SELECT severity FROM campaigns WHERE id = ?", campaign) if campaign else []
        return self.responder.request("outside_action", args, actor, found[0]["severity"] if found else None, campaign, alert)

    def perform(self, connector: str, action: str, target: str, reason: str) -> str:
        """Called by the Responder, after a person's yes."""
        self.check_action(connector, action, target)
        try:
            said, reference = self.adapter(connector).act(action, target, reason)
        except ConnectorError as e:
            raise ControlError(str(e)) from None
        self._ref(connector, "action", f"{action}:{target}", "", reference, "done")
        self._log(connector, "actions", "done", said)
        return said

    def can_take_back(self, connector: str, action: str) -> bool:
        c = self.saved.get(connector)
        if not c or action == "end_sessions" or action not in self._able(c):
            return False
        return c["how"] != "mcp" or f"undo_{action}" in (c.get("steps") or {})

    def take_back(self, connector: str, action: str, target: str) -> str:
        self._one(connector)
        found = self._refs(connector, "action").get(f"{action}:{target}")
        if not self.can_take_back(connector, action) or found is None or found["status"] != "done":
            raise Refused("This cannot be taken back from here. Do it in the tool itself.")
        try:
            said = self.adapter(connector).undo(action, target, found["outside"] or "")
        except ConnectorError as e:
            raise ControlError(str(e)) from None
        self._ref(connector, "action", f"{action}:{target}", "", found["outside"], "taken back")
        self._log(connector, "actions", "done", said)
        return said

    # --- The record ---

    def _ref(self, ident: str, kind: str, key: str, local: str, outside: str, status: str, mark: int = 0) -> None:
        """What was exchanged, so that nothing is taken or sent twice. `at` stays the first time."""
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO connector_refs VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (connector, kind, key) DO UPDATE SET local = excluded.local, "
                                  "outside = excluded.outside, status = excluded.status, mark = excluded.mark", (ident, kind, key, local, outside, status, mark, time.time()))

    def _log(self, ident: str, what: str, outcome: str, detail: str) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO connector_log (time, connector, what, outcome, detail) VALUES (?, ?, ?, ?, ?)", (state.stamp(), ident, what, outcome, detail[:400]))
            self.store.db.execute("DELETE FROM connector_log WHERE number <= (SELECT MAX(number) FROM connector_log) - 2000")

    def _audit(self, by: str, kind: str, ident: str, detail: dict[str, Any]) -> None:
        with self.store.lock, self.store.db:
            audit.append(self.store.db, by, kind, ident, detail)

    def catalog(self) -> list[dict[str, Any]]:
        show = lambda fields: [{"name": f.name, "label": f.label, "secret": f.secret, "required": f.required, "hint": f.hint, "default": f.default,  # noqa: E731
                                "choices": list(f.choices)} for f in fields]
        return [{"id": a.id, "title": a.title, "kind": a.kind, "about": a.about, "checked": a.checked, "fields": show(a.fields),
                 "exchanges": [e for e in EXCHANGES if e in self._offers(a.id)], "actions": list(a.actions), "preset": a.preset} for a in CATALOG.values()]

    def overview(self) -> dict[str, Any]:
        with self.lock:
            saved = json.loads(json.dumps(self.saved))
        out = []
        for ident, c in saved.items():
            fields, kept = self._class(c).fields, state.get(self.store, f"connector:{ident}", {})
            cases = state.rows(self.store, """SELECT r.key AS campaign, r.outside, r.status, (SELECT s.status FROM connector_refs s WHERE s.connector = r.connector
                                              AND s.kind = 'case_state' AND s.key = r.key) AS state FROM connector_refs r WHERE r.connector = ? AND r.kind = 'case'
                                              ORDER BY r.at DESC LIMIT 20""", ident)
            failing = {k: v["error"] for k, v in kept.items() if v.get("error")}
            out.append({"id": ident, "tool": c["tool"], "title": CATALOG[c["tool"]].title, "kind": CATALOG[c["tool"]].kind, "name": c["name"], "how": c["how"], "on": c["on"],
                        "tested": c["tested"], "exchanges": c["exchanges"], "least_in": c["least_in"], "least_out": c["least_out"], "steps": c.get("steps") or {},
                        "settings": {f.name: c["settings"].get(f.name, "") for f in fields if not f.secret},
                        "secrets": {f.name: bool(c["settings"].get(f.name)) for f in fields if f.secret}, "hook": f"/hook/{ident}" if c["hook"] else None,
                        "state": "off" if not c["on"] else "failing" if failing else "working", "errors": failing, "cases": cases, "actions": self._able(c),
                        "done": {k: {"count": v.get("count", 0), "last": v.get("last")} for k, v in kept.items()}})
        mcp = next(a for a in self.catalog() if a["id"] == "mcp")["fields"]
        return {"catalog": self.catalog(), "mcp_fields": mcp, "connectors": out, "exchanges": EXCHANGES, "action_names": ACTIONS,
                "steps": {k: list(v) for k, v in McpServer.STEPS.items()},
                "log": state.rows(self.store, "SELECT * FROM connector_log ORDER BY number DESC LIMIT 100"), "every_seconds": self.every,
                "limits": {"alerts_in": MAX_IN, "window_minutes": WINDOW // 60, "waiting": MAX_WAITING, "messages": MAX_MESSAGES},
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}


def public(value: str) -> bool:
    """An address anyone on the internet could have: never a private, loopback, link-local or reserved one."""
    try:
        found = ipaddress.ip_address(value)
    except ValueError:
        return False
    return found.is_global and not found.is_multicast
