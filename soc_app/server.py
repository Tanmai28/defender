"""The web server: the built React files, plus a JSON API over the SOC's live parts.

It uses only the Python standard library and listens on this computer only. Other programs on this computer can
reach it too, so every API request needs a signed-in session: the person signs in with the link printed when the SOC
starts. Requests that change anything must also come from the application's own page. Nothing here accepts events
from outside: every event comes from the infrastructure's own logs, through the collector and its token.
"""

import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import sys
import threading
import time
import urllib.error
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from soc_factory import llm as ai
from soc_factory import notify
from soc_factory.orchestrator import MISSION, TITLE
from soc_factory.tools import CATALOG, Refused

from . import sources, state
from .response import ControlError, seconds
from .runs import FACTORY, ROOT, Company, Run
from .telemetry import COMPONENTS, Telemetry

DIST = ROOT / "web" / "dist"
MAX_BODY, MAX_TRUTH, MAX_RUNS = 10_000, 2_100_000, 30
MAX_SETTINGS = 60_000  # a connector's settings can hold a certificate
SESSION = "soc_session"
# The lab's upkeep: its parts saying they are alive, and the SOC's own questions to them from this computer. Stored as evidence like
# everything else, but no data: the counts on the page leave it out in every mode.
UPKEEP = ("(kind IN ('heartbeat', 'decoy_port_ready') OR (kind = 'control' AND coalesce(client_address, '') IN ('', '127.0.0.1')) OR (coalesce(client_address, '') = '127.0.0.1' AND coalesce(status, 0) = 200 "
          "AND (component = 'gateway_admin' OR coalesce(path, '') LIKE '/\\_control/%' ESCAPE '\\')))")
# Not traffic either: the SOC's own harmless self-test of an application, from this computer, and the SOC's judgments of a request
# (the shield's signature, the model's prediction), stored as events of their own beside the request they judge.
OWN_TESTS = ("(kind IN ('shield', 'prediction') OR (coalesce(json_extract(data, '$.user_agent'), '') = 'defender-soc self-test' "
             "AND coalesce(client_address, '') IN ('', '::1', '127.0.0.1')))")
# What the applications and the connected tools sent: with --real-only, the only events that count as data.
APPS_DATA = ("(component IN ('application', 'applog', 'connector', 'wazuh') "
             "OR (component = 'gateway' AND json_extract(data, '$.app') IS NOT NULL)) AND kind != 'heartbeat'")
MAX_FAILED_SIGNINS = 20  # a minute; after that, sign-in pauses for a minute
POLICY = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
          "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
SUPERVISOR = ("Supervisor", "Watches every campaign for what the team is missing, and asks the factory's agents to fill each gap.")


class BadRequest(Exception):
    pass


class App:
    """What the API does, without the web part."""

    def __init__(self, pace: float = 0, company: Company | None = None, phone_file: Path = ROOT / "local" / "ntfy.json",
                 telemetry: Telemetry | None = None, connectors_file: Path = ROOT / "local" / "connectors.json",
                 scanner: Path | None = None):
        self.company, self.pace, self.phone_file, self.telemetry = company or Company(), pace, phone_file, telemetry
        self.connectors_file = connectors_file  # the connected tools' settings and secrets
        self.scanner = scanner  # the folder Trivy is in; without one, nothing is scanned and nothing is downloaded
        self.real_only = False  # started with --real-only: no practice customers and attackers, and a database of its own
        self.server: Any = None  # the web server, set by run.py; "Start from scratch" needs it
        self.again = False      # a person asked to remove all the data: run.py starts an empty SOC after this stop
        self.shown_app = ""     # the one application whose data the counts show; "" for all the data
        self.shown_since = 0.0  # when a person pressed Start for it: the counts begin there
        self.autonomous = False  # run.py turns it on: the response plan counts as approved without a person (Response page turns it off)
        self.practice = None    # the practice customers and attackers, started on a person's click (soc_app/practice.py)
        self.real_case_parts: dict[str, Any] = {}  # what a run needs of the SOC: store, detector, responder and so on
        self.runs: OrderedDict[str, Run] = OrderedDict()
        self._lock = threading.Lock()

    # --- Putting the SOC together ---

    def attach(self, store: Any, collector: Any, controls: Any, folder: Path, decoy_ports: Any = ()) -> Telemetry:
        """Build every live part of the SOC on one store, and connect them. Called once, where the SOC starts."""
        from .activity import Activity
        from .applications import Applications
        from .arena import Arena
        from .assets import Inventory
        from .connect import Connectors
        from .egress import Egress
        from .fallback import Fallback
        from .operations import Operations
        from .reposcan import RepoScan
        from .seals import Sealer
        from .fpmodel import FalseAlarmModel
        from .guard import FloodGuard
        from .indicators import Feed
        from .intake import Intake
        from .learning import Learning
        from .logsource import LogSource
        from .patching import Patcher
        from .recovery import RecoveryClock
        from .register import Register
        from .dataset import Dataset
        from .economy import Economy
        from .detection import Detector
        from .metrics import Metrics
        from .predict import Predictor
        from .real import CaseDesk
        from .response import Responder
        from .restart import Restart
        from .supervisor import Supervisor
        from .supplychain import SupplyChain
        from .ueba import Behavior
        from .verify import Verifier
        from .vulnscan import VulnScan
        from .wazuh import Wazuh

        store.intake = Intake(store)  # every event is put into one form, and the noise counted, before it is stored
        activity = Activity(store)
        economy = Economy(store)
        detector = Detector(store)
        responder = Responder(store, controls, detector=detector, autonomous=self.autonomous)
        behavior = Behavior(store, detector, responder)
        verifier = Verifier(store, detector, responder, behavior)
        responder.verifier = behavior.verifier = verifier
        predictor = Predictor(store, detector, responder, verifier)
        metrics = Metrics(store, detector, responder, verifier, behavior, predictor, activity)
        inventory = Inventory(store, controls, detector, decoy_ports)
        patcher = Patcher(store, responder, detector)
        recovery = metrics.recovery = RecoveryClock(store, detector, responder)
        guard = FloodGuard(store, detector)
        guard.activity = activity
        fpmodel = verifier.fpmodel = FalseAlarmModel(store, verifier)
        fallback = Fallback(responder)
        operations = Operations(store, behavior, detector)
        reposcan = RepoScan(store, detector)
        sealer = Sealer(store)
        feed = Feed(store, detector, verifier, behavior)
        egress = Egress(store, detector, feed)
        supplychain = SupplyChain(store, detector)
        connectors = Connectors(store, detector, responder, verifier, feed, guard, self.connectors_file)
        vulnscan = VulnScan(store, self.scanner, detector)
        register = Register(store, controls, inventory, patcher, supplychain, lambda: self.suppliers(connectors), every=5, vulnscan=vulnscan)
        logs = LogSource(store)
        from .azurelogs import AzureLogs
        azure = AzureLogs(store, logs)
        own = {*controls.ports.values(), *decoy_ports, *([collector.server_port] if collector is not None else [])}
        applications = register.applications = responder.apps = Applications(store, controls, responder, detector, patcher, logs, own, folder.parent / "app_backups")
        inventory.doors = applications.ports
        connectors.tactics = predictor.tactics
        learning = Learning(store, detector, responder)  # looks back at every finished attack
        restart = responder.restart = Restart(store, responder, detector, applications)
        if collector is not None:
            collector.hook = connectors.push
        arena = Arena(store, detector, metrics)
        dataset = Dataset(store, folder.parent / "datasets")
        wazuh = Wazuh(store)  # follows the SIEM's alert file when there is one; says so when there is none
        desk = CaseDesk(store, detector, responder, self.start_real_case)
        desk.guard = guard
        supervisor = Supervisor(store, detector, self.company, self.start_work, lambda: list(self.runs.values()), activity, metrics)
        self.company.log = activity
        if activity.llm not in ai.listeners:
            ai.listeners.append(activity.llm)
        ai.limits[:] = [economy.stop]  # one SOC in a process: the daily limit of the one that started last holds
        self.real_case_parts = {"store": store, "detector": detector, "responder": responder, "folder": folder, "finished": desk.finished,
                                "verifier": verifier, "behavior": behavior, "predictor": predictor, "metrics": metrics, "supervisor": supervisor, "register": register, "applications": applications}
        self.telemetry = Telemetry(store, collector, detector, responder, desk, verifier=verifier, behavior=behavior, predictor=predictor,
                                   metrics=metrics, arena=arena, supervisor=supervisor, activity=activity, dataset=dataset, wazuh=wazuh,
                                   inventory=inventory, patcher=patcher, recovery=recovery, guard=guard, fpmodel=fpmodel,
                                   fallback=fallback, operations=operations, reposcan=reposcan,
                                   sealer=sealer, feed=feed, egress=egress, supplychain=supplychain, vulnscan=vulnscan, connectors=connectors, register=register,
                                   logs=logs, applications=applications, economy=economy, learning=learning, restart=restart, azure=azure)
        return self.telemetry

    def suppliers(self, connectors: Any) -> list[tuple[str, str]]:
        """The outside services in use, for the asset register: the AI provider's host and each connected tool. Never a key or an address."""
        host = self.models()["host"]
        tools = sorted({c["tool"] for c in connectors.saved.values() if c["on"]})
        return ([(host, "The AI provider: it receives what the agents read.")] if host else []) + [(t, "A security tool connected to this SOC.") for t in tools]

    def part(self, name: str) -> Any:
        found = self.telemetry and getattr(self.telemetry, name, None)
        if not found:
            raise BadRequest("This part of the SOC is not running. Start the SOC with the infrastructure: python run.py")
        return found

    def has(self, name: str) -> bool:
        return bool(self.telemetry and getattr(self.telemetry, name, None))

    # --- Overview ---

    def models(self) -> dict[str, Any]:
        try:
            return ai.provider()
        except (Exception, SystemExit):  # noqa: BLE001
            return {"host": "", "agents": [], "reviewer": []}

    def overview(self) -> dict[str, Any]:
        charter = self.company.charter
        return {
            "phases": [{"id": p.id, "title": p.title, "outcome": p.outcome} for p in charter.phases],
            "agents": len(self.company.specs), "sub_agents": sum(len(s.sub_agents) for s in self.company.specs),
            "created_agents": len(self.company.repository.created), "phone": self.phone_file.exists(), "ai": self.models(),
            "telemetry": self.telemetry is not None,
            "parts": {n: self.has(n) for n in ("detector", "responder", "verifier", "behavior", "predictor", "metrics", "arena", "supervisor", "desk",
                                                "inventory", "patcher", "recovery", "guard", "fpmodel", "fallback", "operations", "reposcan", "sealer",
                                                "feed", "egress", "supplychain", "vulnscan", "connectors", "register", "applications", "economy", "learning", "restart")},
            "real_only": self.real_only,
        }

    def _count_events(self, store: Any, where: str = "1") -> int:
        """How many events are stored. Counting reads the whole index, so it is done at most every two seconds."""
        at, number = getattr(self, "_events", {}).get(where, (0.0, 0))
        if time.time() - at > 2:
            number = store.db.execute(f"SELECT COUNT(*) FROM events WHERE {where}").fetchone()[0]
            self._events = {**getattr(self, "_events", {}), where: (time.time(), number)}
        return number

    def _scope(self, own_tests: bool = False) -> str:
        """The events the counts are of: the applications' data (or everything but the lab's upkeep), of the application shown, if one is.
        The SOC's own tests and judgments are left out unless own_tests."""
        if not getattr(self, "_shown_read", False) and self.telemetry is not None:  # a person's choice from before a restart
            self._shown_read = True
            kept = state.get(self.telemetry.store, "shown_app", None)
            if isinstance(kept, dict) and re.fullmatch(r"[a-z][a-z0-9-]{1,23}", str(kept.get("app", ""))):
                self.shown_app, self.shown_since = kept["app"], float(kept.get("since") or 0.0)
        where = APPS_DATA if self.real_only else f"NOT {UPKEEP}"
        where += " AND json_extract(data, '$.via_gateway') IS NULL"  # an application's own log line for a request the gateway already reported: one request, counted once
        if not own_tests:
            where += f" AND NOT {OWN_TESTS}"
        if self.shown_app:  # a short name of small letters, digits and dashes (show_app), so it is safe inside the query
            where += f" AND json_extract(data, '$.app') = '{self.shown_app}' AND received >= {float(self.shown_since)!r}"
        return where

    def glance(self) -> dict[str, Any]:
        """What is happening, in the fewest numbers, for an executive: events, requests and how many came from attackers, who sent them
        (attackers, signed-in visitors, and senders nobody has identified yet), alerts by verdict, attacks, assets, what was stopped. All
        counted in code from the stored events, of the same data as the status strip. Remembered for one second."""
        if self.telemetry is None:
            return {"enabled": False}
        at, kept = getattr(self, "_glance", (0.0, None))
        if kept is not None and time.time() - at < 1:
            return kept
        t, now = self.telemetry, time.time()
        store, mine = t.store, self._scope()
        senders = t.register.senders() if self.has("register") else {"attack": set(), "visitors": set()}
        with store.lock:
            judged = [(r[0] or "", r[1] or "", r[2] or "") for r in store.db.execute(
                f"SELECT client_address, path, time FROM events WHERE kind IN ('shield', 'prediction') AND {self._scope(True)}")]
            asks = store.db.execute(
                "SELECT client_address, path, status, received, time, json_extract(data, '$.user_agent'), json_extract(data, '$.method'), "
                f"COALESCE(json_extract(data, '$.outcome'), 'forwarded') FROM events WHERE kind = 'request' AND {mine}").fetchall()
            verdicts = {r[0]: r[1] for r in store.db.execute("SELECT verdict, COUNT(*) FROM verdicts GROUP BY verdict")} if t.verifier else {}
            alerts = store.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] if t.detector else 0
            campaigns = store.db.execute("SELECT COUNT(*) FROM campaigns WHERE status NOT IN ('joined', 'closed')").fetchone()[0] if t.detector else 0
            waiting = store.db.execute("SELECT COUNT(*) FROM requests WHERE status = 'waiting'").fetchone()[0] if t.responder else 0
        # Each request is judged on its own, not by its sender alone: an attack request is one the shield or the model recognized, or one from
        # an attacker's address that is not ordinary browsing (a browser opening pages and the page's own background calls). So a person's
        # browser on a computer that once appeared in an alert is not counted as an attack, and an attack tool is, whatever it asks for.
        recognized = {(a, p) for a, p, _ in judged}
        by_sender: dict[str, list[int]] = {}
        last_attack, refused, attack_total, attack_minute, total_minute = None, 0, 0, 0, 0
        for address, path, status, received, when, agent, method, outcome in asks:
            address, path, agent = address or "", path or "", agent or ""
            browsing = agent.startswith("Mozilla/") and (status or 0) < 400 and ((method or "GET") in ("GET", "HEAD") or path.startswith("/socket.io/"))
            attack = (address, path) in recognized or (address in senders["attack"] and not browsing)
            recent = (received or 0) >= now - 60
            mine_ = by_sender.setdefault(address, [0, 0])
            mine_[0] += 1
            mine_[1] += attack
            refused += outcome != "forwarded"
            total_minute += recent
            if attack:
                attack_total += 1
                attack_minute += recent
                last_attack = max(last_attack or "", when or "")
        flagged = len({(a, p, w) for a, p, w in judged})  # the shield and the model can both judge one request: each request once
        real = [a for a in by_sender if a]  # an event without an address (a log line that names none) is no sender
        attackers = [a for a in real if by_sender[a][1]]
        visitors = [a for a in real if a in senders["visitors"] and a not in attackers]
        unknown = [a for a in real if a not in attackers and a not in visitors]
        total = lambda who: sum(by_sender[a][0] for a in who)  # noqa: E731
        assets = t.register.overview()["counts"] if self.has("register") else {}
        out = {
            "enabled": True, "time": state.stamp(), "shown_app": self.shown_app,
            "events": self._count_events(store, mine),
            "requests": len(asks),
            "requests_last_minute": total_minute,
            "attack_requests": attack_total,
            "attack_requests_last_minute": attack_minute,
            "refused_requests": refused,
            "flagged": flagged,
            "senders": {"all": len(real), "attackers": len(attackers), "visitors": len(visitors), "unidentified": len(unknown),
                        "unidentified_requests": total(unknown)},
            "alerts": {"all": alerts, "real": verdicts.get("real", 0), "false": verdicts.get("false_alarm", 0),
                       "unsure": t.verifier.unclear_now() if t.verifier else 0},
            "attacks": campaigns, "last_attack": last_attack, "waiting_for_a_person": waiting,
            "assets": {k: assets.get(k) for k in ("all", "unlisted", "by_attack")},
        }
        try:
            blocks = t.responder.controls.call("gateway", "status")["blocks"] if t.responder else {}
            out["blocked"] = len(blocks)
            out["blocked_now"] = sorted(({"target": k.removeprefix("address:"), "until": state.stamp(v["until"]) if isinstance(v.get("until"), (int, float)) else v.get("until"),
                                          "reason": str(v.get("reason", ""))[:160], "attacker": k.removeprefix("address:") in senders["attack"]}
                                         for k, v in blocks.items()), key=lambda b: (not b["attacker"], b["target"]))[:30]
        except Exception:  # noqa: BLE001  the gateway may be restarting
            out["blocked"], out["blocked_now"] = None, []
        try:
            out["story"] = self.story()
        except Exception:  # noqa: BLE001  a part that is not there tells no story
            out["story"] = None
        self._glance = (time.time(), out)
        return out

    STAGES = {"block_indicator": ("Respond", "Blocked {n} at the gateway: {targets}"), "rate_limit": ("Respond", "Slowed {n}: {targets}"),
              "virtual_patch": ("Fix", "Virtual patch at the gateway for {targets}"), "close_weakness": ("Fix", "Closed a weak point of {targets}"),
              "approve_response_plan": ("Person", "A person approved the response plan"), "hold_response": ("Judge", "Held the response: {targets} not sure yet"),
              "recovery_escalated": ("Recover", "Recovery clock: {targets} escalated"), "recovery_missed": ("Recover", "Recovery clock: {targets} missed its deadline"),
              "application_added": ("Person", "A person added the application {targets}")}

    def story(self, limit: int = 40) -> dict[str, Any]:
        """The automatic response, step by step, for people watching an attack: detected, judged, answered, fixed, proven, and what waits for a
        person. Read from the SOC's own records (alerts, verdicts, actions, requests, the applications' findings); nothing is told that did not
        happen. Steps of one kind within ten seconds are one line."""
        store, out = self.telemetry.store, []
        rows = lambda sql: [dict(r) for r in store.db.execute(sql)]  # noqa: E731
        with store.lock:
            for a in rows("SELECT id, rule, name, severity, campaign, created FROM alerts ORDER BY number DESC LIMIT 60"):
                out.append({"time": a["created"], "stage": "Detect", "text": f"{a['rule']} {a['name']} ({a['severity']})", "who": "detection rules, in code",
                            "kind": "alert", "targets": [a["id"]], "campaign": a["campaign"]})
            for v in rows("SELECT alert, verdict, confidence, time, number FROM verdicts ORDER BY number DESC LIMIT 60"):
                out.append({"time": v["time"] or "", "stage": "Judge", "text": f"Judged {v['verdict'].replace('_', ' ')}, {v['confidence']}% sure",
                            "who": "the Verifier, in code", "kind": f"verdict:{v['verdict']}", "targets": [v["alert"]]})
            for x in rows("SELECT time, actor, action, target, outcome, approved_by FROM actions ORDER BY number DESC LIMIT 200"):
                stage, text = self.STAGES.get(x["action"], ("Respond", x["action"].replace("_", " ") + " {targets}"))
                out.append({"time": x["time"], "stage": stage, "text": text, "who": x["actor"], "kind": f"{x['action']}:{x['approved_by']}:{x['outcome']}",
                            "targets": [x["target"]], "approved_by": x["approved_by"], "outcome": x["outcome"]})
            for q in rows("SELECT id, created, action, target, reason FROM requests WHERE status = 'waiting' ORDER BY number DESC LIMIT 20"):
                out.append({"time": q["created"], "stage": "Person", "text": f"Waits for a person: {q['action'].replace('_', ' ')} on {{targets}}", "who": q["id"],
                            "kind": f"waiting:{q['action']}", "targets": [q["target"]], "reason": q["reason"]})
            for f in rows("SELECT app, title, covered, proven FROM app_findings WHERE covered IS NOT NULL ORDER BY covered DESC LIMIT 20"):
                out.append({"time": f["covered"], "stage": "Fix", "text": f"Covered at the gateway: {f['title']}", "who": "soc defense", "kind": "covered",
                            "targets": [f["app"]]})
                if f["proven"]:
                    out.append({"time": f["proven"], "stage": "Prove", "text": f"Proven: the same harmless test no longer gets through ({f['title']})",
                                "who": "soc applications", "kind": "proven", "targets": [f["app"]]})
        for s in out:  # verdicts keep their time as seconds, the rest as a stamp
            s["time"] = state.stamp(s["time"]) if isinstance(s["time"], (int, float)) else s["time"]
        out = sorted((s for s in out if s["time"]), key=lambda s: s["time"])
        merged: list[dict[str, Any]] = []
        for s in out:
            last = merged[-1] if merged else None
            if last and last["kind"] == s["kind"] and last["stage"] == s["stage"] and seconds(s["time"]) - seconds(last["until"]) <= 10:
                last["targets"] += [t for t in s["targets"] if t not in last["targets"]]
                last["until"] = s["time"]
                continue
            merged.append({**s, "until": s["time"]})
        for s in merged:
            shown = s["targets"][:4]
            s["n"] = len(s["targets"])
            s["text"] = s["text"].format(n=f"{s['n']} address{'es' if s['n'] != 1 else ''}", targets=", ".join(shown) + (f" and {s['n'] - len(shown)} more" if s["n"] > len(shown) else ""))
        counts = {stage: sum(s["n"] if s["stage"] == "Respond" else 1 for s in merged if s["stage"] == stage) for stage in ("Detect", "Judge", "Respond", "Fix", "Prove", "Person")}
        automatic = sum(1 for s in out if s.get("approved_by") == "plan")
        return {"steps": merged[-limit:][::-1], "counts": counts, "automatic_actions": automatic,
                "by_person": sum(1 for s in out if s.get("approved_by") == "person")}

    def pulse(self) -> dict[str, Any]:
        """A small live summary for the status strip and the Command Center, read from the SOC's own database. Event content is
        untrusted: it is sent as data and shown as text."""
        if self.telemetry is None:
            return {"enabled": False}
        t = self.telemetry
        store, detector, responder = t.store, t.detector, t.responder
        now = time.time()
        rows = lambda sql, *args: [dict(r) for r in store.db.execute(sql, args)]  # noqa: E731
        # With --real-only the counts are of the applications' data alone. The lab's own parts still run and report (heartbeats, the SOC's
        # questions to them): that is kept as evidence like everything else, but it is upkeep, not data, and is counted apart.
        mine = self._scope()  # the counts: real traffic only
        with store.lock:
            out: dict[str, Any] = {
                "enabled": True,
                "real_only": self.real_only,
                "events": self._count_events(store, mine),
                "last_minute": store.db.execute(f"SELECT COUNT(*) FROM events WHERE received >= ? AND {mine}", (now - 60,)).fetchone()[0],
                "recent": rows(f"SELECT id, time, component, kind, client_address, username, path, status FROM events WHERE kind != 'heartbeat' "
                               f"AND {mine} ORDER BY id DESC LIMIT 18"),
                "per_minute": rows("SELECT CAST(received / 60 AS INTEGER) AS minute, COUNT(*) AS events FROM events WHERE received >= ? "
                                   f"AND kind != 'heartbeat' AND {mine} GROUP BY 1 ORDER BY 1", now - 30 * 60),
            }
            out["practice"] = self.practice.status() if self.practice else {"available": False, "running": False}
            out["upkeep"] = self._count_events(store) - self._count_events(store, mine) if not self.shown_app else None
            out["shown_app"], out["shown_since"] = self.shown_app, self.shown_since
            if detector:
                out["alerts"] = store.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                out["latest_alerts"] = rows("""SELECT a.id, a.rule, a.name, a.severity, a.stage, a.campaign, a.last_time, a.key, v.verdict, v.confidence
                                               FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id ORDER BY a.updated DESC LIMIT 8"""
                                            if t.verifier else "SELECT id, rule, name, severity, stage, campaign, last_time, key FROM alerts "
                                                               "ORDER BY updated DESC LIMIT 8")
                out["campaigns"] = rows("SELECT id, severity, stages, status, last_time, first_time, alerts FROM campaigns WHERE status NOT IN ('joined', 'closed') "
                                        "ORDER BY number DESC LIMIT 6")
            if responder:
                out["actions"] = rows("SELECT number, time, actor, action, target, outcome, approved_by FROM actions ORDER BY number DESC LIMIT 10")
                out["waiting"] = store.db.execute("SELECT COUNT(*) FROM requests WHERE status = 'waiting'").fetchone()[0]
            if t.verifier:
                out["verdicts"] = {r[0]: r[1] for r in store.db.execute("SELECT verdict, COUNT(*) FROM verdicts GROUP BY verdict")}
            if t.behavior:
                out["checks_waiting"] = store.db.execute("SELECT COUNT(*) FROM checks WHERE status = 'waiting'").fetchone()[0]
            if t.arena:
                found = store.db.execute("SELECT id, name, started_at FROM rounds WHERE status = 'running'").fetchone()
                out["round"] = {"id": found["id"], "name": found["name"], "seconds": round(now - found["started_at"])} if found else None
        if t.verifier:
            out["verdicts"]["unsure"] = t.verifier.unclear_now()  # those still being judged, not every one there ever was
        for c in out.get("campaigns", []):
            c["stages"] = json.loads(c["stages"])
        out["sensors"] = [{"component": s["component"], "title": s["title"], "state": s["state"]} for s in store.sensors()]
        if responder:
            out["plan_approved"] = responder.approval() is not None
            out["kill_switch"] = bool(responder.kill_switch())
            try:
                out["blocked"] = len(responder.controls.call("gateway", "status")["blocks"])
            except Exception:  # noqa: BLE001  the gateway may be restarting; the strip shows it as unknown
                out["blocked"] = None
        if t.predictor:
            out["next"] = []
            for c in out.get("campaigns", [])[:3]:
                try:  # a campaign whose every sender is refused now takes no next step from where it is
                    stopped = t.predictor.senders((detector.campaign(c["id"]) or {}).get("subjects", []))["all_refused"]
                    steps = [] if stopped else t.predictor.next_steps(c["id"])[:1]
                except Exception:  # noqa: BLE001
                    steps = []
                out["next"] += [{"campaign": c["id"], "title": s["title"], "probability": s["probability"]} for s in steps]
        if t.activity:
            out["agents_working"] = sorted(title for title, a in self.company.now().items() if a["state"] != "standby")
            out["ai_last_hour"] = t.activity.spent()
        recent = [c for c in out.get("campaigns", []) if c["last_time"] and now - seconds(c["last_time"]) < 30 * 60]
        order = ("low", "medium", "high", "critical")
        out["threat"] = max((c["severity"] for c in recent), key=order.index, default="calm")
        return out

    # --- Telemetry and detection ---

    def telemetry_overview(self) -> dict[str, Any]:
        if self.telemetry is None:
            return {"enabled": False}
        return {**self.telemetry.overview(), "data": sources.overview(self.telemetry), "components": sorted(COMPONENTS)}

    def telemetry_events(self, query: dict[str, str]) -> dict[str, Any]:
        if self.telemetry is None:
            raise BadRequest("Telemetry is off. Start the SOC with the infrastructure: python run.py")
        component, kind = query.get("component", ""), query.get("kind", "")
        if component and component not in COMPONENTS or kind and not re.fullmatch(r"[a-z_]{1,40}", kind):
            raise BadRequest("No such component or kind.")
        number = lambda name: int(query[name]) if query.get(name, "").isdecimal() else 0  # noqa: E731
        return self.telemetry.store.search(query.get("q", "")[:200], component, kind, min(number("page"), 10_000), 100, number("after"))

    def detection_overview(self) -> dict[str, Any]:
        if not self.has("detector"):
            return {"enabled": False}
        found = {"enabled": True, **self.telemetry.detector.overview(), "coverage": self.telemetry.metrics.coverage() if self.has("metrics") else None}
        if not self.has("verifier"):
            return found
        return {**found, "day": sources.alerts_by_source(self.telemetry.store), "verdicts": self.telemetry.metrics.verdicts()}

    def detection_alerts(self, campaign: str, after: int) -> dict[str, Any]:
        """Alerts, newest first, each with the events that are its evidence."""
        if campaign and not re.fullmatch(r"CMP-\d{4,8}", campaign):
            raise BadRequest("No such campaign.")
        detector = self.part("detector")
        alerts = detector.alerts(campaign, after, 100 if campaign else 200)
        if campaign:
            for a in alerts:
                a["events"] = detector.evidence(a["evidence"])
        if self.has("register"):
            for a in alerts:
                a["assets"] = self.telemetry.register.about(a, lambda a=a: a["events"] if campaign else detector.evidence(a["evidence"]))
        for a in alerts:
            a["source"] = sources.tool_of(a["rule"], a.get("key") or "")
        if self.has("verifier"):
            for a in alerts:
                a["verdict"] = self.telemetry.verifier.get(a["id"])
        return {"alerts": alerts}

    def decide_rule(self, ident: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person's yes or no to a rule that the Rule Author wrote and the Reviewer approved."""
        from .supervisor import deploy_reviewed
        detector = self.part("detector")
        if not isinstance(body.get("approve"), bool):
            raise BadRequest("Say approve: true or false.")
        with self._lock:
            runs = [r for r in self.runs.values() if r.active and r.kind == "rule"]
        for run in runs:  # when the run that wrote it still waits for the answer, it does the rest itself
            if (question := run.asks_about(f"{ident}:")) and run.answer(question, body["approve"]):
                return {"text": f"{ident}: {'yes' if body['approve'] else 'no'}, recorded."}
        found = detector.reviewed(ident)
        if found is None or found["status"] != "waiting":
            raise BadRequest("This rule is not waiting for a decision.")
        if not body["approve"]:
            detector.decide_reviewed(ident, "denied")
            return {"text": f"{ident} was not turned on."}
        try:
            return {"text": deploy_reviewed(self.telemetry.store, detector, self.telemetry.responder, self.telemetry.supervisor, ident)}
        except ValueError as e:
            raise BadRequest(str(e)) from None

    def detection_replay(self, rule: str) -> dict[str, Any]:
        try:
            return self.part("detector").replay(rule[:20])
        except KeyError:
            raise BadRequest("No such rule.") from None

    # --- Signals: the Verifier's verdicts and the focus queue ---

    def signals(self) -> dict[str, Any]:
        if not self.has("verifier"):
            return {"enabled": False}
        out = {"enabled": True, **self.telemetry.verifier.overview(), "funnel": self.telemetry.metrics.recent_funnel() if self.has("metrics") else None}
        if self.has("fpmodel"):  # the false-alarm model's chance for each alert shown, and how far it can be trusted
            model = self.telemetry.fpmodel
            ids = [a["id"] for a in out["alerts"]]
            features = {r["alert"]: json.loads(r["features"]) for r in state.rows(
                self.telemetry.store, f"SELECT alert, features FROM fp_features WHERE alert IN ({','.join('?' * len(ids))})", *ids)} if ids else {}
            for a in out["alerts"]:
                a["fp"] = model.predict(features[a["id"]]) if a["id"] in features else None
            m = model.overview()["model"] or {}
            out["fpmodel"] = {"labels": m.get("labels"), "classes": m.get("classes"), "trusted": m.get("trusted"), "why_not": m.get("why_not"),
                              "validation": m.get("validation"), "sources": m.get("sources"), "trained": m.get("trained")}
        return out

    def say_verdict(self, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body.get("alert"), str) or not re.fullmatch(r"AL-\d{6,9}", body["alert"]) or not isinstance(body.get("real"), bool):
            raise BadRequest("Say which alert, and real: true or false.")
        try:
            return self.part("verifier").say(body["alert"], body["real"], "An analyst")
        except KeyError:
            raise BadRequest("No such alert.") from None

    # --- Users and entities ---

    def entities(self) -> dict[str, Any]:
        if not self.has("behavior"):
            return {"enabled": False}
        return {"enabled": True, **self.telemetry.behavior.overview()}

    def entity(self, name: str) -> dict[str, Any]:
        found = self.part("behavior").entity(name[:80])
        if found is None:
            raise BadRequest("Nothing is known about this name.")
        return found

    def answer_check(self, ident: str, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body.get("expected"), bool):
            raise BadRequest("Say expected: true or false.")
        try:
            return self.part("behavior").answer(ident, body["expected"])
        except Refused as e:
            raise BadRequest(str(e)) from None

    # --- Attack trajectory and prediction ---

    def trajectory(self, campaign: str = "") -> dict[str, Any]:
        if not self.has("predictor"):
            return {"enabled": False}
        if campaign and not re.fullmatch(r"CMP-\d{4,8}", campaign):
            raise BadRequest("No such campaign.")
        out = self.telemetry.predictor.overview(campaign)
        if self.has("register"):
            detector, register = self.part("detector"), self.telemetry.register
            for c in out["campaigns"]:
                if c["id"] == campaign or not campaign and c is next((x for x in out["campaigns"] if x["active"]), out["campaigns"][0]):  # the one shown
                    whole = detector.campaign(c["id"]) or c
                    c["assets"] = register.involved(whole, detector)
        return {"enabled": True, **out}

    def timeline(self, campaign: str) -> dict[str, Any]:
        """Everything that happened in one campaign, in order: what the attacker did, what the SOC noticed, predicted and did."""
        if not re.fullmatch(r"CMP-\d{4,8}", campaign):
            raise BadRequest("No such campaign.")
        store = self.part("detector").store
        items: list[dict[str, Any]] = []
        for a in state.rows(store, """SELECT a.id, a.rule, a.name, a.severity, a.stage, a.first_time, a.last_time, a.hits, a.explanation, a.created,
                                             v.verdict, v.confidence FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ?""", campaign):
            items.append({"time": a["first_time"], "type": "alert", "title": f"{a['rule']} {a['name']}", "text": a["explanation"], "severity": a["severity"],
                          "stage": a["stage"], "id": a["id"], "verdict": a["verdict"], "confidence": a["confidence"], "hits": a["hits"]})
        for r in state.rows(store, "SELECT time, actor, action, target, outcome, result, approved_by FROM actions WHERE campaign = ?", campaign):
            items.append({"time": r["time"], "type": "action", "title": f"{r['action'].replace('_', ' ')} {r['target']}", "text": r["result"],
                          "actor": r["actor"], "outcome": r["outcome"], "approved_by": r["approved_by"]})
        if self.has("predictor"):
            for p in state.rows(store, "SELECT time, step, probability, rank, status, basis, hardening FROM predictions WHERE campaign = ? AND rank <= 3",
                                campaign):
                from .predict import BY_ID
                items.append({"time": p["time"], "type": "prediction", "title": f"Predicted next: {BY_ID[p['step']].title}", "text": p["basis"],
                              "probability": p["probability"], "rank": p["rank"], "outcome": p["status"], "hardening": json.loads(p["hardening"] or "[]")})
        if self.has("behavior"):
            for c in state.rows(store, "SELECT created, question, status, answer, outcome, forced FROM checks WHERE campaign = ?", campaign):
                items.append({"time": c["created"], "type": "check", "title": c["question"], "text": c["outcome"] or "", "outcome": c["answer"] or c["status"]})
        if self.has("activity"):
            for r in state.rows(store, "SELECT time, agent, sub_agent, kind, text FROM agent_activity WHERE campaign = ? AND kind IN ('report', 'handover') "
                                "ORDER BY number LIMIT 200", campaign):
                items.append({"time": r["time"], "type": "agent", "title": r["agent"], "text": r["text"], "outcome": r["kind"]})
        return {"campaign": campaign, "items": sorted(items, key=lambda i: seconds(i["time"]))}

    # --- Figures ---

    def resilience(self, minutes: int) -> dict[str, Any]:
        if not self.has("metrics"):
            return {"enabled": False}
        m = self.telemetry.metrics
        return {"enabled": True, **m.resilience(minutes if minutes in (15, 60, 180, 720) else 60), "speed": m.speed(), "deadlines": m.deadlines(),
                "services": sources.services(self.telemetry, minutes if minutes in (15, 60, 180, 720) else 60, m.attackers()),
                "recovery": self.telemetry.recovery.overview() if self.has("recovery") else None,
                "restarts": self.telemetry.restart.now() if self.has("restart") else None}

    def evaluation(self) -> dict[str, Any]:
        if not self.has("metrics"):
            return {"enabled": False}
        t = self.telemetry
        overview = t.metrics.overview()
        tried = t.arena.techniques() if t.arena else {}
        for s in overview["coverage"]["stages"]:
            for x in s["techniques"]:
                x["rounds"] = tried.get(x["technique"])
        known = {x["technique"] for s in overview["coverage"]["stages"] for x in s["techniques"]}
        overview["coverage"]["unwatched"] = [{"technique": k, **v} for k, v in sorted(tried.items()) if k not in known]
        return {"enabled": True, **overview, "funnel_day": t.metrics.recent_funnel(24 * 60), "by_source": sources.alerts_by_source(t.store, 7 * 1440),
                "outside_prediction": t.predictor.tactics.accuracy() if t.predictor else None, "arena": t.arena.overview() if t.arena else None,
                "scorecards": self._scorecards(), "readiness": self.readiness()}

    # --- Asset discovery, patching, recovery, the audit chain, the flood guard and the false-alarm model ---

    def _overview_of(self, name: str) -> dict[str, Any]:
        if not self.has(name):
            return {"enabled": False}
        return {"enabled": True, **getattr(self.telemetry, name).overview()}

    def assets_overview(self) -> dict[str, Any]:
        return self._overview_of("inventory")

    def patching_overview(self) -> dict[str, Any]:
        return self._overview_of("patcher")

    def recovery_overview(self) -> dict[str, Any]:
        return self._overview_of("recovery")

    def flood_overview(self) -> dict[str, Any]:
        return self._overview_of("guard")

    def _practice(self) -> dict[str, Any]:
        """The catch rate of the practice rounds, scored after each ended against the practice attackers' own log (outside the SOC)."""
        if not self.has("arena"):
            return {"rounds": []}
        rounds = [{"id": r["id"], "name": r["name"], "started": r["started"], "status": r["status"],
                   **{k: (r["score"] or {}).get(k) for k in ("truth_actions", "caught", "caught_share", "median_seconds_to_alert", "attacker_addresses",
                                                          "furthest_stage", "precision")}}
                  for r in self.telemetry.arena.overview()["rounds"] if str(r["name"] or "").startswith("Practice")]
        scored = [r for r in rounds if r["caught_share"] is not None]
        return {"rounds": rounds[:12], "caught_share": scored[0]["caught_share"] if scored else None,
                "average": round(sum(r["caught_share"] for r in scored) / len(scored), 1) if scored else None}

    def reposcan_overview(self) -> dict[str, Any]:
        return self._overview_of("reposcan")

    def operations_overview(self) -> dict[str, Any]:
        return self._overview_of("operations")

    def fallback_overview(self) -> dict[str, Any]:
        return self._overview_of("fallback")

    def fpmodel_overview(self) -> dict[str, Any]:
        return self._overview_of("fpmodel")

    def audit_overview(self) -> dict[str, Any]:
        if self.telemetry is None:
            return {"enabled": False}
        from . import audit
        return {"enabled": True, "chain": audit.verify(self.telemetry.store), "recent": audit.recent(self.telemetry.store),
                "events": self.telemetry.sealer.overview() if self.has("sealer") else None}

    def set_go_ahead(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person's choice: requests the SOC raised run as proposed when nobody answers in this many seconds (0: they wait for a person)."""
        if type(body.get("seconds")) is not int:
            raise BadRequest("Say seconds: 0 (off) or 30 to 3600.")
        try:
            return self.part("fallback").set_go_ahead(body["seconds"], "person")
        except Refused as e:
            raise BadRequest(str(e)) from None

    def set_patching(self, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body.get("paused"), bool):
            raise BadRequest("Say paused: true or false.")
        return self.part("patcher").set_paused(body["paused"], "person")

    # --- Applications and the way in ---

    def learning_overview(self) -> dict[str, Any]:
        return {"enabled": True, **self.telemetry.learning.overview()} if self.has("learning") else {"enabled": False}

    def decide_lesson(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person's yes or no to a proposal from the review of an attack. A yes is read by the agents of the next case."""
        if not isinstance(body.get("id"), str) or not isinstance(body.get("yes"), bool):
            raise BadRequest("Say which proposal, and yes: true or false.")
        try:
            return self.part("learning").decide(body["id"][:100], body["yes"])
        except ValueError as e:
            raise BadRequest(str(e)) from None

    def restart_overview(self) -> dict[str, Any]:
        return {"enabled": True, **self.telemetry.restart.overview()} if self.has("restart") else {"enabled": False}

    def restart(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """Only a person gets here: closing and cleaning everything, and opening what was proven, are each their yes."""
        part = self.part("restart")
        if body.get("sure") is not True:
            raise BadRequest("Confirm it first.")
        try:
            return {"begin": part.begin, "reopen": part.reopen, "cancel": part.cancel}[what]()
        except ValueError as e:
            raise BadRequest(str(e)) from None

    def applications_overview(self) -> dict[str, Any]:
        return ({"enabled": True, **self.telemetry.applications.overview(), "shown": self.shown_app, "since": self.shown_since, "real_only": self.real_only}
                if self.has("applications") else {"enabled": False})

    def azure_overview(self) -> dict[str, Any]:
        return {"enabled": True, **self.telemetry.azure.status()} if self.has("azure") else {"enabled": False}

    def azure_save(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person gives an Azure workspace's ID and turns the reading of its logs on or off."""
        try:
            out = self.part("azure").save(str(body.get("workspace", ""))[:60], body.get("on") is True)
        except ValueError as e:
            raise BadRequest(str(e)) from None
        if self.server is not None:
            self.server.record("azure_logs_" + ("on" if out["on"] else "off"), "127.0.0.1")
        return out

    def practice_data(self, what: str) -> dict[str, Any]:
        """A person starts or stops the practice customers and attackers."""
        if self.practice is None:
            raise BadRequest("Practice data is not for this start.")
        try:
            out = self.practice.start() if what == "start" else self.practice.stop()
        except ValueError as e:
            raise BadRequest(str(e)) from None
        if self.server is not None:
            self.server.record(f"practice_{what}", "127.0.0.1")
        return out

    def show_app(self, ident: str) -> dict[str, Any]:
        """A person chooses the one application whose data the SOC's counts, live stream and chart show, from now on (Start), or all of them
        (""). It changes only what is shown: every application stays guarded, and its events are stored and judged as before."""
        known = {a["id"] for a in self.part("applications").overview()["apps"]}
        if self.has("azure") and self.telemetry.azure.settings()["workspace"]:
            known.add(self.telemetry.azure.status()["app"])  # an Azure workspace's logs count as one application
        if ident and (not re.fullmatch(r"[a-z][a-z0-9-]{1,23}", ident) or ident not in known):
            raise BadRequest("There is no application with that name.")
        self.shown_app, self.shown_since = ident, time.time() if ident else 0.0
        if getattr(self.telemetry, "store", None) is not None:  # kept over a restart of the SOC
            state.put(self.telemetry.store, "shown_app", {"app": ident, "since": self.shown_since})
        return {"shown": ident, "since": self.shown_since}

    def applications(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person adds or takes out an application, or asks for a test, a check of its packages or one fix."""
        part, ident = self.part("applications"), str(body.get("id", ""))[:24]
        work = {"add": lambda: part.add(body), "remove": lambda: part.remove(ident), "deep": lambda: part.deep(ident),
                "packages": lambda: part.check_packages(ident), "fix": lambda: part.fix_package(ident, str(body.get("name", ""))[:100]),
                "repaired": lambda: part.repaired(ident, str(body.get("finding", ""))[:200], body.get("word") is True)}[what]
        try:
            return work()
        except (ValueError, Refused, ControlError) as e:
            raise BadRequest(str(e)) from None

    def clear_data(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person removes all the data, for a start from scratch (soc_app/fresh.py). Only possible when run.py started the SOC."""
        from . import fresh
        if self.server is None or not fresh.child():
            raise BadRequest("Only a SOC that run.py started can start again by itself. Stop it, move runs/ away and start it again.")
        try:
            done = fresh.ask(body, self.telemetry.applications if self.has("applications") else None, self.server.key, set(self.server._sessions),
                             self.server.shutdown)
        except ValueError as e:
            raise BadRequest(str(e)) from None
        self.again = True
        return done

    def pipeline_overview(self) -> dict[str, Any]:
        """The way of the data: what each source sent, what the preparation did to it, and what each filter left for the next."""
        if not self.has("applications"):
            return {"enabled": False}
        t = self.telemetry
        try:
            gate = {**t.responder.controls.call("gateway", "status").get("gate", {}), "since": (t.responder.gate() or {}).get("time", "")}
        except ControlError as e:
            gate = {"error": str(e)}
        return {"enabled": True, "intake": t.store.intake.overview(24), "funnel": t.metrics.recent_funnel(24 * 60), "gate": gate}

    def profile(self, source: str) -> dict[str, Any]:
        self.part("applications")
        return self.telemetry.store.intake.profile(source[:80])

    def register_overview(self) -> dict[str, Any]:
        if not self.has("register"):
            return {"enabled": False}
        register = self.telemetry.register
        asked = register.applications.asked(register.senders()["attack"]) if getattr(register, "applications", None) else {"apps": {}, "paths": []}
        return {"enabled": True, **register.overview(), "scan": self._overview_of("vulnscan"), "asked": asked}

    def claim_asset(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person puts an asset on the company's list. Kept in the audit trail like every other word of a person."""
        register = self.part("register")
        if not all(isinstance(body.get(k), str) for k in ("id", "owner", "importance")):
            raise BadRequest("Say which asset, its owner and its importance.")
        try:
            done = register.claim(body["id"][:200], body["owner"], body["importance"])
        except ValueError as e:
            raise BadRequest(str(e)) from None
        if self.has("responder"):
            self.telemetry.responder._record("person", "asset_claimed", done["id"], {}, "", "person", "done", f"Owner {done['owner']}, importance {done['importance']}.")
        return done

    def readiness_page(self) -> dict[str, Any]:
        """Everything the Readiness page shows, in one answer: before, during and after an attack."""
        if self.telemetry is None:
            return {"enabled": False}
        from . import artex
        t = self.telemetry
        speed = t.metrics.speed() if self.has("metrics") else {}
        return {"enabled": True, "patching": self.patching_overview(), "recovery": self.recovery_overview(), "assets": self.assets_overview(),
                "audit": self.audit_overview(), "flood": self.flood_overview(), "fpmodel": self.fpmodel_overview(),
                "fallback": self.fallback_overview(), "operations": self.operations_overview(), "reposcan": self.reposcan_overview(),
                "practice": self._practice(), "supplychain": self._overview_of("supplychain"), "egress": self._overview_of("egress"),
                "warning": {k: speed.get(k) for k in ("warning", "stopped_before_exploit", "reached_exploit")},
                "warning_campaigns": [c for c in speed.get("campaigns", []) if c.get("warning_seconds") is not None or c.get("stopped_before_exploit")][:20],
                "gateway": self._gateway_patches(), "artex": artex.coverage(t.store, self._artex_facts())}

    def artex_coverage(self) -> dict[str, Any]:
        if self.telemetry is None:
            return {"enabled": False}
        from . import artex
        return {"enabled": True, **artex.coverage(self.telemetry.store, self._artex_facts())}

    def _artex_facts(self) -> dict[str, Any]:
        """What the coverage map says only when it is so right now: which connectors are on, and how many marks are in force."""
        on = {c["tool"] for c in self.telemetry.connectors.saved.values() if c["on"]} if self.has("connectors") else set()
        return {"connected": on, "marks": self.telemetry.feed.in_force() if self.has("feed") else 0}

    def _gateway_patches(self) -> dict[str, Any]:
        if not self.has("responder"):
            return {}
        try:
            status = self.telemetry.responder.controls.call("gateway", "status")
        except Exception as e:  # noqa: BLE001  the gateway may be restarting
            return {"error": str(e)}
        return {"patches": status.get("patches", {}), "patchable": status.get("patchable", [])}

    def readiness(self) -> dict[str, Any]:
        """One line each for the parts that keep the SOC ahead of an attack."""
        t, out = self.telemetry, {}
        if self.has("recovery"):
            r = t.recovery.overview()
            out["recovery"] = {k: r.get(k) for k in ("met", "missed", "met_share", "median_seconds")}
        if self.has("patcher"):
            p = t.patcher.overview()
            out["patching"] = {k: p.get(k) for k in ("enabled", "closed_before_attack", "proven")}
        if self.has("inventory"):
            i = t.inventory.overview()
            out["assets"] = {"counts": i["counts"], "changes": len(i["changes"])}
        if self.has("fpmodel"):
            m = t.fpmodel.overview()["model"] or {}
            out["false_alarm_model"] = {"labels": m.get("labels"), "trusted": m.get("trusted"), "why_not": m.get("why_not"),
                                        "validation": m.get("validation")}
        out["audit"] = self.audit_overview().get("chain")
        return out

    # --- What the SOC hands to others: the dataset, its rules as Sigma, a campaign's indicators and report ---

    def dataset_overview(self) -> dict[str, Any]:
        if not self.has("dataset"):
            return {"enabled": False}
        return {"enabled": True, **self.telemetry.dataset.overview()}

    def dataset_build(self, body: dict[str, Any]) -> dict[str, Any]:
        minutes, kind = body.get("minutes", 0), body.get("format", "jsonl")
        if not isinstance(minutes, int) or isinstance(minutes, bool) or not 0 <= minutes <= 7 * 24 * 60 or kind not in ("jsonl", "csv"):
            raise BadRequest("Say minutes (0 for everything stored, a week at most) and format: jsonl or csv.")
        try:
            return self.part("dataset").build(minutes, kind)
        except Refused as e:
            raise BadRequest(str(e)) from None

    def export(self, what: str, query: dict[str, str]) -> tuple[str, str, Any]:
        """A file for the person to keep: its name, its type, and its content or where it is on disk."""
        from . import exports
        try:
            if what == "dataset":
                file = self.part("dataset").file(query.get("name", ""))
                return file.name, "text/csv" if file.suffix == ".csv" else "application/x-ndjson", file
            detector = self.part("detector")
            if what == "sigma":
                return "defender-soc-rules.sigma.yml", "text/yaml", exports.sigma(detector.rules).encode()
            campaign = query.get("campaign", "")
            if not re.fullmatch(r"CMP-\d{4,8}", campaign):
                raise BadRequest("No such campaign.")
            if what == "stix":
                return f"{campaign}.stix.json", "application/json", json.dumps(exports.stix(detector.store, detector, campaign), indent=2).encode()
            attackers = self.telemetry.metrics.attackers() if self.has("metrics") else set()
            text = exports.report(detector.store, detector, campaign, self.telemetry.responder, attackers)
            return f"{campaign}-incident-report.md", "text/markdown", text.encode()
        except Refused as e:
            raise BadRequest(str(e)) from None

    def rounds(self, what: str, ident: str, body: dict[str, Any]) -> dict[str, Any]:
        arena = self.part("arena")
        try:
            if what == "start":
                return arena.start(str(body.get("name", ""))[:80])
            if what == "end":
                return arena.end(ident)
            if not isinstance(body.get("text"), str):
                raise BadRequest("Send the attacker's log as text.")
            return arena.upload(ident, body["text"])
        except Refused as e:
            raise BadRequest(str(e)) from None

    # --- Cases, agents and the factory ---

    def _keep(self, run: Run) -> None:
        for old in [i for i, r in self.runs.items() if not r.active][:max(0, len(self.runs) - MAX_RUNS + 1)]:
            del self.runs[old]
        if len(self.runs) >= MAX_RUNS:
            raise BadRequest("Too many runs are open. Stop one first.")
        self.runs[run.id] = run

    def _phone(self) -> Any:
        try:
            return notify.load(self.phone_file, label="SOC")
        except (ValueError, TypeError):
            return None  # damaged phone settings must not stop the work

    def start_real_case(self, campaign: str) -> Run:
        """A run for a case on the real infrastructure. Called by the case desk, which checks the limits first."""
        run = Run(self.company, "realcase", campaign, True, {}, self.pace, self._phone())
        run.real = dict(self.real_case_parts)
        with self._lock:
            self._keep(run)
        run.start()
        return run

    def start_work(self, kind: str, target: str, options: dict[str, str]) -> Run:
        """The factory's work: create an agent, or write a detection rule. One at a time, because it is billed."""
        with self._lock:
            if any(r.active and r.kind in ("agent", "rule") for r in self.runs.values()):
                raise ValueError("The factory is already at work. Wait until it finishes, or stop it.")
            run = Run(self.company, kind, target, True, options, self.pace, None)
            run.real = dict(self.real_case_parts)
            self._keep(run)
        run.start()
        return run

    def start(self, body: dict[str, Any]) -> dict[str, str]:
        """A person asks the factory for an agent, in their own words."""
        if body.get("kind") != "agent" or not isinstance(body.get("target"), str) or not 20 <= len(body["target"].strip()) <= 600:
            raise BadRequest("Describe what the team is missing in 20 to 600 characters.")
        if self.has("activity") and self.telemetry.activity.over_budget():
            raise BadRequest("The AI budget for this hour is used up.")
        try:
            return {"id": self.start_work("agent", body["target"].strip(), {"requested_by": "A person"}).id}
        except ValueError as e:
            raise BadRequest(str(e)) from None

    def cost(self, terabytes: str = "", attacks: str = "") -> dict[str, Any]:
        if not self.has("economy"):
            return {"enabled": False}
        try:
            size, number = float(terabytes or 1), int(attacks or 50)
        except ValueError:
            raise BadRequest("Give the volume in terabytes and the attacks as numbers.") from None
        if not 0.001 <= size <= 100_000 or not 0 <= number <= 1_000_000:
            raise BadRequest("The volume goes from 0.001 to 100,000 TB, the attacks from 0 to 1,000,000.")
        try:
            in_use = ai.in_use()
        except (Exception, SystemExit):  # noqa: BLE001  a broken setting must not hide the page
            in_use = {"host": "", "sign_in": "", "roles": []}
        return {"enabled": True, **self.telemetry.economy.overview(size, number, self.models()), "in_use": in_use}

    def set_cost_limit(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person sets how many dollars a day the AI may cost."""
        economy, before = self.part("economy"), self.part("economy").limit()
        try:
            out = economy.set_limit(body.get("dollars"))
        except ValueError as e:
            raise BadRequest(str(e)) from None
        self.part("responder")._record("person", "ai_limit", "AI spending", {}, f"${before:.2f} to ${out['limit']:.2f} a day", "person", "done", "")
        return out

    def cases_overview(self) -> dict[str, Any]:
        if not self.has("desk"):
            return {"enabled": False}
        desk = self.telemetry.desk
        return {"enabled": True, "ai": self.models(), **desk.overview(),
                "runs": [{"id": r.id, "name": r.name, "kind": r.kind, "status": r.status, "started": r.started, "campaign": r.campaign}
                         for r in reversed(self.runs.values())]}

    def cases(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person opens a case, or turns automatic cases on or off. Both start billed AI work."""
        desk = self.part("desk")
        try:
            if what == "open":
                campaign = str(body.get("campaign", ""))
                if not re.fullmatch(r"CMP-\d{4,8}", campaign):
                    raise BadRequest("No such campaign.")
                return {"run": desk.open(campaign, "person").id}
            if not isinstance(body.get("auto"), bool):
                raise BadRequest("Say auto: true or false.")
            if not isinstance(body.get("unclear"), (bool, type(None))):
                raise BadRequest("Say unclear: true or false.")
            return desk.set_auto(body["auto"], body.get("unclear"))
        except Refused as e:
            raise BadRequest(str(e)) from None

    def supervisor(self) -> dict[str, Any]:
        if not self.has("supervisor"):
            return {"enabled": False}
        return {"enabled": True, **self.telemetry.supervisor.overview()}

    def supervise(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        supervisor = self.part("supervisor")
        if what == "auto":
            if not isinstance(body.get("auto"), bool):
                raise BadRequest("Say auto: true or false.")
            return {"auto": supervisor.set_auto(body["auto"])["auto"]}
        gap = body.get("gap")
        if not isinstance(gap, str) or not re.fullmatch(r"[\w:/.-]{3,120}", gap):
            raise BadRequest("Say which gap.")
        if what == "dismiss":
            supervisor.dismiss(gap)
            return {"ok": True}
        try:
            return {"run": supervisor.fill(gap).id}
        except ValueError as e:
            raise BadRequest(str(e)) from None

    def _scorecards(self) -> dict[str, Any]:
        return self.telemetry.activity.scorecards() if self.has("activity") else {}

    def agents(self) -> dict[str, Any]:
        """Every agent: where it came from, what it may use, who it hands to, what it is doing now, and what it has really done."""
        repo, now, cards = self.company.repository, self.company.now(), self._scorecards()
        charter, made = repo.charter, {e["spec"]["name"]: e for e in repo.created}
        idle = {"state": "standby", "helper": "", "text": "", "steps": 0, "where": "", "run": ""}
        titles = {s.name: s.title for s in repo.specs}
        show = lambda title: {"now": now.get(title, idle), "record": cards.get(title)}  # noqa: E731
        return {
            "phases": [{"id": p.id, "title": p.title, "outcome": p.outcome, "next": p.next} for p in charter.phases],
            "orchestrator": {"title": TITLE, "mission": MISSION, **show(TITLE)},
            "supervisor": {"title": SUPERVISOR[0], "mission": SUPERVISOR[1], **show(SUPERVISOR[0])},
            "factory": [{"title": t, "mission": m, **show(t)} for t, m in FACTORY.items()],
            "agents": [{"name": s.name, "title": s.title, "phase": charter.phase_of(s), "mission": s.mission, **show(s.title),
                        "uses": [c.outcome for c in charter.capabilities if c.id in s.capabilities],
                        "hands_to": [titles[h] for h in s.handoffs_to if h in titles],
                        "created": {k: made[s.name].get(k) for k in ("need", "requested_by", "time", "gap", "models", "supports")}
                        | {"worth": self.telemetry.activity.worth(s.title, made[s.name]["time"]) if self.has("activity") else None} if s.name in made else None,
                        "sub_agents": [{"title": x.title, "mission": x.mission,
                                        "tools": [{"name": t, "use": CATALOG[t].description, "approval": CATALOG[t].needs_approval} for t in x.tools]}
                                       for x in s.sub_agents]}
                       for s in repo.specs],
            "handovers": self.telemetry.activity.handovers() if self.has("activity") else [],
            "activity": self.telemetry.activity.recent(60) if self.has("activity") else [],
            "ai": {**self.models(), "usage": self.telemetry.activity.usage() if self.has("activity") else None},
            "supervision": self.supervisor(),
        }

    def activity(self, after: int, run: str) -> dict[str, Any]:
        if not self.has("activity"):
            return {"rows": []}
        return {"rows": self.telemetry.activity.recent(200, run if re.fullmatch(r"[0-9a-f]{32}", run) else "", after)}

    def retire(self, body: dict[str, Any]) -> dict[str, bool]:
        if not isinstance(body.get("name"), str) or not self.company.repository.retire(body["name"]):
            raise BadRequest("Only agents that agents created can be removed.")
        return {"ok": True}

    # --- Response ---

    def response_overview(self) -> dict[str, Any]:
        if not self.has("responder"):
            return {"enabled": False}
        fallback = getattr(self.telemetry, "fallback", None)
        responder = self.telemetry.responder
        return {"enabled": True, **responder.overview(), "go_ahead_after": fallback.overview()["go_ahead_after"] if fallback else 0,
                "autonomous": responder.autonomous()}

    def response(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person's decision on the Response page. Their explicit yes is the approval."""
        responder = self.part("responder")
        try:
            if what == "approve_plan":
                return responder.approve_plan(str(body.get("sha256", "")))
            if what == "withdraw_plan":
                responder.withdraw_plan()
                return {"ok": True}
            if what == "act":
                return responder.act(str(body.get("action", "")), body.get("args"))
            if what == "autonomous":
                if not isinstance(body.get("on"), bool):
                    raise BadRequest("Say on: true or false.")
                return responder.set_autonomous(body["on"])
            if what == "kill":
                if not isinstance(body.get("on"), bool):
                    raise BadRequest("Say on: true or false.")
                return responder.set_kill_switch(body["on"], str(body.get("reason", ""))[:200])
            if what == "shield":
                return responder.set_shield(str(body.get("mode", "")))
            if what == "gate":
                return responder.set_gate(str(body.get("mode", "")))
            if what == "undo":
                if type(body.get("number")) is not int:
                    raise BadRequest("Say which action, by its number.")
                return responder.undo(body["number"])
            if not isinstance(body.get("approve"), bool):
                raise BadRequest("Say approve: true or false.")
            return responder.decide(what, body["approve"])
        except Refused as e:
            raise BadRequest(str(e)) from None

    # --- Settings: the connected tools and the indicator feed ---

    def connectors_overview(self) -> dict[str, Any]:
        out = self._overview_of("connectors")
        if out["enabled"]:
            out["collector_port"] = self.telemetry.collector.server_port if self.telemetry.collector else None
        return out

    def connect(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person connects, tests, turns on or off, or removes a tool, or asks for an action in one (which then waits for a yes)."""
        connectors, ident = self.part("connectors"), str(body.get("id", ""))
        try:
            if what == "save":
                return connectors.save(body)
            if what == "test":
                return connectors.test(ident)
            if what == "switch":
                if not isinstance(body.get("on"), bool):
                    raise BadRequest("Say on: true or false.")
                return connectors.switch(ident, body["on"])
            if what == "remove":
                return connectors.remove(ident)
            if what == "sync":
                return {"done": connectors.sync(ident, force=True)}
            return connectors.ask(body)
        except Refused as e:
            raise BadRequest(str(e)) from None

    def indicators_overview(self) -> dict[str, Any]:
        return self._overview_of("feed")

    def indicators(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        from .indicators import NotAMark, from_stix
        feed = self.part("feed")
        if what == "remove":
            if type(body.get("number")) is not int or not feed.remove(body["number"]):
                raise BadRequest("There is no such mark.")
            return {"ok": True}
        if what == "import":
            marks = from_stix(body.get("bundle"))
            if not marks:
                raise BadRequest("No indicator in this bundle has a pattern the feed understands: an address, host, URL, SHA-256 or user agent.")
            return feed.add_many(marks, "an imported bundle", by="person")
        try:
            return feed.add(str(body.get("kind", "")), body.get("value"), "a person", str(body.get("note", "")), by="person")
        except NotAMark as e:
            raise BadRequest(str(e)) from None

    # --- Phone ---

    def phone_setup(self, body: dict[str, Any]) -> dict[str, str]:
        """Use the saved topic, or the one given, or make up a private one."""
        topic = body.get("topic") or None
        if topic is not None and not isinstance(topic, str):
            raise BadRequest("Not a valid topic.")
        try:
            saved = notify.load(self.phone_file)
            if saved is None or (topic and topic != saved.topic):
                saved = notify.save(self.phone_file, topic, saved.server if saved else "https://ntfy.sh")
        except (ValueError, TypeError) as e:
            raise BadRequest(str(e))
        return {"topic": saved.topic, "server": saved.server}

    def phone_test(self) -> dict[str, bool]:
        phone = notify.load(self.phone_file, label="SOC")
        if phone is None:
            raise BadRequest("Set up phone alerts first.")
        try:
            phone.send("Test message", "Phone alerts from your SOC are working.", "low")
        except urllib.error.HTTPError as e:
            raise BadRequest(f"The ntfy server refused the message (code {e.code}).")
        except OSError:
            raise BadRequest("The ntfy server could not be reached from this computer. A company network may be blocking it.")
        return {"ok": True}

    # --- Runs ---

    def events(self, id: str, after: int) -> dict[str, Any]:
        run = self._run(id)
        status = run.status  # read first, so a finished status never hides a later event
        return {"status": status, "name": run.name, "kind": run.kind, "events": run.events[max(0, after):]}

    def answer(self, id: str, body: dict[str, Any]) -> dict[str, bool]:
        if not isinstance(body.get("question"), str) or not isinstance(body.get("yes"), bool):
            raise BadRequest("Not a valid answer.")
        if not self._run(id).answer(body["question"], body["yes"]):
            raise BadRequest("This question was already answered.")
        return {"ok": True}

    def stop(self, id: str) -> dict[str, bool]:
        self._run(id).stop()
        return {"ok": True}

    def _run(self, id: str) -> Run:
        if id not in self.runs:
            raise BadRequest("This run no longer exists.")
        return self.runs[id]


GET = {"/api/overview": "overview", "/api/pulse": "pulse", "/api/glance": "glance", "/api/agents": "agents", "/api/telemetry": "telemetry_overview",
       "/api/detection": "detection_overview", "/api/response": "response_overview", "/api/cases": "cases_overview", "/api/signals": "signals",
       "/api/entities": "entities", "/api/evaluation": "evaluation", "/api/supervisor": "supervisor",
       "/api/dataset": "dataset_overview", "/api/assets": "assets_overview", "/api/patching": "patching_overview",
       "/api/recovery": "recovery_overview", "/api/audit": "audit_overview", "/api/fpmodel": "fpmodel_overview", "/api/flood": "flood_overview", "/api/fallback": "fallback_overview", "/api/operations": "operations_overview", "/api/reposcan": "reposcan_overview",
       "/api/readiness": "readiness_page", "/api/artex": "artex_coverage", "/api/connectors": "connectors_overview",
       "/api/indicators": "indicators_overview", "/api/register": "register_overview", "/api/applications": "applications_overview", "/api/azure": "azure_overview",
       "/api/pipeline": "pipeline_overview", "/api/learning": "learning_overview", "/api/restart": "restart_overview"}
EXPORTS = {"/api/dataset/file": "dataset", "/api/export/sigma": "sigma", "/api/export/stix": "stix", "/api/export/report": "report"}


class Handler(BaseHTTPRequestHandler):
    server: "Server"
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "SOC", ""  # no program or version for an attacker to look up
    timeout = 30

    def _ours(self) -> bool:
        """Refuse other websites, which could otherwise reach a server on this computer."""
        return self.headers.get("Host", "") in self.server.names

    def _signed_in(self) -> bool:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return False
        return SESSION in cookie and self.server.has_session(cookie[SESSION].value)

    def _not_signed_in(self, path: str) -> None:
        self.server.record("unauthenticated_request", self.client_address[0], method=self.command, path=path[:200])
        self._json({"error": "Signed out. Open the sign-in link shown in the window where the SOC was started."}, 401)

    def _sign_in(self, query: dict[str, str]) -> None:
        """The link printed at start: /signin?key=... It gives this browser a session."""
        address = self.client_address[0]
        if self.server.paused():
            self.server.record("signin_paused", address)
            return self._send(b"Too many failed sign-ins. Wait a minute.", "text/plain", 429)
        if not hmac.compare_digest(query.get("key", "").encode(), self.server.key.encode()):
            self.server.failed_signin(address)
            return self._send(b"This sign-in link is not valid. Use the one shown where the SOC was started.", "text/plain", 403)
        session = self.server.new_session()
        self.server.record("signin", address)
        self.extra_headers = [("Set-Cookie", f"{SESSION}={session}; Path=/; HttpOnly; SameSite=Strict"), ("Location", "/")]
        self._send(b"", "text/plain", 303)

    def do_GET(self) -> None:
        if not self._ours():
            self.server.record("refused_other_website", self.client_address[0], host=self.headers.get("Host", "")[:100])
            return self._json({"error": "Refused."}, 403)
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        number = lambda name: int(query.get(name, "0")) if query.get(name, "0").isdecimal() else 0  # noqa: E731
        app = self.server.app
        if url.path == "/signin":
            return self._sign_in(query)
        if url.path.startswith("/api/") and not self._signed_in():
            return self._not_signed_in(url.path)
        if url.path in GET:
            self._answer(getattr(app, GET[url.path]))
        elif url.path in EXPORTS:
            self._download(lambda: app.export(EXPORTS[url.path], query))
        elif url.path == "/api/telemetry/events":
            self._answer(lambda: app.telemetry_events(query))
        elif url.path == "/api/detection/alerts":
            self._answer(lambda: app.detection_alerts(query.get("campaign", ""), number("after")))
        elif url.path == "/api/detection/replay":
            self._answer(lambda: app.detection_replay(query.get("rule", "")))
        elif url.path == "/api/cost":
            self._answer(lambda: app.cost(query.get("terabytes", ""), query.get("attacks", "")))
        elif url.path == "/api/pipeline/profile":
            self._answer(lambda: app.profile(query.get("source", "")))
        elif url.path == "/api/entities/one":
            self._answer(lambda: app.entity(query.get("name", "")))
        elif url.path == "/api/trajectory":
            self._answer(lambda: app.trajectory(query.get("campaign", "")))
        elif url.path == "/api/trajectory/timeline":
            self._answer(lambda: app.timeline(query.get("campaign", "")))
        elif url.path == "/api/resilience":
            self._answer(lambda: app.resilience(number("minutes")))
        elif url.path == "/api/activity":
            self._answer(lambda: app.activity(number("after"), query.get("run", "")))
        elif m := re.fullmatch(r"/api/runs/(\w+)", url.path):
            self._answer(lambda: app.events(m[1], number("after")))
        elif url.path.startswith("/api/"):
            self._json({"error": "Not found."}, 404)
        else:
            self._file(url.path)

    def do_POST(self) -> None:
        self.close_connection = True  # a refused request may leave an unread body behind
        origin, path = self.headers.get("Origin"), urlsplit(self.path).path
        # Browsers always send Origin with a POST, so other websites cannot change anything here.
        if not self._ours() or origin not in {f"http://{n}" for n in self.server.names}:
            self.server.record("refused_request", self.client_address[0], path=path[:200], origin=(origin or "")[:100])
            return self._json({"error": "Refused."}, 403)
        if not self._signed_in():
            return self._not_signed_in(path)
        if self.headers.get_content_type() != "application/json":
            return self._json({"error": "Send JSON."}, 415)
        size = self.headers.get("Content-Length", "")
        truth = re.fullmatch(r"/api/rounds/(R-\d{3,6})/truth", path)
        most = MAX_TRUTH if truth or path == "/api/indicators/import" else MAX_SETTINGS if path == "/api/connectors/save" else MAX_BODY
        if not size.isdecimal() or int(size) > most:
            return self._json({"error": "Too large."}, 413)
        try:
            body = json.loads(self.rfile.read(int(size)) or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._json({"error": "Not valid JSON."}, 400)
        app = self.server.app
        if path == "/api/runs":
            self._answer(lambda: app.start(body))
        elif path == "/api/agents/retire":
            self._answer(lambda: app.retire(body))
        elif path == "/api/phone":
            self._answer(lambda: app.phone_setup(body))
        elif path == "/api/phone/test":
            self._answer(app.phone_test)
        elif path in ("/api/response/plan/approve", "/api/response/plan/withdraw"):
            self._answer(lambda: app.response(path.rsplit("/", 1)[1] + "_plan", body))
        elif path in ("/api/response/act", "/api/response/kill", "/api/response/undo", "/api/response/shield", "/api/response/gate",
                      "/api/response/autonomous"):
            self._answer(lambda: app.response(path.rsplit("/", 1)[1], body))
        elif path in ("/api/cases/open", "/api/cases/auto"):
            self._answer(lambda: app.cases(path.rsplit("/", 1)[1], body))
        elif path in ("/api/supervisor/fill", "/api/supervisor/auto", "/api/supervisor/dismiss"):
            self._answer(lambda: app.supervise(path.rsplit("/", 1)[1], body))
        elif m := re.fullmatch(r"/api/connectors/(save|test|switch|remove|sync|act)", path):
            self._answer(lambda: app.connect(m[1], body))
        elif m := re.fullmatch(r"/api/indicators/(add|remove|import)", path):
            self._answer(lambda: app.indicators(m[1], body))
        elif path == "/api/data/clear":
            self._answer(lambda: app.clear_data(body))
        elif m := re.fullmatch(r"/api/applications/(add|remove|deep|packages|fix|repaired)", path):
            self._answer(lambda: app.applications(m[1], body))
        elif path == "/api/azure/save":
            self._answer(lambda: app.azure_save(body))
        elif m := re.fullmatch(r"/api/practice/(start|stop)", path):
            self._answer(lambda: app.practice_data(m[1]))
        elif path == "/api/applications/show":
            self._answer(lambda: app.show_app(str(body.get("id", ""))[:24]))
        elif path == "/api/learning/decide":
            self._answer(lambda: app.decide_lesson(body))
        elif m := re.fullmatch(r"/api/restart/(begin|reopen|cancel)", path):
            self._answer(lambda: app.restart(m[1], body))
        elif path == "/api/cost/limit":
            self._answer(lambda: app.set_cost_limit(body))
        elif path == "/api/register/claim":
            self._answer(lambda: app.claim_asset(body))
        elif path == "/api/response/patching":
            self._answer(lambda: app.set_patching(body))
        elif path == "/api/response/go-ahead":
            self._answer(lambda: app.set_go_ahead(body))
        elif m := re.fullmatch(r"/api/detection/rules/(DET-S\d{2,4})", path):
            self._answer(lambda: app.decide_rule(m[1], body))
        elif path == "/api/signals/verdict":
            self._answer(lambda: app.say_verdict(body))
        elif m := re.fullmatch(r"/api/checks/(CHK-\d{5,8})", path):
            self._answer(lambda: app.answer_check(m[1], body))
        elif path == "/api/dataset/build":
            self._answer(lambda: app.dataset_build(body))
        elif path == "/api/rounds/start":
            self._answer(lambda: app.rounds("start", "", body))
        elif m := re.fullmatch(r"/api/rounds/(R-\d{3,6})/(end|truth)", path):
            self._answer(lambda: app.rounds(m[2], m[1], body))
        elif m := re.fullmatch(r"/api/response/requests/(REQ-\d{5,8})", path):
            self._answer(lambda: app.response(m[1], body))
        elif m := re.fullmatch(r"/api/runs/(\w+)/(answer|stop)", path):
            self._answer(lambda: app.answer(m[1], body) if m[2] == "answer" else app.stop(m[1]))
        else:
            self._json({"error": "Not found."}, 404)

    def _answer(self, work: Any) -> None:
        try:
            self._json(work())
        except BadRequest as e:
            self._json({"error": str(e)}, 400)

    def _file(self, path: str) -> None:
        file = (DIST / path.lstrip("/")).resolve()
        if not file.is_relative_to(DIST) or not file.is_file():
            if Path(path).suffix:
                return self._json({"error": "Not found."}, 404)
            file = DIST / "index.html"
        kind = {".js": "text/javascript", ".css": "text/css"}.get(file.suffix) or mimetypes.guess_type(file.name)[0]
        self._send(file.read_bytes(), kind or "application/octet-stream", 200)

    def _json(self, value: Any, status: int = 200) -> None:
        self._send(json.dumps(value, default=str).encode(), "application/json", status)

    def _download(self, work: Any) -> None:
        try:
            name, kind, content = work()
        except BadRequest as e:
            return self._json({"error": str(e)}, 400)
        self.extra_headers = [("Content-Disposition", f'attachment; filename="{name}"')]
        if isinstance(content, bytes):
            return self._send(content, kind, 200)
        self._head(kind, 200, content.stat().st_size)  # a dataset can be large: it goes out in pieces, never whole in memory
        with content.open("rb") as file:
            shutil.copyfileobj(file, self.wfile, 1 << 16)

    def _send(self, body: bytes, kind: str, status: int) -> None:
        self._head(kind, status, len(body))
        self.wfile.write(body)

    def _head(self, kind: str, status: int, length: int) -> None:
        self.send_response(status)
        for name, value in self.__dict__.pop("extra_headers", []):  # one connection can carry several requests
            self.send_header(name, value)
        self.send_header("Content-Type", f"{kind}; charset=utf-8" if kind.startswith(("text/", "application/json")) else kind)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", POLICY)
        self.send_header("Referrer-Policy", "no-referrer")  # the sign-in link carries the key: never passed on
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass  # the page asks several times a second, so a log would only be noise


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows, reuse would let two servers share one port

    def __init__(self, port: int, app: App, key: str | None = None):
        super().__init__(("127.0.0.1", port), Handler)
        self.app = app
        self.names = {f"{host}:{self.server_port}" for host in ("localhost", "127.0.0.1")}
        self.key = key or secrets.token_urlsafe(24)  # new at every start; printed only in the window that started the SOC
        self._sessions: set[str] = set()
        self._failures: deque[float] = deque()
        self._lock = threading.Lock()
        self.access_log = app.company.folder / "soc_access.jsonl"  # the SOC's own front door, for its monitoring

    @property
    def signin_link(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/signin?key={self.key}"

    def new_session(self) -> str:
        session = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions.add(session)
        return session

    def has_session(self, value: str) -> bool:
        with self._lock:
            return any(hmac.compare_digest(value.encode(), s.encode()) for s in self._sessions)

    def failed_signin(self, address: str) -> None:
        with self._lock:
            self._failures.append(time.time())
        self.record("signin_failed", address)

    def paused(self) -> bool:
        with self._lock:
            while self._failures and self._failures[0] < time.time() - 60:
                self._failures.popleft()
            return len(self._failures) >= MAX_FAILED_SIGNINS

    def record(self, kind: str, address: str, **details: str) -> None:
        """Security events at the SOC's own front door: written to a file, and stored with every other event, so the SOC's
        rules watch the SOC too. Never the key or a session value."""
        event = {"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "component": "soc", "kind": kind,
                 "client_address": address, **details}
        try:
            with self._lock:
                self.access_log.parent.mkdir(parents=True, exist_ok=True)
                with self.access_log.open("a", encoding="utf-8") as out:
                    out.write(json.dumps(event) + "\n")
        except OSError:
            pass  # the SOC keeps working without its log
        telemetry = self.app.telemetry
        if telemetry is not None and kind != "unauthenticated_request":  # a page left open after a restart asks often; the file has those
            try:
                telemetry.store.add([{**event, "uid": f"soc-{uuid.uuid4().hex}"}])
            except Exception:  # noqa: BLE001  the store may be closing
                pass

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)  # a closed browser tab is not an error
