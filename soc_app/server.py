"""The web server: the built React files, plus a small JSON API.

It uses only the Python standard library and listens on this computer only. Other programs on this
computer can reach it too, so every API request needs a signed-in session: the person signs in with
the link printed when the SOC starts. Requests that change anything must also come from the
application's own page. The one exception is /ingest, for the simulated Live Defense.
"""

import hmac
import json
import mimetypes
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
from collections import OrderedDict, deque
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from soc_factory import notify
from soc_factory.demo import SCRIPTS
from soc_factory.llm import models as azure_models
from soc_factory.orchestrator import MISSION, TITLE
from soc_factory.tools import CATALOG, Environment, Refused

from .attack import SCENARIO
from .live import LIVE, Full
from .response import seconds
from .runs import FACTORY, ROOT, Company, Run, Stopped
from .specialists import NEEDS
from .telemetry import COMPONENTS, Telemetry
from .usecases import USE_CASES

DIST = ROOT / "web" / "dist"
MAX_BODY, MAX_INGEST, MAX_RUNS, PAGE = 10_000, 50_000, 30, 100
SESSION = "soc_session"
MAX_FAILED_SIGNINS = 20  # a minute; after that, sign-in pauses for a minute
# Tables people may browse. `implants` and the answers stay out, as they would spoil the demo.
TABLES = {"logs": "Log events", "assets": "Computers and accounts", "weaknesses": "Weaknesses", "detections": "Detection rules",
          "indicators": "Threat intelligence"}
POLICY = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
          "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


class BadRequest(Exception):
    pass


class App:
    """What the API does, without the web part."""

    def __init__(self, pace: float = 0.7, company: Company | None = None, phone_file: Path = ROOT / "local" / "ntfy.json",
                 telemetry: Telemetry | None = None):
        self.company, self.pace, self.phone_file, self.telemetry = company or Company(), pace, phone_file, telemetry
        self.real_case_parts: dict[str, Any] = {}  # store, detector, responder, folder and finished, set where the SOC starts
        self.runs: OrderedDict[str, Run] = OrderedDict()
        self._lock = threading.Lock()
        self._tables = {name: self._rows(name) for name in TABLES}

    def _rows(self, name: str) -> list[dict[str, str]]:
        table = self.company.data[name]
        rows = [{"name": k, **v} for k, v in table.items()] if isinstance(table, dict) else table
        return [{k: ", ".join(map(str, v)) if isinstance(v, list) else str(v) for k, v in row.items()} for row in rows]

    def overview(self) -> dict[str, Any]:
        charter, data = self.company.charter, self.company.data
        try:
            live = list(dict.fromkeys(m.title or m.name for r in ("agents", "reviewer") for m in azure_models(r)))
        except (Exception, SystemExit):
            live = []
        return {
            "phases": [{"id": p.id, "title": p.title, "outcome": p.outcome} for p in charter.phases],
            "use_cases": [{"id": u.id, "phase": u.phase, "title": u.title, "problem": u.problem, "agent": self.company.agents[u.agent].title,
                           "options": u.options} for u in USE_CASES.values()],
            "scenario": {"id": SCENARIO.id, "title": SCENARIO.title, "problem": SCENARIO.problem, "options": SCENARIO.options},
            "live": {"id": LIVE.id, "title": LIVE.title, "problem": LIVE.problem, "options": LIVE.options},
            "needs": [{"id": i, "title": n["plan"].title, "need": n["need"]} for i, n in NEEDS.items()],
            "agents": len(self.company.specs), "sub_agents": sum(len(s.sub_agents) for s in self.company.specs),
            "phone": self.phone_file.exists(),
            "alerts": [{"id": i, **a, "scripted": i in SCRIPTS} for i, a in Environment(data).alerts.items()],
            "tables": [{"id": i, "title": t, "rows": len(self._tables[i])} for i, t in TABLES.items()],
            "live_models": live,
            "telemetry": self.telemetry is not None,
        }

    def telemetry_overview(self) -> dict[str, Any]:
        if self.telemetry is None:
            return {"enabled": False}
        return self.telemetry.overview()

    def telemetry_events(self, query: dict[str, str]) -> dict[str, Any]:
        if self.telemetry is None:
            raise BadRequest("Telemetry is off. Start the SOC with the infrastructure: python run.py")
        component, kind = query.get("component", ""), query.get("kind", "")
        if component and component not in COMPONENTS or kind and not re.fullmatch(r"[a-z_]{1,40}", kind):
            raise BadRequest("No such component or kind.")
        number = lambda name: int(query[name]) if query.get(name, "").isdecimal() else 0  # noqa: E731
        return self.telemetry.store.search(query.get("q", "")[:200], component, kind, min(number("page"), 10_000), 100, number("after"))

    def pulse(self) -> dict[str, Any]:
        """A small live summary for the page's status strip and the Overview, read from the SOC's own database. Event content is
        untrusted: it is sent as data and shown as text."""
        if self.telemetry is None:
            return {"enabled": False}
        store, detector, responder = self.telemetry.store, self.telemetry.detector, self.telemetry.responder
        now = time.time()
        rows = lambda sql, *args: [dict(r) for r in store.db.execute(sql, args)]  # noqa: E731
        with store.lock:
            out: dict[str, Any] = {
                "enabled": True,
                "events": store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "last_minute": store.db.execute("SELECT COUNT(*) FROM events WHERE received >= ?", (now - 60,)).fetchone()[0],
                "recent": rows("SELECT id, time, component, kind, client_address, username, path, status FROM events WHERE kind != 'heartbeat' "
                               "ORDER BY id DESC LIMIT 16"),
            }
            if detector:
                out["alerts"] = store.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                out["latest_alerts"] = rows("SELECT id, rule, name, severity, stage, campaign, last_time FROM alerts ORDER BY updated DESC LIMIT 6")
                out["campaigns"] = rows("SELECT id, severity, stages, status, last_time FROM campaigns WHERE status NOT IN ('joined', 'closed') "
                                        "ORDER BY number DESC LIMIT 5")
            if responder:
                out["actions"] = rows("SELECT number, time, actor, action, target, outcome, approved_by FROM actions ORDER BY number DESC LIMIT 8")
                out["waiting"] = store.db.execute("SELECT COUNT(*) FROM requests WHERE status = 'waiting'").fetchone()[0]
        for c in out.get("campaigns", []):
            c["stages"] = json.loads(c["stages"])
        out["sensors"] = [{"component": s["component"], "title": s["title"], "state": s["state"]} for s in store.sensors()]
        if responder:
            out["plan_approved"] = responder.approval() is not None
            try:
                out["blocked"] = len(responder.controls.call("gateway", "status")["blocks"])
            except Exception:  # noqa: BLE001  the gateway may be restarting; the strip shows it as unknown
                out["blocked"] = None
        recent = [c for c in out.get("campaigns", []) if c["last_time"] and now - seconds(c["last_time"]) < 30 * 60]
        order = ("low", "medium", "high", "critical")
        out["threat"] = max((c["severity"] for c in recent), key=order.index, default="calm")
        return out

    def _detector(self) -> Any:
        detector = self.telemetry and self.telemetry.detector
        if not detector:
            raise BadRequest("Detection is off. Start the SOC with the infrastructure: python run.py")
        return detector

    def detection_overview(self) -> dict[str, Any]:
        if not (self.telemetry and self.telemetry.detector):
            return {"enabled": False}
        return {"enabled": True, **self.telemetry.detector.overview()}

    def detection_alerts(self, campaign: str, after: int) -> dict[str, Any]:
        """Alerts, newest first, each with the events that are its evidence."""
        if campaign and not re.fullmatch(r"CMP-\d{4,8}", campaign):
            raise BadRequest("No such campaign.")
        detector = self._detector()
        alerts = detector.alerts(campaign, after, 100 if campaign else 200)
        if campaign:
            for a in alerts:
                a["events"] = detector.evidence(a["evidence"])
        return {"alerts": alerts}

    def detection_replay(self, rule: str) -> dict[str, Any]:
        try:
            return self._detector().replay(rule[:20])
        except KeyError:
            raise BadRequest("No such rule.") from None

    def start_real_case(self, campaign: str) -> Run:
        """A run for a case on the real infrastructure. Called by the case desk, which checks the limits first."""
        try:
            phone = notify.load(self.phone_file, label="REAL")
        except (ValueError, TypeError):
            phone = None  # damaged phone settings must not stop a case; the Phone page says so
        run = Run(self.company, "realcase", campaign, True, {}, 0, phone)
        run.name, run.real = f"Real case {campaign}", dict(self.real_case_parts)
        with self._lock:
            for old in [i for i, r in self.runs.items() if not r.active][:max(0, len(self.runs) - MAX_RUNS + 1)]:
                del self.runs[old]
            self.runs[run.id] = run
        run.start()
        return run

    def cases_overview(self) -> dict[str, Any]:
        desk = self.telemetry and self.telemetry.desk
        if not desk:
            return {"enabled": False}
        return {"enabled": True, "live_models": self.overview()["live_models"], **desk.overview()}

    def cases(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person opens a case, or turns automatic cases on or off. Both start billed AI work."""
        desk = self.telemetry and self.telemetry.desk
        if not desk:
            raise BadRequest("Cases on the real infrastructure need the infrastructure: python run.py")
        try:
            if what == "open":
                campaign = str(body.get("campaign", ""))
                if not re.fullmatch(r"CMP-\d{4,8}", campaign):
                    raise BadRequest("No such campaign.")
                return {"run": desk.open(campaign, "person").id}
            if not isinstance(body.get("auto"), bool):
                raise BadRequest("Say auto: true or false.")
            return desk.set_auto(body["auto"])
        except Refused as e:
            raise BadRequest(str(e)) from None

    def _responder(self) -> Any:
        responder = self.telemetry and self.telemetry.responder
        if not responder:
            raise BadRequest("Response is off. Start the SOC with the infrastructure: python run.py")
        return responder

    def response_overview(self) -> dict[str, Any]:
        if not (self.telemetry and self.telemetry.responder):
            return {"enabled": False}
        return {"enabled": True, **self.telemetry.responder.overview()}

    def response(self, what: str, body: dict[str, Any]) -> dict[str, Any]:
        """A person's decision on the Response page. Their explicit yes is the approval."""
        responder = self._responder()
        try:
            if what == "approve_plan":
                return responder.approve_plan(str(body.get("sha256", "")))
            if what == "withdraw_plan":
                responder.withdraw_plan()
                return {"ok": True}
            if what == "act":
                return responder.act(str(body.get("action", "")), body.get("args"))
            if not isinstance(body.get("approve"), bool):
                raise BadRequest("Say approve: true or false.")
            return responder.decide(what, body["approve"])
        except Refused as e:
            raise BadRequest(str(e)) from None

    def repository(self) -> dict[str, Any]:
        """Every agent, where it came from and what it is doing now."""
        repo, now = self.company.repository, self.company.now()
        charter, made = repo.charter, {e["spec"]["name"]: e for e in repo.created}
        idle = {"state": "standby", "helper": "", "text": "", "steps": 0, "where": ""}
        return {
            "orchestrator": {"title": TITLE, "mission": MISSION, "now": now.get(TITLE, idle)},
            "factory": [{"title": t, "mission": m, "now": now.get(t, idle)} for t, m in FACTORY.items()],
            "agents": [{"name": s.name, "title": s.title, "phase": charter.phase_of(s), "mission": s.mission, "now": now.get(s.title, idle),
                        "uses": [c.outcome for c in charter.capabilities if c.id in s.capabilities],
                        "hands_to": [self.company.agents[h].title for h in s.handoffs_to if h in self.company.agents],
                        "created": {k: made[s.name][k] for k in ("need", "requested_by", "time")} if s.name in made else None,
                        "sub_agents": [{"title": x.title, "mission": x.mission,
                                        "tools": [{"name": t, "use": CATALOG[t].description, "approval": CATALOG[t].needs_approval} for t in x.tools]}
                                       for x in s.sub_agents]}
                       for s in repo.specs]}

    def incident(self, id: str) -> dict[str, Any]:
        if (record := self.company.records.get(id)) is None:
            raise BadRequest("There is no such record.")
        return record

    def retire(self, body: dict[str, Any]) -> dict[str, bool]:
        if not isinstance(body.get("name"), str) or not self.company.repository.retire(body["name"]):
            raise BadRequest("Only agents that agents created can be removed.")
        return {"ok": True}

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
        phone = notify.load(self.phone_file, label="DEMO")
        if phone is None:
            raise BadRequest("Set up phone alerts first.")
        try:
            phone.send("Test message", "Phone alerts from your SOC are working.", "low")
        except urllib.error.HTTPError as e:
            raise BadRequest(f"The ntfy server refused the message (code {e.code}).")
        except OSError:
            raise BadRequest("The ntfy server could not be reached from this computer. A company network may be blocking it.")
        return {"ok": True}

    def table(self, name: str, query: str, page: int) -> dict[str, Any]:
        if name not in TABLES:
            raise BadRequest("No such table.")
        rows = self._tables[name]
        words = query.lower().split()
        found = [r for r in rows if all(w in " ".join(r.values()).lower() for w in words)]
        return {"columns": list(dict.fromkeys(k for r in rows for k in r)), "total": len(found),
                "rows": found[page * PAGE:(page + 1) * PAGE], "page_size": PAGE}

    def start(self, body: dict[str, Any]) -> dict[str, str]:
        kind, target, live, options = body.get("kind"), body.get("target"), body.get("live") is True, body.get("options") or {}
        if not isinstance(target, str) or not isinstance(options, dict):
            raise BadRequest("Not a valid request.")
        if kind in ("usecase", "attack", "live"):
            known_cases = {"usecase": USE_CASES, "attack": {SCENARIO.id: SCENARIO}, "live": {LIVE.id: LIVE}}[kind]
            if target not in known_cases:
                raise BadRequest("No such use case.")
            known = known_cases[target].options
            options = {n: options.get(n, o["default"]) for n, o in known.items()}
            if any(not isinstance(v, str) or v not in known[n]["choices"] for n, v in options.items()):
                raise BadRequest("Not a valid option.")
        elif kind == "case":
            if target not in Environment(self.company.data).alerts or not (live or target in SCRIPTS):
                raise BadRequest("This alert can only run with live AI.")
            options = {}
        elif kind == "agent":
            target = target.strip()
            if target not in NEEDS and not (live and 20 <= len(target) <= 600):
                raise BadRequest("Describe the need in 20 to 600 characters." if live else "Your own needs require live AI.")
            if target in NEEDS and (there := self.company.repository.agent_for(target)):
                raise BadRequest(f"{there.title} already fills this gap. Remove it first to create a new one.")
            options = {}
        else:
            raise BadRequest("Not a valid request.")
        try:
            phone = notify.load(self.phone_file, label="DEMO") if body.get("phone") is True else None
        except (ValueError, TypeError):
            raise BadRequest("The saved phone settings are damaged. Set up phone alerts again.")
        run = Run(self.company, kind, target, live, options, self.pace, phone)
        with self._lock:
            if kind in ("attack", "live") and any(r.kind == kind and r.active for r in self.runs.values()):
                raise BadRequest("This is already running, perhaps in another window. Stop it first.")
            # An agent may be created while an attack is going on. Otherwise one live run at a time, because they are billed.
            if live and any(r.live and r.active and (r.kind == "agent") == (kind == "agent") for r in self.runs.values()):
                raise BadRequest("A live AI run is still going. Stop it first, or wait until it finishes.")
            for old in [i for i, r in self.runs.items() if not r.active][:max(0, len(self.runs) - MAX_RUNS + 1)]:
                del self.runs[old]
            if len(self.runs) >= MAX_RUNS:
                raise BadRequest("Too many runs are open. Stop one first.")
            self.runs[run.id] = run
            run.start()
        return {"id": run.id}

    def ingest(self, body: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Activity from another program on this computer, such as attacker_console.py."""
        run = next((r for r in list(self.runs.values()) if r.kind == "live" and r.active and r.defense), None)
        if run is None:
            return {"error": "Live Defense is not running. Start it in the application first."}, 503
        try:
            return run.defense.receive(body.get("events")), 200
        except Stopped:
            return {"error": "Live Defense was just stopped."}, 503
        except Full:
            return {"error": "Too much activity for one session."}, 429
        except ValueError as e:
            return {"error": str(e)}, 400

    def events(self, id: str, after: int) -> dict[str, Any]:
        run = self._run(id)
        status = run.status  # read first, so a finished status never hides a later event
        return {"status": status, "events": run.events[max(0, after):]}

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
            raise BadRequest("This run no longer exists. Start it again.")
        return self.runs[id]


class Handler(BaseHTTPRequestHandler):
    server: "Server"
    protocol_version = "HTTP/1.1"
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
        if url.path == "/api/overview":
            self._answer(app.overview)
        elif url.path == "/api/repository":
            self._answer(app.repository)
        elif url.path == "/api/telemetry":
            self._answer(app.telemetry_overview)
        elif url.path == "/api/pulse":
            self._answer(app.pulse)
        elif url.path == "/api/telemetry/events":
            self._answer(lambda: app.telemetry_events(query))
        elif url.path == "/api/detection":
            self._answer(app.detection_overview)
        elif url.path == "/api/detection/alerts":
            self._answer(lambda: app.detection_alerts(query.get("campaign", ""), number("after")))
        elif url.path == "/api/response":
            self._answer(app.response_overview)
        elif url.path == "/api/cases":
            self._answer(app.cases_overview)
        elif url.path == "/api/detection/replay":
            self._answer(lambda: app.detection_replay(query.get("rule", "")))
        elif url.path == "/api/incidents":
            self._answer(lambda: {"incidents": app.company.records.all()})
        elif m := re.fullmatch(r"/api/incidents/([\w-]{1,40})", url.path):
            self._answer(lambda: app.incident(m[1]))
        elif m := re.fullmatch(r"/api/data/(\w+)", url.path):
            self._answer(lambda: app.table(m[1], query.get("q", "")[:200], number("page")))
        elif m := re.fullmatch(r"/api/runs/(\w+)", url.path):
            self._answer(lambda: app.events(m[1], number("after")))
        elif url.path.startswith("/api/"):
            self._json({"error": "Not found."}, 404)
        else:
            self._file(url.path)

    def do_POST(self) -> None:
        self.close_connection = True  # a refused request may leave an unread body behind
        origin = self.headers.get("Origin")
        # Programs send no Origin, but browsers always do. So other websites cannot post activity either.
        program = origin is None and urlsplit(self.path).path == "/ingest"
        if not self._ours() or not (program or origin in {f"http://{n}" for n in self.server.names}):
            self.server.record("refused_request", self.client_address[0], path=urlsplit(self.path).path[:200], origin=(origin or "")[:100])
            return self._json({"error": "Refused."}, 403)
        if not program and not self._signed_in():
            return self._not_signed_in(urlsplit(self.path).path)
        if self.headers.get_content_type() != "application/json":
            return self._json({"error": "Send JSON."}, 415)
        size = self.headers.get("Content-Length", "")
        if not size.isdecimal() or int(size) > (MAX_INGEST if program else MAX_BODY):
            return self._json({"error": "Too large."}, 413)
        try:
            body = json.loads(self.rfile.read(int(size)) or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._json({"error": "Not valid JSON."}, 400)
        app, path = self.server.app, urlsplit(self.path).path
        if path == "/ingest":
            reply, status = app.ingest(body)
            self._json(reply, status)
        elif path == "/api/runs":
            self._answer(lambda: app.start(body))
        elif path == "/api/agents/retire":
            self._answer(lambda: app.retire(body))
        elif path == "/api/phone":
            self._answer(lambda: app.phone_setup(body))
        elif path == "/api/phone/test":
            self._answer(app.phone_test)
        elif path in ("/api/response/plan/approve", "/api/response/plan/withdraw", "/api/response/act"):
            what = {"/api/response/act": "act"}.get(path) or path.rsplit("/", 1)[1] + "_plan"
            self._answer(lambda: app.response(what, body))
        elif path in ("/api/cases/open", "/api/cases/auto"):
            self._answer(lambda: app.cases(path.rsplit("/", 1)[1], body))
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
        self._send(json.dumps(value).encode(), "application/json", status)

    def _send(self, body: bytes, kind: str, status: int) -> None:
        self.send_response(status, "Start Live Defense in the application first" if status == 503 else None)
        for name, value in self.__dict__.pop("extra_headers", []):  # one connection can carry several requests
            self.send_header(name, value)
        self.send_header("Content-Type", f"{kind}; charset=utf-8" if kind.startswith(("text/", "application/json")) else kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", POLICY)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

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
        self.access_log = app.company.records.folder.parent / "soc_access.jsonl"  # the SOC's own front door, for its monitoring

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
        """Security events at the SOC's own front door. Never the key or a session value."""
        line = json.dumps({"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "component": "soc", "kind": kind,
                           "client_address": address, **details})
        try:
            with self._lock:
                self.access_log.parent.mkdir(parents=True, exist_ok=True)
                with self.access_log.open("a", encoding="utf-8") as out:
                    out.write(line + "\n")
        except OSError:
            pass  # the SOC keeps working without its log

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)  # a closed browser tab is not an error
