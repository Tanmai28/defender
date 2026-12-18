"""The SOC's telemetry: the collector that receives the infrastructure's logs, the store that keeps them,
and the health of every sensor.

Events come from the shipper, with a token. Their content is untrusted: an attacker chooses the paths,
user names and headers that end up in them. So each event is checked, its size is limited, and nothing
in it is ever treated as an instruction. Each event is stored once, by the id the shipper gives it.
"""

import hmac
import json
import re
import sqlite3
import statistics
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

# Every part of the infrastructure that writes a log, and those expected to report that they are alive.
# soc: the SOC's own front door. wazuh: alerts of the open-source SIEM, stored by soc_app/wazuh.py. connector: alerts of the tools
# a person connected on the Settings page, stored by soc_app/connect.py. application: sign-ins the gateway saw at an application behind it
# (infra/apps.py). applog: lines of an application's own log file, stored by soc_app/logsource.py.
COMPONENTS = {"gateway", "gateway_admin", "portal", "records", "decoys", "host_sensor", "shipper", "soc", "wazuh", "connector", "application", "applog"}
SENSORS = {"gateway": "Gateway", "portal": "Customer Portal", "records": "Records/Payments API", "decoys": "Decoy ports",
           "host_sensor": "Host sensor (Portal files)", "shipper": "Log shipper"}
VOLUME_PIECES = 12    # pieces of ten minutes a source must be known for before its usual volume means something
VOLUME_AT = 20        # events in ten minutes that a steady source sends at least
SILENT_AFTER = 45     # seconds without a heartbeat before a sensor counts as silent: three missed reports
MAX_EVENT = 8_000     # bytes of one stored event
MAX_BATCH = 1_000     # events in one delivery
MAX_DELIVERY = 4_000_000
KIND = re.compile(r"[a-z_]{1,40}")
CLIENT = re.compile(r"[0-9a-f]{0,32}")
HOOK = re.compile(r"/hook/([a-z]{2,20}-\d{1,3})")
MAX_PUSHED = 1_000_000  # bytes of one push by a connected tool


def clean(raw: Any) -> dict[str, Any] | None:
    """The event as it will be stored, or None if it is not a valid event."""
    if not isinstance(raw, dict):
        return None
    uid, when, component, kind = raw.get("uid"), raw.get("time"), raw.get("component"), raw.get("kind")
    if not (isinstance(uid, str) and 0 < len(uid) <= 200 and component in COMPONENTS and isinstance(kind, str) and KIND.fullmatch(kind)):
        return None
    try:
        datetime.fromisoformat(when)
    except (TypeError, ValueError):
        return None
    text = lambda name, limit: v[:limit] if isinstance(v := raw.get(name), str) else ""  # noqa: E731
    client = text("client_id", 32)
    status = raw.get("status")
    data = json.dumps({k: v for k, v in raw.items() if k != "uid"})
    if len(data) > MAX_EVENT:
        return None
    return {"uid": uid, "time": when, "component": component, "kind": kind, "client_address": text("client_address", 45),
            "client_id": client if CLIENT.fullmatch(client) else "", "username": text("username", 64), "path": text("path", 300),
            "status": status if isinstance(status, int) and 0 <= status < 1000 else None, "data": data}


class Store:
    """Every event the SOC has received, in SQLite."""

    def __init__(self, file: Path):
        file.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(file, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.intake: Any = None  # soc_app/intake.py: puts each event in order before it is checked and kept. Set by App.attach
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, uid TEXT UNIQUE NOT NULL, time TEXT NOT NULL, received REAL NOT NULL,
                    component TEXT NOT NULL, kind TEXT NOT NULL, client_address TEXT, client_id TEXT, username TEXT,
                    path TEXT, status INTEGER, data TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_kind ON events (kind, id);
                CREATE INDEX IF NOT EXISTS events_received ON events (received);
                CREATE INDEX IF NOT EXISTS events_component ON events (component, id);
                CREATE INDEX IF NOT EXISTS events_client ON events (client_address, id);
                CREATE TABLE IF NOT EXISTS sensors (
                    component TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, last_heartbeat REAL, events INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS deliveries (at REAL NOT NULL, accepted INTEGER, duplicates INTEGER, rejected INTEGER);
            """)

    def add(self, raw: list[Any]) -> dict[str, int]:
        now, count, kept = time.time(), len(raw), []
        if self.intake is not None:
            raw = self.intake.prepare(raw)
        noise, refused = count - len(raw), []
        good = []
        for one in raw:
            if e := clean(one):
                good.append(e)
                if self.intake is not None:
                    e["source"] = self.intake.source(one)
            else:
                refused.append(one)
        accepted = 0
        with self.lock, self.db:
            for e in good:
                stored = self.db.execute("""INSERT OR IGNORE INTO events (uid, time, received, component, kind, client_address, client_id, username, path,
                                            status, data) VALUES (:uid, :time, :received, :component, :kind, :client_address, :client_id, :username,
                                            :path, :status, :data)""", {**e, "received": now}).rowcount
                kept.append(bool(stored))
                if not stored:
                    continue  # already received: the shipper sent it again because a confirmation was lost
                accepted += 1
                self.db.execute("""INSERT INTO sensors (component, first_seen, last_seen, last_heartbeat, events) VALUES (?, ?, ?, ?, 1)
                                   ON CONFLICT (component) DO UPDATE SET last_seen = excluded.last_seen, events = events + 1,
                                   last_heartbeat = COALESCE(excluded.last_heartbeat, last_heartbeat)""",
                                (e["component"], now, now, now if e["kind"] == "heartbeat" else None))
            result = {"accepted": accepted, "duplicates": len(good) - accepted, "rejected": len(refused)}
            self.db.execute("INSERT INTO deliveries VALUES (?, ?, ?, ?)", (now, *result.values()))
            if self.intake is not None:
                self.intake.stored(self.db, good, kept, refused)
        return {**result, "noise": noise} if noise else result

    def sensors(self, now: float | None = None) -> list[dict[str, Any]]:
        """Each expected sensor: reporting, silent (a blind spot) or never seen."""
        now = time.time() if now is None else now
        with self.lock:
            seen = {r["component"]: dict(r) for r in self.db.execute("SELECT * FROM sensors")}
        found = []
        for component, title in SENSORS.items():
            s = seen.get(component)
            beat = s and s["last_heartbeat"]
            state = "never seen" if not s else "reporting" if beat and now - beat <= SILENT_AFTER else "silent"
            found.append({"component": component, "title": title, "state": state, "events": s["events"] if s else 0,
                          "last_seen_s": round(now - s["last_seen"]) if s else None, "last_heartbeat_s": round(now - beat) if beat else None})
        return found

    def volumes(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        """How much each source sends, against its own last six hours, in pieces of ten minutes. `stopped`: a source that always sends and
        sent nothing in the last ten minutes. Neither heartbeats nor answers to the SOC's own status questions count: they only
        say that the service runs."""
        now = time.time() if now is None else now
        with self.lock:
            rows = self.db.execute("SELECT component, CAST((? - received) / 600 AS INTEGER) AS piece, COUNT(*) AS n FROM events WHERE received > ? "
                                   "AND received <= ? AND kind != 'heartbeat' AND COALESCE(path, '') NOT IN ('/status', '/_control/status') GROUP BY 1, 2", (now, now - 6 * 3600, now)).fetchall()
        found: dict[str, dict[int, int]] = {}
        for r in rows:
            found.setdefault(r["component"], {})[r["piece"]] = r["n"]
        out = {}
        for name in SENSORS:
            pieces = found.get(name, {})
            before = [pieces.get(i, 0) for i in range(1, max(pieces, default=0) + 1)]  # as far back as this source was heard
            typical = round(statistics.median(before)) if len(before) >= VOLUME_PIECES else None
            steady = typical is not None and typical >= VOLUME_AT and sum(n > 0 for n in before) >= 0.9 * len(before)
            out[name] = {"last": pieces.get(0, 0), "typical": typical, "steady": steady, "stopped": steady and not pieces.get(0)}
        return out

    def summary(self, minutes: int = 15) -> dict[str, Any]:
        since = time.time() - 60 * minutes
        with self.lock:
            total = self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            kinds = [dict(r) for r in self.db.execute("""SELECT component, kind, COUNT(*) AS count FROM events WHERE received >= ?
                                                         GROUP BY component, kind ORDER BY count DESC""", (since,))]
            last = self.db.execute("SELECT MAX(at) FROM deliveries").fetchone()[0]
            rejected = self.db.execute("SELECT COALESCE(SUM(rejected), 0) FROM deliveries").fetchone()[0]
        return {"total": total, "minutes": minutes, "kinds": kinds, "last_delivery_s": round(time.time() - last) if last else None,
                "rejected": rejected}

    def search(self, words: str = "", component: str = "", kind: str = "", page: int = 0, size: int = 100,
               after: int = 0) -> dict[str, Any]:
        """Newest first. Every word must appear in the event."""
        where, args = ["id > ?"], [after]
        if component:
            where.append("component = ?")
            args.append(component)
        if kind:
            where.append("kind = ?")
            args.append(kind)
        for word in words.lower().split()[:8]:
            where.append("LOWER(data) LIKE ? ESCAPE '\\'")
            args.append("%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        clause = " AND ".join(where)
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM events WHERE {clause}", args).fetchone()[0]
            rows = [dict(r) for r in self.db.execute(f"SELECT * FROM events WHERE {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                                                     [*args, size, page * size])]
        for r in rows:
            r["data"] = json.loads(r["data"])
        return {"total": total, "events": rows, "page_size": size}

    def close(self) -> None:
        with self.lock:
            self.db.close()


class Collector(ThreadingHTTPServer):
    """Receives the shipper's deliveries on its own port, apart from the SOC's page, as a SIEM's collector does."""

    daemon_threads = True

    def __init__(self, port: int, store: Store, token: str, refused: Callable[[str, str], None] = lambda address, reason: None):
        super().__init__(("127.0.0.1", port), Delivery)
        self.store, self.token, self.refused = store, token, refused
        self.hook: Callable[[str, str, Any], tuple[int, dict[str, Any]]] | None = None  # set by App.attach: takes what a connected tool pushes


class Delivery(BaseHTTPRequestHandler):
    server: Collector
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "SOC collector", ""  # no program or version for an attacker to look up
    timeout = 30

    def do_POST(self) -> None:
        self.close_connection = True
        if self.server.hook is not None and (pushed := HOOK.fullmatch(self.path)):
            return self._pushed(pushed[1])
        if self.path != "/collect":
            return self._json({"error": "Not found."}, 404)
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {self.server.token}".encode()):
            self.server.refused(self.client_address[0], "wrong or missing token")
            return self._json({"error": "Not authorized."}, 401)
        size = self.headers.get("Content-Length", "")
        if self.headers.get_content_type() != "application/json" or not size.isdecimal() or int(size) > MAX_DELIVERY:
            return self._json({"error": "Send JSON, at most 4 MB."}, 400)
        try:
            body = json.loads(self.rfile.read(int(size)))
        except ValueError:
            body = None
        events = body.get("events") if isinstance(body, dict) else None
        if not isinstance(events, list) or not 1 <= len(events) <= MAX_BATCH:
            return self._json({"error": f"Send {{\"events\": [...]}} with 1 to {MAX_BATCH} events."}, 400)
        self._json(self.server.store.add(events))

    def _pushed(self, connector: str) -> None:
        """Alerts a connected tool sends by itself, with that connector's own token, never the shipper's."""
        size = self.headers.get("Content-Length", "")
        if self.headers.get_content_type() != "application/json" or not size.isdecimal() or int(size) > MAX_PUSHED:
            return self._json({"error": "Send JSON, at most 1 MB."}, 400)
        try:
            body = json.loads(self.rfile.read(int(size)))
        except (ValueError, RecursionError):
            return self._json({"error": "Not valid JSON."}, 400)
        status, answer = self.server.hook(connector, self.headers.get("Authorization", "").removeprefix("Bearer ").strip(), body)
        if status == 401:
            self.server.refused(self.client_address[0], "wrong or missing connector token")
        self._json(answer, status)

    def do_GET(self) -> None:
        self._json({"error": "Not found."}, 404)

    def _json(self, value: Any, status: int = 200) -> None:
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


class Telemetry:
    """The store and everything that works on it, as the SOC application uses them. Each part is optional, so a test can
    run the few it needs."""

    ORDER = ("wazuh", "logs", "azure", "detector", "verifier", "behavior", "responder", "predictor", "inventory", "patcher", "recovery", "guard", "fpmodel", "fallback", "operations", "reposcan", "sealer", "feed", "egress", "supplychain",
             "vulnscan", "connectors", "register", "applications", "learning", "restart", "desk", "supervisor")  # started in this order, stopped in reverse

    def __init__(self, store: Store, collector: Collector | None = None, detector: Any = None, responder: Any = None, desk: Any = None,
                 **more: Any):
        self.store, self.collector, self.detector, self.responder, self.desk = store, collector, detector, responder, desk
        self.verifier, self.behavior, self.predictor = more.get("verifier"), more.get("behavior"), more.get("predictor")
        self.metrics, self.arena, self.supervisor, self.activity = more.get("metrics"), more.get("arena"), more.get("supervisor"), more.get("activity")
        self.dataset, self.wazuh = more.get("dataset"), more.get("wazuh")
        self.inventory, self.patcher, self.recovery = more.get("inventory"), more.get("patcher"), more.get("recovery")
        self.guard, self.fpmodel, self.fallback = more.get("guard"), more.get("fpmodel"), more.get("fallback")
        self.operations, self.reposcan, self.sealer = more.get("operations"), more.get("reposcan"), more.get("sealer")
        self.feed, self.egress, self.supplychain, self.connectors = more.get("feed"), more.get("egress"), more.get("supplychain"), more.get("connectors")
        self.register, self.vulnscan = more.get("register"), more.get("vulnscan")
        self.logs, self.applications, self.economy = more.get("logs"), more.get("applications"), more.get("economy")
        self.learning, self.restart = more.get("learning"), more.get("restart")
        self.azure = more.get("azure")  # an Azure workspace's logs, read only when a person turned it on

    def start(self) -> None:
        if self.collector:
            threading.Thread(target=self.collector.serve_forever, daemon=True).start()
        for name in self.ORDER:
            if part := getattr(self, name):
                part.start()

    def stop(self) -> None:
        for name in reversed(self.ORDER):
            if part := getattr(self, name):
                part.stop()
        if self.collector:
            self.collector.shutdown()
            self.collector.server_close()
        self.store.close()

    def overview(self) -> dict[str, Any]:
        at, volumes = getattr(self, "_volumes", (0.0, {}))
        if time.time() - at > 30:
            volumes = self.store.volumes()
            self._volumes = (time.time(), volumes)
        sensors = [{**s, "volume": volumes.get(s["component"])} for s in self.store.sensors()]
        return {"enabled": self.collector is not None, "sensors": sensors, **self.store.summary(),
                "collector_port": self.collector.server_port if self.collector else None,
                "siem": self.wazuh.overview() if self.wazuh else None}
