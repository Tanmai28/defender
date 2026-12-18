"""The applications this SOC protects beside the company's own: added by a person, discovered, tested, patched and proven by the SOC itself.

A person gives an address (http://localhost:3000, or a URL), and if they like the application's folder and its log file. From then on, in code:

1. Guard. The gateway opens a port for it (infra/apps.py). Who uses that port is logged, judged, and refused like at the company's own Portal.
2. Discover. Its pages are learned from what visitors and attackers ask for and the application answered. Its packages are read from its folder.
3. Test. Every EVERY seconds the SOC asks the application for what it should not answer: repository and settings files, developers' pages, missing
   security headers, errors that show code, an address that leads around the gateway. Only reading requests, straight to the application,
   never through the gateway, so the test raises no alert. A deeper test, which puts a harmless mark into the values its pages take to
   see whether it comes back unchecked, runs only when a person asks for it.
4. Patch. What the gateway can cover is covered by a virtual patch, under the response plan like every other action: before an attack when the
   test finds it, and during one for the kind of request the attack uses. What it cannot cover is shown with what the owner must change.
5. Prove. After a patch, the gateway is asked with its own code whether it would now refuse such a request, and whether the headers are there.
   A finding that the application itself no longer shows is closed, and its patch is lifted. What an attack showed is checked when a person
   says that the owner repaired it: the SOC asks the same pages again, with a harmless mark. It closes as proven only if the same question
   showed the weakness before and no longer does; otherwise it stays open, or closes on the person's word and stays covered.
6. Follow. For each application: who attacks it now, how far they got, and what was answered.

A virtual patch buys time; it does not repair the application's code. The pages say what is covered and what is repaired.
"""

import http.client
import json
import re
import socket
import ssl
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from infra.apps import ASKS_AGAIN, HEADERS, ID, PATCHES, TELLS
from infra.shield import DEVELOPER_PAGES
from soc_factory.tools import Refused

from . import packages, state
from .assets import listeners, reachable
from .register import home_answer, plain_path
from .response import ControlError
from .telemetry import Store
from .wire import ConnectorError, resolve

EVERY = 30
BATCH, BATCHES = 5000, 20
FIRST_PORT, LAST_PORT = 8130, 8190
MAX_PAGES = 1000           # pages kept for one application
MAX_DEEP = 40              # requests of one deeper test
RECENT = 24 * 3600         # seconds in which an attacker counts as current for an application
ACTOR = "soc patcher"
AGENT = "defender-soc self-test"
NOWHERE = "/defender-soc-self-test-no-such-page"
FILES = {"/.git/HEAD": re.compile(rb"^\s*(ref:|[0-9a-f]{40})"), "/.env": re.compile(rb"^\s*(#.*\n\s*)*[A-Za-z_][A-Za-z0-9_]*\s*=", re.M),
         "/.svn/entries": re.compile(rb"^\d+\s"), "/docker-compose.yml": re.compile(rb"^\s*services\s*:", re.M),
         "/backup.zip": re.compile(rb"^PK\x03\x04"), "/backup.sql": re.compile(rb"(?i)(create table|insert into|-- dump)"),
         "/config.json": re.compile(rb"(?i)\"[^\"]*(password|secret|key|token)[^\"]*\"\s*:")}
SHOWS_CODE = re.compile(rb"Traceback \(most recent call last\)|\bat [\w.<>$ ]+ \([^)\n]+\.(?:js|ts|java|cs):\d+|<b>(?:Fatal error|Warning)</b>:|SQLSTATE\[|"
                        rb"ORA-\d{5}|You have an error in your SQL syntax|SQLITE_ERROR|sqlite3\.OperationalError|System\.\w+Exception", re.I)
NOT_TO_TOUCH = re.compile(r"(?i)delete|remove|logout|signout|sign-out|reset|destroy|drop|cancel|unsubscribe|pay|order|buy|transfer|send")
COVERS = {**{s: p for p, (_, signatures, _) in PATCHES.items() for s in signatures},
          **{f"model:{m}": p for p, (_, _, labels) in PATCHES.items() for m in labels}}
SIGN_IN_RULES = {"DET-005", "DET-006", "DET-009", "DET-105", "DET-111"}
SIGN_IN_PAGES = ("/", "/login", "/signin", "/sign-in")
SIGN_IN_LINK = re.compile(rb"""href\s*=\s*["']?(/[\w./-]*(?:log|sign)[-_]?in[\w./-]*)""", re.I)
SIGN_IN = "sign-in"        # a finding that a person closes: from outside nobody can see whether the application itself limits guessing
REACHED = "reached:"       # a finding made by an attack itself: the application answered it
COVER_WITHIN = 6           # seconds the answer to the attack has to cover what it reached, before the self-test does
PLAIN = re.compile(r"/(?:[\w~-][\w.~-]*/?)*")  # a path that holds nothing but names: only such a page is asked again
NAME = re.compile(r"[\w.\[\]-]{1,40}")
OWNER_FIX = {"A-INJECTION": "Use prepared statements, and escape what goes into a page.",
             "A-TRAVERSAL": "Check a file name against a list, and never open what a visitor named.",
             "A-SCRIPT-UPLOAD": "Accept only the kinds of file that are needed, and store them outside the served folder."}


class Applications:
    def __init__(self, store: Store, controls: Any, responder: Any = None, detector: Any = None, patcher: Any = None, logs: Any = None,
                 own_ports: Any = (), folder: Path | None = None, every: float = EVERY, http_: Any = None):
        self.store, self.controls, self.responder, self.detector, self.patcher, self.logs = store, controls, responder, detector, patcher, logs
        self.own_ports, self.folder, self.every, self.http = set(own_ports), folder or Path("runs") / "app_backups", every, http_
        self.stopped, self.thread, self.errors, self.tested = threading.Event(), None, 0, 0.0
        self.busy = threading.RLock()
        self.told: dict[tuple[str, str, str], tuple[str, float]] = {}  # (application, address, path) -> the attack the gateway recognized there
        self.seen: dict[str, dict[str, Any]] = {}  # application -> how the last test went
        self.fresh: dict[str, float] = {}          # application -> when an attack was first seen to reach it, not covered and proven yet
        self._ports: tuple[float, dict[int, list[str]]] = (0.0, {})
        self._who: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self.home: dict[str, str] = {}             # application -> the size of its home page, which it gives for paths it does not have
        self._home_asked: dict[str, float] = {}
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS app_pages (
                    app TEXT NOT NULL, path TEXT NOT NULL, asks INTEGER NOT NULL, answered INTEGER NOT NULL, refused INTEGER NOT NULL, first TEXT NOT NULL,
                    last TEXT NOT NULL, example TEXT NOT NULL DEFAULT '', PRIMARY KEY (app, path));
                CREATE TABLE IF NOT EXISTS app_findings (
                    app TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, proof TEXT NOT NULL, fix TEXT NOT NULL, patch TEXT NOT NULL, severity TEXT NOT NULL,
                    status TEXT NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL, covered TEXT, proven TEXT, closed TEXT, PRIMARY KEY (app, id));
                CREATE TABLE IF NOT EXISTS app_reached (
                    app TEXT NOT NULL, patch TEXT NOT NULL, page TEXT NOT NULL, path TEXT NOT NULL, names TEXT NOT NULL, method TEXT NOT NULL, last TEXT NOT NULL,
                    PRIMARY KEY (app, patch, page));
            """)
            if "how" not in {r["name"] for r in store.db.execute("PRAGMA table_info(app_findings)")}:
                store.db.execute("ALTER TABLE app_findings ADD COLUMN how TEXT NOT NULL DEFAULT ''")  # how it was closed: 'test' or 'word'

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
                self.follow()
                self.cover_fresh()
                if time.time() - self.tested >= self.every:
                    self.tested = time.time()
                    self.step()
            except Exception:  # noqa: BLE001  the gateway or an application may be restarting; the next round tries again
                self.errors += 1
            self.stopped.wait(2)

    def step(self) -> None:
        """One round for every application: test it, patch what can be covered, prove the patches."""
        guarded = self.guarded()
        if self.logs is not None:
            self.logs.behind = set(guarded)
        for ident, app in guarded.items():
            if self.stopped.is_set():
                return
            try:
                with self.busy:
                    self.test(ident, app)
                    self.patch(ident)
                    self.prove(ident)
            except (ControlError, OSError):
                self.errors += 1

    def cover_fresh(self, now: float | None = None) -> None:
        """What an attack just reached is covered and proven at once, not with the next self-test. The answer to the attack itself comes first, so that
        the cover is in the record of that attack."""
        now = time.time() if now is None else now
        guarded = self.guarded() if self.fresh else {}
        for ident, since in list(self.fresh.items()):
            on = guarded.get(ident, {}).get("patches", {})
            if now - since < COVER_WITHIN and any(f["status"] == "open" and f["id"].startswith(REACHED) and f["patch"] not in on for f in self.findings(ident)):
                continue
            self.fresh.pop(ident, None)
            if ident in guarded:
                with self.busy:
                    self.patch(ident)
                    self.prove(ident)

    # --- What a person added ---

    def kept(self) -> dict[str, dict[str, Any]]:
        """What a person said about each application. The gateway keeps the address and the port; this is the rest."""
        return state.get(self.store, "applications", {})

    def guarded(self) -> dict[str, dict[str, Any]]:
        return self.controls.call("gateway", "status").get("apps", {})

    def known(self, name: str) -> bool:
        return name in self.kept()

    def ports(self) -> set[int]:
        """The guarded doors, and the ports of this computer on which the applications themselves answer. A person named them, so they are no surprise."""
        try:
            found = {a["port"] for a in self.guarded().values()}
        except ControlError:
            found = set()
        for a in self.kept().values():
            place = urlsplit(a.get("address") or "")
            if place.hostname in ("127.0.0.1", "localhost", "::1"):
                found.add(place.port or (443 if place.scheme == "https" else 80))
        return found

    def _free_port(self, taken: set[int]) -> int:
        used = {*taken, *self.own_ports, *listeners()}
        for port in range(FIRST_PORT, LAST_PORT):
            if port not in used:
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) != 0:
                        return port
        raise ValueError("No free port was found for the guarded address.")

    def add(self, body: dict[str, Any]) -> dict[str, Any]:
        """A person adds an application: an address to guard, a log file to read, a folder to look into, or several of these."""
        def said(name: str, most: int = 300) -> str:
            return " ".join(str(body.get(name) or "").split())[:most].strip('"')
        title, address, log, folder = said("title", 60), said("address"), said("log"), said("folder")
        if body.get("mine") is not True:
            raise ValueError("Confirm that the application is yours, or that its owner lets you test it: the SOC sends it test requests.")
        if not title:
            raise ValueError("Give the application a name.")
        if not (address or log or folder):
            raise ValueError("Give the application's address, its log file or its folder.")
        if address and "://" not in address:
            address = "http://" + address
        ident = said("id", 24) or re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:24].strip("-")
        if not ID.fullmatch(ident):
            ident = f"app-{ident}"[:24].strip("-")
        if not ID.fullmatch(ident):
            raise ValueError("Give the application a name with letters or digits.")
        with self.busy:
            kept, now = self.kept(), self.guarded()
            if folder:
                where = Path(folder).expanduser()
                if not where.is_absolute() or folder.startswith(("\\\\", "//")) or not where.is_dir():
                    raise ValueError("There is no folder at that path on this computer.")
                folder = str(where.resolve())
            port = None
            if address:
                self._not_the_soc(address)
                wanted = body.get("port") or (now.get(ident) or {}).get("port") or self._free_port({a["port"] for a in now.values()})
                try:
                    port = int(wanted)
                except (TypeError, ValueError):
                    raise ValueError("The guarded port is a number.") from None
                if port in self.own_ports:
                    raise ValueError("That port belongs to the SOC.")
            read = self.logs.add(ident, log, body.get("past") is True) if log and self.logs is not None else None
            if not log and self.logs is not None:
                self.logs.remove(ident)
            if address:
                try:
                    self.controls.call("gateway", "app_add", {"id": ident, "title": title, "upstream": address, "port": port, "reason": "A person added it."})
                except ControlError as e:
                    if ident not in kept and self.logs is not None:
                        self.logs.remove(ident)
                    raise ValueError(str(e).partition("refused app_add: ")[2] or str(e)) from None
            elif ident in now:
                self.controls.call("gateway", "app_remove", {"id": ident, "reason": "Its address was taken out."})
            before = kept.get(ident, {})
            state.put(self.store, "applications", {**kept, ident: {
                "title": title, "address": address, "folder": folder, "log": log, "added": before.get("added") or state.stamp(),
                "owner": said("owner", 60) or before.get("owner", "")}})
        self.tested = 0.0  # the first self-test starts with the next round, within two seconds
        if self.logs is not None:
            self.logs.behind = set(self.guarded())
        self._record("person", "application_added", ident, f"{title}: {address or 'not behind the gateway'}" + (f", guarded at port {port}" if port else ""))
        return {"id": ident, "guarded": f"http://127.0.0.1:{port}" if port else "", "log_files": read["files"] if read else 0,
                "packages": len(self.packages_of(ident))}

    def _not_the_soc(self, address: str) -> None:
        try:
            place = urlsplit(address)
            host, port = place.hostname or "", place.port or (443 if place.scheme == "https" else 80)
            own = port in self.own_ports and resolve(host, port) in ("127.0.0.1", "::1")
        except (ValueError, ConnectorError) as e:
            raise ValueError(str(e) if isinstance(e, ConnectorError) else "The application's address is not valid.") from None
        if own:
            raise ValueError("That is a port of the SOC itself.")

    def remove(self, ident: str) -> dict[str, Any]:
        with self.busy:
            kept, now = self.kept(), self.guarded()
            if ident not in kept and ident not in now:
                raise ValueError("There is no such application.")
            if ident in now:
                self.controls.call("gateway", "app_remove", {"id": ident, "reason": "A person took it out."})
            if self.logs is not None:
                self.logs.remove(ident)
            state.put(self.store, "applications", {k: v for k, v in kept.items() if k != ident})
            with self.store.lock, self.store.db:
                for table in ("app_pages", "app_findings", "app_reached"):
                    self.store.db.execute(f"DELETE FROM {table} WHERE app = ?", (ident,))
            state.put(self.store, f"app_packages:{ident}", None)
            self.seen.pop(ident, None)
        self._record("person", "application_removed", ident, "Its events and alerts are kept. Visitors reach it only at its own address now.")
        return {"ok": True}

    def _record(self, actor: str, action: str, target: str, result: str) -> None:
        if self.responder is not None:
            self.responder._record(actor, action, target, {}, "", "person" if actor == "person" else "not needed", "done", result)

    # --- Discover: the pages of each application, from what was asked for and answered ---

    def _learn_home(self, app: str) -> None:
        """The home page's size from the stored answers, so that a path asked for before "/" in a batch is not taken for a page."""
        if app in self.home or time.time() - self._home_asked.get(app, 0) < 60:
            return
        self._home_asked[app] = time.time()
        for r in state.rows(self.store, "SELECT path, status, json_extract(data, '$.bytes') AS size FROM events WHERE kind = 'request' AND path IN ('/', '/index.html') "
                                        "AND status = 200 AND json_extract(data, '$.app') = ? ORDER BY id DESC LIMIT 1", app):
            home_answer(self.home, app, r["path"], r["status"], r["size"])

    def recount(self) -> int:
        """Counts again, from the stored events, which pages each application really answered, leaving out its home page given for a path
        it does not have. A page it never answered is no page, and no door in the asset register. Runs once on data stored before this
        was told apart; returns how many pages it took out."""
        if state.get(self.store, "app_pages_counted", 0) >= 1:
            return 0
        known, home, answered = set(self.kept()), {}, {}
        rows = state.rows(self.store, "SELECT path, status, data FROM events WHERE kind = 'request' AND component IN ('gateway', 'application', 'applog') ORDER BY id")
        for r in rows:  # first the home page of each application, then the pages
            d = json.loads(r["data"])
            if str(d.get("app")) in known and not d.get("via_gateway"):
                home_answer(home, str(d["app"]), plain_path(r["path"] or ""), r["status"] or 0, d.get("bytes"))
        for r in rows:
            d = json.loads(r["data"])
            app, path, status = str(d.get("app")), r["path"] or "", r["status"] or 0
            if app not in known or d.get("via_gateway") or not path.startswith("/"):
                continue
            passed = d.get("outcome", "forwarded") == "forwarded"
            real = passed and 200 <= status < 400 and not home_answer(home, app, plain_path(path), status, d.get("bytes"))
            answered[app, plain_path(path)] = answered.get((app, plain_path(path)), 0) + real
        self.home |= home
        gone = 0
        with self.store.lock, self.store.db:
            for p in self.store.db.execute("SELECT app, path FROM app_pages").fetchall():
                n = answered.get((p["app"], p["path"]))
                if n is None:
                    continue  # no stored event about it any more: leave it as it was
                if n:
                    self.store.db.execute("UPDATE app_pages SET answered = ? WHERE app = ? AND path = ?", (n, p["app"], p["path"]))
                    continue
                self.store.db.execute("DELETE FROM app_pages WHERE app = ? AND path = ?", (p["app"], p["path"]))
                self.store.db.execute("DELETE FROM asset_register WHERE id = ?", (f"door:{p['app']}{p['path']}",))
                gone += 1
            self.store.db.execute("INSERT INTO soc_state VALUES ('app_pages_counted', '1') ON CONFLICT (name) DO UPDATE SET value = excluded.value")
        return gone

    def asked(self, attackers: set[str], limit: int = 400) -> dict[str, Any]:
        """Every path asked of each application, and what it really was: a page it answered with its own content (a door), only its home
        page given for a path it does not have (no door), not found, refused, or an error. With how often, and how often by attackers.
        Counted in code from the stored events; the SOC's own self-test is left out. Remembered for three seconds."""
        at, kept = getattr(self, "_asked", (0.0, None))
        if kept is not None and time.time() - at < 3:
            return kept
        known, home, paths = set(self.kept()), dict(self.home), {}
        rows = state.rows(self.store, "SELECT client_address, path, status, time, data FROM events WHERE kind = 'request' AND component IN ('gateway', 'application', 'applog') "
                                      "AND json_extract(data, '$.app') IS NOT NULL ORDER BY id")
        for r in rows:  # first each application's home page, so that a path asked before "/" is judged the same way
            if (r["path"] or "") in ("/", "/index.html"):
                d = json.loads(r["data"])
                home_answer(home, str(d.get("app")), r["path"], r["status"] or 0, d.get("bytes"))
        for r in rows:
            d = json.loads(r["data"])
            app, path, status = str(d.get("app")), r["path"] or "", r["status"] or 0
            if app not in known or d.get("via_gateway") or not path.startswith("/") or d.get("user_agent") == "defender-soc self-test":
                continue
            page, passed = plain_path(path), d.get("outcome", "forwarded") == "forwarded"
            shown = home_answer(home, app, page, status, d.get("bytes"))
            p = paths.setdefault((app, page), {"app": app, "path": page, "asks": 0, "by_attackers": 0, "real": 0, "home": 0, "missing": 0, "refused": 0,
                                               "errors": 0, "first": r["time"], "last": r["time"]})
            p["asks"] += 1
            p["by_attackers"] += (r["client_address"] or "") in attackers
            p["last"] = max(p["last"], r["time"] or "")
            if not passed:
                p["refused"] += 1
            elif shown:
                p["home"] += 1
            elif 200 <= status < 400:
                p["real"] += 1
            elif status >= 500:
                p["errors"] += 1
            else:
                p["missing"] += 1
        out_paths = []
        for p in paths.values():
            p["what"] = ("door" if p["real"] else "home page only" if p["home"] else "error" if p["errors"] else "refused" if p["refused"] and not p["missing"]
                         else "not found")
            out_paths.append(p)
        out_paths.sort(key=lambda p: (-p["by_attackers"], -p["asks"]))
        apps = {}
        for p in out_paths:
            a = apps.setdefault(p["app"], {"paths": 0, "doors": 0, "home_page_only": 0, "not_found": 0, "refused": 0, "errors": 0})
            a["paths"] += 1
            a[{"door": "doors", "home page only": "home_page_only", "not found": "not_found"}.get(p["what"], p["what"] if p["what"] != "error" else "errors")] += 1
        kept = {"apps": apps, "paths": out_paths[:limit], "home_sizes": home}
        self._asked = (time.time(), kept)
        return kept

    def follow(self) -> int:
        self.recount()
        read = 0
        for _ in range(BATCHES):
            after = state.get(self.store, "applications_after", 0)
            rows = [] if self.stopped.is_set() else state.rows(
                self.store, "SELECT id, time, kind, client_address, path, status, data FROM events WHERE id > ? AND component IN ('gateway', 'application', 'applog') "
                            "ORDER BY id LIMIT ?", after, BATCH)
            if not rows:
                break
            self._learn(rows)
            read += len(rows)
            if len(rows) < BATCH:
                break
        return read

    def _learn(self, rows: list[dict[str, Any]]) -> None:
        pages: dict[tuple[str, str], list[Any]] = {}
        reached: list[tuple[str, str, str, int, dict[str, Any]]] = []
        signs_in: dict[str, str] = {}
        known = set(self.kept())
        for r in rows:
            if '"app"' not in r["data"]:
                continue
            d = json.loads(r["data"])
            app, address, path = str(d.get("app")), r["client_address"] or "", r["path"] or ""
            if app not in known or d.get("via_gateway"):
                continue
            if r["kind"] in ("login_success", "login_failure"):
                signs_in.setdefault(app, plain_path(path))
            elif r["kind"] in ("shield", "prediction"):
                if d.get("action") != "refused" and (patch := COVERS.get(d.get("signature") or f"model:{d.get('label')}")):
                    self.told[app, address, path] = (patch, time.time())
            elif r["kind"] == "request" and path.startswith("/"):
                passed, status = d.get("outcome", "forwarded") == "forwarded", r["status"] or 0
                self._learn_home(app)
                home = home_answer(self.home, app, plain_path(path), status, d.get("bytes"))  # its home page, for a path it does not have
                page = pages.setdefault((app, plain_path(path)), [0, 0, 0, r["time"], r["time"], ""])
                page[0] += 1
                page[1] += passed and 200 <= status < 400 and not home
                page[2] += not passed
                page[4] = max(page[4], r["time"])
                attack = self.told.pop((app, address, path), None)
                if passed and 200 <= status < 300 and d.get("method") == "GET" and not attack and d.get("query"):
                    page[5] = f"{path}?{d['query']}"[:600]
                if attack and passed and not home and (200 <= status < 300 or status >= 500):
                    reached.append((app, attack[0], path, status, {**d, "time": r["time"]}))
        if len(self.told) > 2000:
            self.told = {k: v for k, v in self.told.items() if v[1] > time.time() - 60}
        with self.store.lock, self.store.db:
            count = {r["app"]: r["n"] for r in self.store.db.execute("SELECT app, COUNT(*) AS n FROM app_pages GROUP BY app")}
            for (app, path), (asks, answered, refused, first, last, example) in pages.items():
                known_page = self.store.db.execute(
                    "UPDATE app_pages SET asks = asks + ?, answered = answered + ?, refused = refused + ?, last = MAX(last, ?), "
                    "example = CASE WHEN ? != '' THEN ? ELSE example END WHERE app = ? AND path = ?",
                    (asks, answered, refused, last, example, example, app, path)).rowcount
                if known_page or not answered or count.get(app, 0) >= MAX_PAGES:
                    continue  # a page is known once the application answered it: what was only asked for is not a page
                self.store.db.execute("INSERT INTO app_pages VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (app, path, asks, answered, refused, first, last, example))
                count[app] = count.get(app, 0) + 1
            self.store.db.execute("INSERT INTO soc_state VALUES ('applications_after', ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                                  (json.dumps(rows[-1]["id"]),))
        for app, path in signs_in.items():
            self._signs_in(app, path)
        for app, patch, path, status, d in reached:
            failed = status >= 500
            self.fresh.setdefault(app, time.time())
            self._reached(app, patch, path, d)
            self._found(app, REACHED + patch, f"An attack of this kind reached the application, which {'failed on it' if failed else 'answered it'}",
                        f"{path[:120]} was answered with {status}" + (
                            ": an error on such text often means it reached a database or a command." if failed
                            else ". That shows the attack got through to it, not that it worked."),
                        OWNER_FIX.get(patch, "Close this page to visitors."), patch, "high" if failed else "medium")

    def _reached(self, app: str, patch: str, path: str, d: dict[str, Any]) -> None:
        """The page an attack reached and the names of the values it takes, never a value: what a check of the repair asks again."""
        names = [n for n, _ in parse_qsl(str(d.get("query") or ""), keep_blank_values=True) if NAME.fullmatch(n)][:5]
        with self.store.lock, self.store.db:
            if self.store.db.execute("SELECT COUNT(*) FROM app_reached WHERE app = ? AND patch = ?", (app, patch)).fetchone()[0] < 100:
                self.store.db.execute("INSERT INTO app_reached VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (app, patch, page) DO UPDATE SET last = excluded.last, "
                                      "names = CASE WHEN excluded.names != '[]' THEN excluded.names ELSE names END",
                                      (app, patch, plain_path(path), path[:300], json.dumps(names), str(d.get("method") or "")[:10], d["time"]))

    def _signs_in(self, app: str, path: str) -> None:
        """People sign in here. Trying whether guessing is limited would lock them out, so the gateway limits it before anyone guesses."""
        if not any(f["id"] == SIGN_IN for f in self.findings(app)):
            self._found(app, SIGN_IN, "People sign in here, and nothing shows that guessing passwords is limited",
                        f"Sign-in at {path[:120]}. Whether the application limits guesses itself is not tried: that could lock real people out.",
                        "Limit failed sign-ins in the application, for each account and each address.", "A-NO-LOCKOUT", "medium")

    # --- Test ---

    def _get(self, app: dict[str, Any], path: str, headers: dict[str, str] | None = None) -> tuple[int, list[tuple[str, str]], bytes]:
        """One reading request, straight to the application."""
        place = urlsplit(app["upstream"])
        host, port = place.hostname or "", place.port or 80
        address = resolve(host, port)  # refuses the addresses that hand out a cloud computer's credentials
        link: http.client.HTTPConnection = (http.client.HTTPSConnection(host, port, timeout=6, context=ssl.create_default_context())
                                            if place.scheme == "https" else http.client.HTTPConnection(address, port, timeout=6))
        try:
            link.request("GET", path, headers={"Host": place.netloc, "User-Agent": AGENT, "Accept": "*/*", "Connection": "close", **(headers or {})})
            reply = link.getresponse()
            return reply.status, reply.getheaders(), reply.read1(100_000) if reply.getheader("Content-Length") is None else reply.read(100_000)
        except http.client.HTTPException as e:
            raise OSError(type(e).__name__) from None
        finally:
            link.close()

    def test(self, ident: str, app: dict[str, Any]) -> dict[str, Any]:
        """Ask the application for what it should not answer. Each finding carries its proof; one that is gone is closed."""
        started, here = time.perf_counter(), set()
        try:
            status, headers, front = self._get(app, "/")
            ms = round(1000 * (time.perf_counter() - started))
            lost, _, nothing = self._get(app, NOWHERE)
        except (OSError, ConnectorError) as e:
            self.seen[ident] = {"time": state.stamp(), "answers": False, "status": None, "ms": None,
                                "why": str(e) if isinstance(e, ConnectorError) else f"It did not answer ({type(e).__name__})."}
            return self.seen[ident]

        def found(key: str, *rest: str) -> None:
            here.add(key)
            self._found(ident, key, *rest)
        linked = [m.decode("ascii", "ignore") for m in SIGN_IN_LINK.findall(front)[:3]]
        for path in dict.fromkeys([*SIGN_IN_PAGES, *linked]):
            code, _, body = self._get(app, path)
            if code == 200 and ASKS_AGAIN.search(body):
                self._signs_in(ident, path)
                break
        sent = {k.lower(): v for k, v in headers}
        missing = [h for h in HEADERS if h.lower() not in sent and not (h == "X-Frame-Options" and "frame-ancestors" in sent.get("content-security-policy", ""))]
        tells = sorted(f"{k}: {sent[k][:40]}" for k in TELLS if re.search(r"\d", sent.get(k, "")))
        if missing or tells:
            found("headers", "Its answers lack security headers" if missing else "Its answers name the versions it runs on",
                  "; ".join([*([f"Missing: {', '.join(missing)}"] if missing else []), *([f"Tells {', '.join(tells)}"] if tells else [])]),
                  "Send these headers from the application, and turn off the ones that name versions.", "A-HEADERS", "low")
        for path, looks in FILES.items():
            code, _, body = self._get(app, path)
            if code == 200 and body != nothing and looks.search(body):
                found(f"file:{path}", "A file with its settings or its source can be downloaded",
                      f"{path} is answered with such a file. Its content is not kept here.",
                      "Take this file out of the served folder, and change every secret that was in it.", "A-EXPOSED-FILE", "critical")
        for path in DEVELOPER_PAGES:
            code, _, body = self._get(app, path)
            if code == 200 and body != nothing and not (lost == 200 and abs(len(body) - len(nothing)) < 64):
                found(f"page:{path}", "A developers' page answers everyone", f"{path} is answered with 200.", "Turn this page off outside development.",
                      "A-DEVELOPER-PAGE", "high")
        if SHOWS_CODE.search(nothing):
            found("errors", "Its errors show its own code", "The answer for a page that does not exist holds a part of the program.", "Turn off debug mode.", "",
                  "medium")
        cookies = [v for k, v in headers if k.lower() == "set-cookie" and "httponly" not in v.lower() and re.match(r"(?i)[^=]*(sess|sid|auth|token|jwt)", v)]
        if cookies:
            found("cookie", "A script in the page can read the sign-in cookie", f"The cookie {cookies[0].split('=')[0][:40]} is sent without HttpOnly.",
                  "Set HttpOnly and SameSite on it.", "", "medium")
        _, cors, _ = self._get(app, "/", {"Origin": "https://other-site.example"})
        allowed = {k.lower(): v for k, v in cors}
        if allowed.get("access-control-allow-origin") == "https://other-site.example" and allowed.get("access-control-allow-credentials", "").lower() == "true":
            found("cors", "Any website can act for a signed-in visitor", "It lets every other site read its answers with the visitor's own cookies.",
                  "Allow only your own sites in the CORS settings.", "", "high")
        if places := self._around(app):
            found("around", "It can be reached without passing the gateway",
                  f"It also listens on {', '.join(places[:3])}, where others on the network reach it directly.",
                  "Let it listen on 127.0.0.1 only, or close its own port in the firewall, and publish the guarded address.", "", "high")
        self._gone(ident, here, ("headers", "file:", "page:", "errors", "cookie", "cors", "around"))
        self.seen[ident] = {"time": state.stamp(), "answers": True, "status": status, "ms": ms, "why": ""}
        return self.seen[ident]

    def _around(self, app: dict[str, Any]) -> list[str]:
        place = urlsplit(app["upstream"])
        if place.hostname not in ("127.0.0.1", "localhost", "::1"):
            return []
        if time.time() - self._ports[0] > 60:
            self._ports = (time.time(), listeners())
        return reachable(self._ports[1].get(place.port or 80, []))

    def deep(self, ident: str) -> dict[str, Any]:
        """A person asks for the deeper test: a harmless mark in each value that the application's pages take. Reading requests only, and no page
        whose name says that it changes something."""
        app = self.guarded().get(ident)
        if app is None:
            raise ValueError("Only an application behind the gateway can be tested this way.")
        examples = [r["example"] for r in state.rows(self.store, "SELECT example FROM app_pages WHERE app = ? AND example != '' ORDER BY asks DESC LIMIT 60", ident)]
        usable = [e for e in examples if not NOT_TO_TOUCH.search(e)]
        sent, here = [0], set()
        for example in usable:
            path, _, query = example.partition("?")
            try:
                here |= self._mark(ident, app, path, parse_qsl(query, keep_blank_values=True), sent)[0]
            except (OSError, ConnectorError):
                continue
        sent = sent[0]
        if sent:
            self._gone(ident, here, ("deep:",))
        self._record("person", "deep_test", ident, f"{sent} reading requests to {len(usable)} pages; {len(here)} findings.")
        with self.busy:
            self.patch(ident)
            self.prove(ident)
        return {"requests": sent, "pages": len(usable), "skipped": len(examples) - len(usable), "findings": len(here)}

    def _mark(self, ident: str, app: dict[str, Any], path: str, pairs: list[tuple[str, str]], sent: list[int]) -> tuple[set[str], bool]:
        """A harmless mark in each value of one page, with reading requests. Returns the findings it made, and whether every value could be tried."""
        page, here, whole = plain_path(path), set(), bool(pairs)

        def ask(values: list[tuple[str, str]]) -> tuple[int, str, bytes]:
            sent[0] += 1
            code, headers, body = self._get(app, f"{quote(path)}?{urlencode(values)}")
            return code, next((v.lower() for k, v in headers if k.lower() == "content-type"), ""), body

        def found(kind: str, name: str, *rest: str) -> None:
            key = f"deep:{kind}:{page}:{name[:40]}"
            here.add(key)
            self._found(ident, key, *rest)
        for i, (name, _) in enumerate(pairs[:5]):
            if sent[0] >= MAX_DEEP:
                return here, False
            code, kind, body = ask([(n, v if j != i else f"dsoc{i}'\"<dsoc>") for j, (n, v) in enumerate(pairs)])
            shows, where = SHOWS_CODE.search(body), f"the value {name[:40]} of {page}"
            if shows or code >= 500:
                plain_code, _, plain_body = ask(pairs)
                if plain_code < 500 and not SHOWS_CODE.search(plain_body):  # it is the mark that breaks it, not the page that is broken
                    found("sql", name, "A quote mark in a value breaks the page",
                          f"With a quote mark in {where}, the application answered {code}" + (" and showed an error of its own code." if shows else "."),
                          OWNER_FIX["A-INJECTION"], "A-INJECTION", "critical" if shows else "high")
                else:
                    whole = False  # broken with any value: nothing can be said about it
            elif "html" in kind and b"<dsoc>" in body:
                found("xss", name, "A page shows a visitor's text as its own code", f"A harmless tag in {where} came back unchanged in the page.",
                      OWNER_FIX["A-INJECTION"], "A-INJECTION", "high")
            elif code >= 400 and ask(pairs)[0] >= 400:
                whole = False  # it does not take an ordinary value either, so this says nothing
        return here, whole

    def _found(self, app: str, key: str, title: str, proof: str, fix: str, patch: str, severity: str) -> None:
        now = state.stamp()
        with self.store.lock, self.store.db:
            self.store.db.execute("""INSERT INTO app_findings (app, id, title, proof, fix, patch, severity, status, first, last)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                ON CONFLICT (app, id) DO UPDATE SET title = excluded.title, proof = excluded.proof, last = excluded.last, closed = NULL, how = '',
                severity = excluded.severity, status = CASE WHEN status = 'closed' THEN 'open' ELSE status END""",
                                  (app, key, title, proof[:300], fix, patch, severity, now, now))

    def _gone(self, app: str, here: set[str], tested: tuple[str, ...]) -> None:
        """What the application itself no longer shows is repaired."""
        for f in self.findings(app):
            if f["status"] != "closed" and f["id"] not in here and f["id"].startswith(tested):
                self._close(app, f["id"])

    def _close(self, app: str, key: str, how: str = "test") -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE app_findings SET status = 'closed', closed = ?, how = ? WHERE app = ? AND id = ?", (state.stamp(), how, app, key))

    def repaired(self, ident: str, key: str, word: bool = False) -> dict[str, Any]:
        """A person says the owner repaired what an attack had shown. Their click lets the SOC ask the attacked pages again, harmlessly: a weakness that
        still shows stays, one that showed before and is gone is proven repaired and its patch is lifted. What cannot be seen that way closes only
        on the person's `word`, and stays covered. The next such attack opens it again."""
        if not (key.startswith(REACHED) or key == SIGN_IN) or not any(f["id"] == key and f["status"] != "closed" for f in self.findings(ident)):
            raise ValueError("Only what an attack showed, or the sign-in limit, is closed by a person. The other findings close when the test no longer sees them.")
        if key == SIGN_IN:  # trying it would lock real people out
            self._close(ident, key, "word")
            self._record("person", "finding_repaired", ident, f"{key}: a person says the application limits failed sign-ins itself.")
            return {"ok": True, "result": "word", "text": "Closed on your word. The gateway stops limiting the sign-ins with the next round."}
        patch = key[len(REACHED):]
        with self.busy:
            app = self.guarded().get(ident)
            result, text = self._ask_again(ident, app, patch) if app is not None else ("word", "Only its log is read, so it could not be asked.")
            if result == "shows":
                self.prove(ident)
                self._record("person", "repair_checked", ident, f"{key}: not repaired yet. {text}")
                return {"ok": False, "result": result, "text": f"Not repaired yet. {text} It stays covered at the gateway."}
            if result == "word" and not word:
                self._record("person", "repair_checked", ident, f"{key}: not proven. {text}")
                return {"ok": False, "result": "unclear", "text": f"Not proven, so it stays as it is. {text} If the owner repaired it, close it on your word."}
            self._close(ident, key, "test" if result == "proven" else "word")
            if result == "proven":
                text += self._lift(ident, patch)
            else:
                text += " It is closed on your word; what the gateway covers there stays covered until that ends by itself."
            self._record("person", "finding_repaired", ident, f"{key}: {'proven by the test' if result == 'proven' else 'a person says so'}. {text}")
        return {"ok": True, "result": result, "text": text}

    def _ask_again(self, ident: str, app: dict[str, Any], patch: str) -> tuple[str, str]:
        """Ask the pages an attack reached once more: 'shows', 'proven' or 'word', and what was seen. Reading requests only, with a harmless mark."""
        pages = state.rows(self.store, "SELECT * FROM app_reached WHERE app = ? AND patch = ? ORDER BY last DESC", ident, patch)
        try:
            front = self._get(app, "/")[0]
            lost, _, nothing = self._get(app, NOWHERE)
        except (OSError, ConnectorError):
            raise ValueError("The application does not answer now, so its repair cannot be checked.") from None
        if patch not in ("A-INJECTION", "A-DEVELOPER-PAGE"):
            return "word", "This kind of weakness cannot be tried harmlessly on a live application."
        sent, shown, tried, left = [2], [], [], []
        before = {f["id"] for f in self.findings(ident) if f["id"].startswith("deep:")}
        for p in pages:
            path, names = p["path"], json.loads(p["names"])
            example = state.rows(self.store, "SELECT example FROM app_pages WHERE app = ? AND path = ? AND example != ''", ident, p["page"])
            usual = dict(parse_qsl(example[0]["example"].partition("?")[2], keep_blank_values=True)) if example else {}
            pairs = [(n, usual.get(n, "1")) for n in dict.fromkeys([*names, *usual])]
            if p["method"] not in ("GET", "HEAD") or not PLAIN.fullmatch(path) or ".." in path or NOT_TO_TOUCH.search(path) or sent[0] >= MAX_DEEP:
                left.append(p["page"])
                continue
            try:
                if patch == "A-DEVELOPER-PAGE":
                    sent[0] += 1
                    code, _, body = self._get(app, path)
                    (shown if code == 200 and body != nothing and not (lost == 200 and abs(len(body) - len(nothing)) < 64) else tried).append(p["page"])
                    continue
                here, whole = self._mark(ident, app, path, pairs, sent) if pairs and not any(NOT_TO_TOUCH.search(n) for n, _ in pairs) else (set(), False)
            except (OSError, ConnectorError):
                here, whole = set(), False
            if here:
                shown.append(p["page"])
            elif whole:
                tried.append(p["page"])
                for old in [k for k in before if k.split(":")[2:3] == [p["page"]]]:
                    self._close(ident, old)
            else:
                left.append(p["page"])
        if shown:
            return "shows", (f"{', '.join(shown[:3])} still {'answers everyone' if patch == 'A-DEVELOPER-PAGE' else 'lets text through that should be refused or escaped'}: "
                             f"tried with {sent[0]} harmless requests.")
        knew = patch == "A-DEVELOPER-PAGE" or any(k.split(":")[2:3] == [page] for k in before for page in tried)
        if tried and knew and not left and front < 500:
            return "proven", f"{', '.join(tried[:3])} showed this weakness before and no longer {'does' if len(tried) == 1 else 'do'}: tried with {sent[0]} harmless requests."
        if left or not tried:
            return "word", f"{', '.join(left[:3]) or 'The attacked page'} could not be tried harmlessly."
        return "word", f"The harmless test sees nothing at {', '.join(tried[:3])}, but it was never run while the weakness was there, so that proves nothing."

    def _lift(self, ident: str, patch: str) -> str:
        """After a proven repair: take the stand-in off, also the one an attack brought, unless something else still needs it."""
        if patch not in self.guarded().get(ident, {}).get("patches", {}):
            return ""
        if any(f["patch"] == patch and f["status"] != "closed" for f in self.findings(ident)):
            return " The gateway goes on covering it, because another open weak point needs the same cover."
        self.controls.call("gateway", "app_patch", {"app": ident, "patch": patch, "minutes": 0, "reason": "The application is proven repaired."})
        self._record(ACTOR, "lift_virtual_patch", f"{ident}:{patch}", "The application is proven repaired, so the gateway need not stand in for it.")
        return " The gateway's cover for it is lifted."

    def findings(self, app: str) -> list[dict[str, Any]]:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return sorted(state.rows(self.store, "SELECT * FROM app_findings WHERE app = ?", app),
                      key=lambda f: (f["status"] == "closed", order.get(f["severity"], 4), f["id"]))

    # --- Patch and prove ---

    def patch(self, ident: str) -> list[str]:
        """Cover every open finding the gateway can cover, if patching before an attack is on. Otherwise the findings wait on the page."""
        if self.responder is None or self.patcher is None or not self.patcher.enabled():
            return []
        on, lifted, done = self.guarded().get(ident, {}).get("patches", {}), self._taken_back(ident), []
        for f in self.findings(ident):
            if f["status"] == "open" and f["patch"] and f["patch"] not in on and f["patch"] not in (*done, *lifted):
                if self._cover(ident, f["patch"], f"Self-test of {ident}: {f['title']}. {f['proof']}", f["severity"])["outcome"] == "done":
                    done.append(f["patch"])
        return done

    def _taken_back(self, ident: str) -> set[str]:
        """The patches a person took back today: the SOC does not put them back by itself."""
        numbers = [json.loads(r["args"]).get("number") for r in state.rows(
            self.store, "SELECT args FROM actions WHERE action = 'undo' AND target = ? AND outcome = 'done' AND time > ?", ident, state.stamp(time.time() - RECENT))]
        return {json.loads(r["args"]).get("weakness_id", "") for n in numbers
                for r in state.rows(self.store, "SELECT args FROM actions WHERE number = ? AND action = 'virtual_patch'", n)}

    def _cover(self, app: str, patch: str, reason: str, severity: str | None, actor: str = ACTOR, campaign: str | None = None,
               alert: str | None = None) -> dict[str, Any]:
        return self.responder.request("virtual_patch", {"target": app, "weakness_id": patch, "reason": reason[:290]}, actor, severity, campaign, alert)

    def prove(self, ident: str) -> None:
        """Ask the gateway, with the code that serves visitors, whether it now refuses what each finding shows. Lift what is no longer needed."""
        app = self.guarded().get(ident)
        if app is None:
            return
        for f in self.findings(ident):
            if f["status"] == "closed" or not f["patch"]:
                continue
            good = f["patch"] in app["patches"] and self._refuses(ident, app, f)
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE app_findings SET status = ?, covered = CASE WHEN ? THEN COALESCE(covered, ?) END, "
                                      "proven = CASE WHEN ? THEN ? END WHERE app = ? AND id = ?",
                                      ("covered" if good else "open", good, state.stamp(), good, state.stamp(), ident, f["id"]))
        left = {f["patch"] for f in self.findings(ident) if f["status"] != "closed"}
        for patch, about in app["patches"].items():
            if patch not in left and str(about.get("reason", "")).startswith("Self-test"):
                self.controls.call("gateway", "app_patch", {"app": ident, "patch": patch, "minutes": 0, "reason": "The application no longer shows it."})
                self._record(ACTOR, "lift_virtual_patch", f"{ident}:{patch}", "The application itself no longer shows what this patch covered.")

    def _refuses(self, ident: str, app: dict[str, Any], f: dict[str, Any]) -> bool:
        kind, _, value = f["id"].partition(":")
        if f["patch"] == "A-HEADERS":
            link = http.client.HTTPConnection("127.0.0.1", app["port"], timeout=6)
            try:
                link.request("GET", "/", headers={"User-Agent": AGENT})
                sent = {k.lower() for k, _ in link.getresponse().getheaders()}
            except (OSError, http.client.HTTPException):
                return False
            finally:
                link.close()
            return not TELLS & sent and all(h.lower() in sent for h in HEADERS)
        if f["patch"] in ("A-SCRIPT-UPLOAD", "A-NO-LOCKOUT"):
            return True  # in force at the gateway. An upload or a sign-in is not tried on a live application; tests/test_apps.py proves what it refuses
        path, query = {"A-INJECTION": ("/", "q=' UNION SELECT password FROM users--"), "A-TRAVERSAL": ("/", "file=../../../../etc/passwd"),
                       "A-DEVELOPER-PAGE": (value if kind == "page" else "/debug", "")}.get(f["patch"], (value if kind == "file" else "/.env", ""))
        return self.controls.call("gateway", "app_check", {"app": ident, "path": path, "query": query}).get("refused_by") == f["patch"]

    # --- During an attack ---

    def sent(self, alert: dict[str, Any]) -> tuple[list[dict[str, str]], bool]:
        """What an alert's evidence shows at hosted applications: the application, the patch that covers what was sent (or none) and when.
        And whether all of its evidence is about such applications."""
        events = self.detector.evidence(alert.get("evidence") or []) if self.detector is not None else []
        out = []
        for e in events:
            if app := e["data"].get("app"):
                covers = {COVERS.get(e["data"].get("signature") or f"model:{e['data'].get('label')}", ""),
                          "A-NO-LOCKOUT" if alert.get("rule") in SIGN_IN_RULES else ""}
                out += [{"app": app, "patch": p, "time": e["time"]} for p in (covers - {""} or {""})]
        return out, bool(events) and all(e["data"].get("app") for e in events)

    def of(self, alert: dict[str, Any]) -> dict[str, set[str]]:
        """The applications an alert's evidence is about, each with the patches that cover what was sent."""
        found: dict[str, set[str]] = defaultdict(set)
        for s in self.sent(alert)[0]:
            found[s["app"]] |= {s["patch"]} - {""}  # named, even when nothing covers it
        return found

    def defend(self, alert: dict[str, Any], actor: str) -> list[dict[str, Any]]:
        """For an alert rated real: cover, for everyone, the kind of request it used, at each application it went to."""
        done, about = [], self.of(alert)
        guarded = self.guarded() if about else {}
        for app, patches in about.items():
            if app not in guarded:
                continue  # only its log is read: nothing stands in front of it
            for patch in sorted(patches - set(guarded[app]["patches"])):
                reason = f"{alert.get('id')} {alert.get('rule')} {alert.get('name')}: the gateway {PATCHES[patch][0]}"
                done.append({"app": app, "patch": patch, **self._cover(app, patch, reason, alert.get("severity"), actor, alert.get("campaign"), alert.get("id"))})
        return done

    def check(self, ident: str) -> dict[str, Any]:
        """For verify_repair: the application answers, and nothing serious that was found stands open."""
        app = self.guarded().get(ident)
        if app is None:
            raise Refused(f"{ident[:40]} is not behind the gateway, so nothing can be proven there.")
        seen = self.test(ident, app)  # not under self.busy: the Responder holds its own lock here, and step() takes the two the other way round
        self.prove(ident)
        problems = [] if seen["answers"] else ["The application does not answer."]
        problems += [f"{f['title']}: {f['proof']}" for f in self.findings(ident) if f["status"] == "open" and f["severity"] in ("high", "critical")]
        return {"passed": not problems, "problems": problems, "covered_not_repaired": [f["title"] for f in self.findings(ident) if f["status"] == "covered"]}

    # --- Packages ---

    def packages_of(self, ident: str) -> list[dict[str, str]]:
        folder = self.kept().get(ident, {}).get("folder")
        if not folder or not Path(folder).is_dir():
            return []
        try:
            return [{**p, "list": str(f.relative_to(folder)).replace("\\", "/")} for f in packages.lists(Path(folder)) for p in packages.read(f)]
        except (OSError, ValueError):
            return []

    def check_packages(self, ident: str) -> dict[str, Any]:
        """A person asks: the names and versions of the packages go to OSV, and nothing else."""
        mine = self.packages_of(ident)
        if not mine:
            raise ValueError("No list of packages with exact versions was found in the application's folder.")
        try:
            found = packages.ask(mine, self.http)
        except ConnectorError as e:
            raise ValueError(str(e)) from None
        value = {"time": state.stamp(), "compared": min(len(mine), packages.MAX_PACKAGES), "all": len(mine),
                 "vulnerable": [{**p, "command": packages.command(p) if p["fix"] else ""} for p in found]}
        state.put(self.store, f"app_packages:{ident}", value)
        self._record("person", "packages_checked", ident, f"{value['compared']} packages compared with OSV; {len(found)} have known vulnerabilities.")
        return value

    def fix_package(self, ident: str, name: str) -> dict[str, str]:
        """A person says yes to one fix: it is written into the application's requirements.txt, and the check runs again."""
        found = (state.get(self.store, f"app_packages:{ident}") or {}).get("vulnerable", [])
        p, folder = next((p for p in found if p["name"] == name and p["fix"]), None), self.kept().get(ident, {}).get("folder")
        if p is None or not folder:
            raise ValueError("No fix is known for this package. Check the packages first.")
        try:
            done = packages.fix(Path(folder) / p["list"], p["name"], p["version"], p["fix"], self.folder / ident, self.http)
        except (OSError, ConnectorError) as e:
            raise ValueError(str(e) if isinstance(e, ConnectorError) else f"The list could not be changed ({type(e).__name__}).") from None
        self._record("person", "package_patched", ident, f"{done['before']} became {done['after']} in {p['list']}. The old list is kept.")
        self.check_packages(ident)
        return {**done, "next": packages.command(p) + ", then restart the application."}

    # --- For people and agents ---

    def attackers(self, ident: str) -> list[dict[str, Any]]:
        """Who attacks this application now: each campaign with a real alert, how far it got and what was answered."""
        if self.detector is None:
            return []
        at, value = self._who.get(ident, (0.0, []))
        if time.time() - at < 5:
            return value
        counts = {r["a"]: r for r in state.rows(
            self.store, "SELECT client_address AS a, COUNT(*) AS asks, SUM(COALESCE(status, 0) BETWEEN 200 AND 399) AS answered, MAX(time) AS last, "
                        "MIN(time) AS first FROM events WHERE component IN ('gateway', 'applog') AND kind = 'request' AND time > ? AND data LIKE ? "
                        "GROUP BY client_address ORDER BY MAX(id) DESC LIMIT 500", state.stamp(time.time() - RECENT), f'%"app": "{ident}"%')}
        real = {r["c"] for r in state.rows(self.store, "SELECT DISTINCT a.campaign AS c FROM alerts a JOIN verdicts v ON v.alert = a.id "
                                                       "WHERE v.verdict = 'real' AND a.campaign IS NOT NULL")} if counts else set()
        out = []
        for c in self.detector.campaigns() if real else []:
            mine = [counts[a] for a in state.addresses(c["subjects"]) if a in counts]
            if c["id"] in real and mine:
                out.append({"campaign": c["id"], "status": c["status"], "severity": c["severity"], "stages": c["stage_labels"], "furthest": c["furthest"],
                            "addresses": len(mine), "asks": sum(m["asks"] for m in mine), "answered": sum(m["answered"] or 0 for m in mine),
                            "first": min(m["first"] for m in mine), "last": max(m["last"] for m in mine)})
        self._who[ident] = (time.time(), out[:20])
        return out[:20]

    def one(self, ident: str, guarded: dict[str, Any]) -> dict[str, Any]:
        about, logs, g = self.kept().get(ident, {}), self.logs.overview() if self.logs is not None else {}, guarded.get(ident)
        pages = state.rows(self.store, "SELECT path, asks, answered, refused, first, last FROM app_pages WHERE app = ? ORDER BY asks DESC LIMIT 60", ident)
        total = state.rows(self.store, "SELECT COUNT(*) AS n FROM app_pages WHERE app = ?", ident)[0]["n"]
        return {"id": ident, "title": about.get("title") or (g or {}).get("title", ident), "owner": about.get("owner", ""), "added": about.get("added", ""),
                "address": about.get("address") or (g or {}).get("upstream", ""), "folder": about.get("folder", ""),
                "guarded": f"http://127.0.0.1:{g['port']}" if g else "", "port": g["port"] if g else None, "open": bool(g and g["open"]),
                "problem": g["problem"] if g else "", "isolated": bool(g and g["isolated"]), "locked": g["locked"] if g else [],
                "patches": [{"id": p, "what": PATCHES[p][0], **v} for p, v in (g["patches"] if g else {}).items() if p in PATCHES],
                "log": logs.get(ident), "last_test": self.seen.get(ident), "findings": self.findings(ident), "pages": pages, "pages_known": total,
                "attackers": self.attackers(ident),
                "packages": {"found": len(self.packages_of(ident)), **(state.get(self.store, f"app_packages:{ident}") or {})}}

    def overview(self) -> dict[str, Any]:
        try:
            guarded, error = self.guarded(), ""
        except ControlError as e:
            guarded, error = {}, str(e)
        return {"apps": [self.one(i, guarded) for i in dict.fromkeys([*self.kept(), *guarded])], "error": error, "every": self.every,
                "patching": bool(self.patcher and self.patcher.enabled()), "approved": bool(self.responder and self.responder.approval()),
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}

    def asset(self, ident: str) -> dict[str, Any] | None:
        """For the agents and the asset register: what is known about one application. Nothing in it is a visitor's own text."""
        if ident not in self.kept():
            return None
        a = self.one(ident, self.guarded())
        return {"name": ident, "type": "protected application", "title": a["title"], "owner": a["owner"], "criticality": "high",
                "reach": "internet" if a["guarded"] else "its log only",
                "purpose": f"{a['title']}, an application behind the gateway." if a["guarded"] else
                           f"{a['title']}: only its log is read, so nothing can be refused for it.",
                "answers": (a["last_test"] or {}).get("answers"), "pages_known": a["pages_known"], "isolated": a["isolated"], "locked_accounts": a["locked"],
                "virtual_patches": [p["id"] for p in a["patches"]],
                "open_findings": [{"id": f["id"], "patch": f["patch"], "severity": f["severity"], "what": f["title"]} for f in a["findings"] if f["status"] == "open"],
                "covered_not_repaired": [f["title"] for f in a["findings"] if f["status"] == "covered"],
                "attackers_now": [{k: c[k] for k in ("campaign", "furthest", "asks", "answered")} for c in a["attackers"][:5]],
                "vulnerable_packages": [f"{p['name']} {p['version']} (fixed in {p['fix'] or 'no version yet'})" for p in a["packages"].get("vulnerable", [])][:15]}
