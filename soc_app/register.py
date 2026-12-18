"""The asset register: everything that would hurt the business if it were stolen, misused or stopped, whether or not anyone wrote it down.

No one source knows every asset, so this part puts several side by side and names the differences. `ASSETS.md` holds the definition. Every
SWEEP_EVERY seconds, in code and without an AI:

1. Signal. It reads the gateway's log for what each sender asked for. Attackers look for doors nobody listed, so what they ask for is
   a lead. A lead alone never becomes an asset: anyone can ask for anything, and an attacker could fill the register with inventions.
2. Confirm. It asks the application itself whether the path is a real door (the control `doors`, which uses the code that serves every
   visitor). Nothing is opened, so no decoy is touched and no alert is raised.
3. Ahead of an attack, the same question is asked for every path any attacker ever asked for and for COMMON, under every place the
   gateway passes on to. So a door can be found before anyone tries it.
4. Expand. Each confirmed door carries what it leads to: a password, a system, data.
5. Secure. An open weak point behind a door that attackers asked for goes to the patcher (soc_app/patching.py), which shields, closes and
   proves it, only inside the approved response plan.

For the applications a person added, the same is kept for each of their pages (`app_touches`): who asked, what was answered, what the gateway
refused. A computer that a connected tool names is kept with the tool's own id for it. `involved` then says, for one attack, which assets it
went to, by their id in this register, and which known device stands behind an attacking address, if any.

Beside the doors it holds the systems, identities, data, software and suppliers that the SOC can confirm by itself. Each record says what
is claimed (on the company's list), seen (in traffic or on this computer), confirmed (by the SOC's own check) and protected, and what is
missing. A blank is a finding. Paths are what a sender chose: kept as data, shown as text, and never given to an AI unless confirmed, and
then under the application's own name for the door.
"""

import json
import re
import threading
import time
from collections import defaultdict
from typing import Any, Callable

from . import state
from .assets import EPHEMERAL, reachable
from .detection import CAMPAIGN_GAP, computer
from .telemetry import Store

SWEEP_EVERY = 20
BATCH, BATCHES = 5000, 20    # events read at a time, and batches in one sweep: the first sweeps catch up with the stored history
MAX_PATHS = 4000             # different paths kept; past it only one that was answered is added
MAX_EACH = 300               # different paths kept for one address, so that one scanner cannot fill the list
ASK_AT_ONCE = 200            # what the applications accept in one question
MISSING_AGAIN = 300          # seconds until a path that did not exist is asked about again
PLACES_EVERY = 60            # seconds between readings of the listening addresses
RECENT = 30 * 60             # seconds in which an attacker counts as active, for what is likely next
TYPES = {"door": "Doors", "system": "Systems", "identity": "Identities", "data": "Data", "software": "Software", "supplier": "Suppliers"}
HOW = {"list": "The company's list", "attack": "Attack traffic", "visitors": "Ordinary visitors", "check": "The SOC's own check",
       "sweep": "The sweep of this computer", "code": "The application's own code", "tool": "A connected tool"}
MAX_COMPUTERS = 2000         # computers kept that connected tools named
IMPORTANCE = ("low", "medium", "high", "critical")
NOT_PROTECTED = {"weak", "claim", "exposed", "blind", "unchecked", "path"}  # findings that keep an asset from counting as protected
# Paths that scanners everywhere ask for: no knowledge of this company, only what any web server is tried for.
COMMON = ("/admin", "/administrator", "/api", "/api/docs", "/api/keys", "/api/users", "/backup", "/backup.zip", "/config", "/config.json",
          "/console", "/customers", "/dashboard", "/db.sql", "/debug", "/docs", "/dump.sql", "/env", "/export", "/files", "/graphql", "/health",
          "/info", "/internal", "/login", "/logs", "/manage", "/metrics", "/old", "/payments", "/private", "/robots.txt", "/server-status",
          "/setup", "/static/", "/staff", "/status", "/swagger.json", "/test", "/tmp", "/upload", "/uploads/", "/users", "/version")
# What a port number usually stands for. Only a hint: the number does not prove what listens there.
USUALLY = {22: "SSH", 135: "Windows RPC", 139: "Windows file sharing", 445: "Windows file sharing", 3306: "MySQL", 3389: "Remote Desktop",
           5040: "a Windows service", 5357: "Windows device discovery", 5432: "PostgreSQL", 5985: "Windows remote management",
           5986: "Windows remote management", 47001: "Windows remote management"}
BUSINESS = {"portal": "Customer portal", "records": "Payments and records", "records-service": "Payments and records"}
SECURITY = "Security operations"
# What each thing leads to once somebody has it. The applications say where their doors lead; this says what comes after.
LEADS = {"records-service": ("records",), "records": ("customer-records", "payments")}
ASSET = {"records-service": ("identity:records-service",), "customer-records": ("data:customer-records",), "payments": ("data:payments",),
         "uploads": ("data:uploads",), "accounts": ("identity:customer", "identity:staff")}  # what a thing at the end of a chain is in the register
DATA = {"customer-records", "payments", "uploads", "records-service"}  # reached by anyone without a sign-in, each is an exposure
VARIABLE = re.compile(r"(?<=/)(?:\d+|[0-9a-fA-F]{8,})(?=/|$)")
NOT_PLAIN = re.compile(r"[^\x20-\x7e]")


def home_answer(home: dict[str, str], app: str, path: str, status: int, size: Any) -> bool:
    """Whether this answer is only the application's home page, given for a path it does not have (a single-page application answers
    every unknown path so). Learns the home page's size from the application's own answers to "/" and index.html into `home`; until it
    knows it, nothing is taken for the home page."""
    size = str(size if size is not None else "")
    if status == 200 and size.isdecimal() and int(size) > 0 and path in ("/", "/index.html"):
        home[app] = size
        return False
    return status == 200 and bool(size) and size == home.get(app)


def plain_path(path: str) -> str:
    """A path as it is kept: printable, at most 120 characters, with numbers and ids as one, so that 500 customers are one door."""
    return VARIABLE.sub("0", NOT_PLAIN.sub("?", path.split("?")[0]))[:120]


class Register:
    def __init__(self, store: Store, controls: Any, inventory: Any = None, patcher: Any = None, supplychain: Any = None, facts: Any = None,
                 every: float = SWEEP_EVERY, vulnscan: Any = None):
        self.store, self.controls, self.inventory, self.patcher, self.supplychain = store, controls, inventory, patcher, supplychain
        self.facts = facts or (lambda: [])  # the outside services in use, as [(name, what it is)]
        self.applications: Any = None  # the other applications this SOC protects (soc_app/applications.py), set by App.attach
        self.vulnscan = vulnscan  # compares the software with the published vulnerabilities (soc_app/vulnscan.py)
        self.every, self.stopped, self.thread, self.errors = every, threading.Event(), None, 0
        self.answers: dict[str, tuple[float, dict[str, Any]]] = {}  # path -> when it was asked about, and what the application said
        self.own: dict[str, dict[str, Any]] = {}                    # the applications' own lists of doors, to measure discovery against
        self.routes: dict[str, str] = {}                            # what the gateway passes on from outside, and to whom
        self.last: dict[str, Any] = {}
        self._places: tuple[float, dict[int, list[str]]] = (0.0, {})
        self.busy = threading.Lock()
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS asset_touches (
                    path TEXT NOT NULL, address TEXT NOT NULL, asks INTEGER NOT NULL, answered INTEGER NOT NULL, first TEXT NOT NULL,
                    last TEXT NOT NULL, PRIMARY KEY (path, address));
                CREATE TABLE IF NOT EXISTS asset_register (
                    id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, sources TEXT NOT NULL, confirmed TEXT, status TEXT NOT NULL,
                    ended TEXT, details TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS asset_words (id TEXT PRIMARY KEY, owner TEXT NOT NULL, importance TEXT NOT NULL, time TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS app_touches (
                    app TEXT NOT NULL, path TEXT NOT NULL, address TEXT NOT NULL, asks INTEGER NOT NULL, answered INTEGER NOT NULL, refused INTEGER NOT NULL,
                    first TEXT NOT NULL, last TEXT NOT NULL, PRIMARY KEY (app, path, address));
                CREATE INDEX IF NOT EXISTS app_touches_address ON app_touches (address);
                CREATE TABLE IF NOT EXISTS outside_computers (
                    name TEXT PRIMARY KEY, tool TEXT NOT NULL, device TEXT NOT NULL, alerts INTEGER NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL);
            """)
        self.kept: dict[str, int] = defaultdict(int)  # address -> paths kept for it
        self.paths: set[str] = set()
        for r in state.rows(store, "SELECT path, address FROM asset_touches"):
            self.kept[r["address"]] += 1
            self.paths.add(r["path"])
        self.kept_at: dict[tuple[str, str], int] = {(r["app"], r["address"]): r["n"] for r in state.rows(  # the same for hosted applications
            store, "SELECT app, address, COUNT(*) AS n FROM app_touches GROUP BY app, address")}
        self._shown: dict[str, tuple[int, float, list[str]]] = {}  # alert -> its hits, until when it holds, and the assets its evidence is about
        # Many applications answer any unknown path with their home page and 200 (Juice Shop and other single-page applications). Such an
        # answer proves no door: the size of each application's home page, from its own answers to "/", tells it apart (`catch_all`).
        self.home: dict[str, str] = {}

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
                self.sweep()
            except Exception:  # noqa: BLE001  a part may be restarting; the next sweep tries again
                self.errors += 1
            self.stopped.wait(self.every)

    def sweep(self) -> dict[str, Any]:
        with self.busy:
            read = self.follow()
            senders = self.senders()
            touches = state.rows(self.store, "SELECT * FROM asset_touches")
            found: dict[str, dict[str, Any]] = {}
            silent = self._doors(found, touches, senders)
            silent |= self._systems(found, senders)
            self._around(found)
            self._save(found, silent)
            self._secure(found)
            self.last = {"time": state.stamp(), "events_read": read, "attackers": len(senders["attack"]), "visitors": len(senders["visitors"]),
                         "paths": len({t["path"] for t in touches}), "not_answering": sorted(silent)}
            return self.last

    # --- 1. Signal: what each sender asked for ---

    def follow(self) -> int:
        """Read the gateway's new requests, once each. Only whether the application answered is kept, never what was sent."""
        after, read = state.get(self.store, "register_after", 0), 0
        for _ in range(BATCHES):
            if self.stopped.is_set():
                break
            rows = state.rows(self.store, "SELECT id, time, component, kind, client_address, path, status, data FROM events WHERE id > ? "
                                          "ORDER BY id LIMIT ?", after, BATCH)
            if not rows:
                break
            new: dict[tuple[str, str], list[Any]] = {}
            hosted: dict[tuple[str, str, str], list[Any]] = {}
            computers: dict[str, list[Any]] = {}
            for r in rows:
                if r["component"] == "connector" and r["kind"] == "siem_alert":
                    d = json.loads(r["data"])
                    if name := computer(d.get("host")):
                        c = computers.setdefault(name, ["", "", 0, r["time"], r["time"]])
                        c[0], c[1], c[2] = str(d.get("tool") or "")[:80], str(d.get("device") or c[1])[:160], c[2] + 1
                        c[3], c[4] = min(c[3], r["time"]), max(c[4], r["time"])
                    continue
                if r["component"] in ("gateway", "applog") and r["kind"] == "request" and r["client_address"] and str(r["path"] or "").startswith("/") and '"app"' in r["data"]:
                    d = json.loads(r["data"])
                    if d.get("app") and not d.get("via_gateway"):  # its own log repeats what the gateway passed on
                        passed, status = d.get("outcome", "forwarded") == "forwarded", int(r["status"]) if str(r["status"] or "").isdecimal() else 0
                        path = plain_path(r["path"])
                        real = passed and 200 <= status < 400 and not self.catch_all(str(d["app"]), path, status, d.get("bytes"))
                        t = hosted.setdefault((str(d["app"]), path, r["client_address"]), [0, 0, 0, r["time"], r["time"]])
                        t[0], t[1], t[2] = t[0] + 1, t[1] + real, t[2] + (not passed)
                        t[3], t[4] = min(t[3], r["time"]), max(t[4], r["time"])
                    continue
                if r["component"] != "gateway" or r["kind"] != "request" or not r["client_address"] or not str(r["path"] or "").startswith("/"):
                    continue
                if '"app"' in r["data"]:
                    continue  # another application behind the gateway (applications.py): the Portal knows nothing about its doors
                passed = json.loads(r["data"]).get("outcome") == "forwarded"  # a refusal of the gateway says nothing about the door
                t = new.setdefault((plain_path(r["path"]), r["client_address"]), [0, 0, r["time"], r["time"]])
                t[0] += 1
                t[1] += bool(passed and str(r["status"] or "").isdecimal() and 200 <= int(r["status"]) < 400)
                t[2], t[3] = min(t[2], r["time"]), max(t[3], r["time"])
            after, read = rows[-1]["id"], read + len(rows)
            with self.store.lock, self.store.db:
                for (path, address), (asks, answered, first, last) in new.items():
                    if self.store.db.execute("UPDATE asset_touches SET asks = asks + ?, answered = answered + ?, first = MIN(first, ?), "
                                             "last = MAX(last, ?) WHERE path = ? AND address = ?",
                                             (asks, answered, first, last, path, address)).rowcount:
                        continue
                    if not answered and (self.kept[address] >= MAX_EACH or path not in self.paths and len(self.paths) >= MAX_PATHS):
                        continue
                    self.store.db.execute("INSERT INTO asset_touches VALUES (?, ?, ?, ?, ?, ?)", (path, address, asks, answered, first, last))
                    self.kept[address] += 1
                    self.paths.add(path)
                for (app, path, address), (asks, answered, refused, first, last) in hosted.items():
                    if self.store.db.execute("UPDATE app_touches SET asks = asks + ?, answered = answered + ?, refused = refused + ?, first = MIN(first, ?), "
                                             "last = MAX(last, ?) WHERE app = ? AND path = ? AND address = ?",
                                             (asks, answered, refused, first, last, app, path, address)).rowcount:
                        continue
                    if self.kept_at.get((app, address), 0) >= MAX_EACH:
                        path = ""  # one scanner cannot fill the list: what more it asks for is counted, not named
                        if self.store.db.execute("UPDATE app_touches SET asks = asks + ?, answered = answered + ?, refused = refused + ?, last = MAX(last, ?) "
                                                 "WHERE app = ? AND path = '' AND address = ?", (asks, answered, refused, last, app, address)).rowcount:
                            continue
                    self.store.db.execute("INSERT INTO app_touches VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (app, path, address, asks, answered, refused, first, last))
                    self.kept_at[app, address] = self.kept_at.get((app, address), 0) + 1
                if computers:
                    many = self.store.db.execute("SELECT COUNT(*) FROM outside_computers").fetchone()[0]
                for name, (tool, device, alerts, first, last) in computers.items():
                    if self.store.db.execute("UPDATE outside_computers SET tool = ?, device = CASE WHEN ? != '' THEN ? ELSE device END, alerts = alerts + ?, "
                                             "last = MAX(last, ?) WHERE name = ?", (tool, device, device, alerts, last, name)).rowcount or many >= MAX_COMPUTERS:
                        continue
                    self.store.db.execute("INSERT INTO outside_computers VALUES (?, ?, ?, ?, ?, ?)", (name, tool, device, alerts, first, last))
                    many += 1
                # In the same transaction, so that a stop in between never counts a request twice.
                self.store.db.execute("INSERT INTO soc_state VALUES ('register_after', ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                                      (json.dumps(after),))
            if len(rows) < BATCH:
                break
        return read

    def catch_all(self, app: str, path: str, status: int, size: Any) -> bool:
        """Whether this answer is only the application's home page, given for a path it does not have. Learns the home page's size from its
        own answers to "/" (and index.html); until it knows it, nothing is taken for a catch-all."""
        return home_answer(self.home, app, path, status, size)

    def senders(self) -> dict[str, set[str]]:
        """Who is an attacker: an address in an alert the Verifier rates real. Who is an ordinary visitor: one that signed in and is in no
        such alert. Everyone else is neither, and proves nothing."""
        attack = {a for r in state.rows(self.store, "SELECT a.subjects FROM alerts a JOIN verdicts v ON v.alert = a.id WHERE v.verdict = 'real'")
                  for a in state.addresses(json.loads(r["subjects"]))}
        signed = {r["a"] for r in state.rows(self.store, "SELECT DISTINCT client_address AS a FROM events WHERE kind = 'login_success'")}
        return {"attack": attack, "visitors": signed - attack}

    # --- 2 and 3. Confirm, also ahead of an attack ---

    def _ask(self, paths: set[str]) -> set[str]:
        """Ask the applications which of these paths, and of COMMON, are real doors. Returns the applications that did not answer."""
        self.routes = routes = self.controls.call("gateway", "status").get("routes", {"/": "portal"})
        inner = [p for p in routes if p != "/"]

        def prefix_of(path: str) -> str:
            return next((p for p in inner if path == p or path.startswith(p + "/")), "")
        # What attackers look for on one application is tried on the others too.
        wanted = set(paths) | set(COMMON) | {f"{p}{c}" for p in inner for c in COMMON} | {f"{p}{path}" for p in inner for path in paths if not prefix_of(path)}
        now, silent = time.time(), set()
        ask: dict[str, list[tuple[str, str]]] = {p: [] for p in ("", *inner)}
        for path in sorted(wanted):
            at, said = self.answers.get(path, (0.0, {}))
            if said.get("kind", "missing") != "missing" or now - at > MISSING_AGAIN:
                prefix = prefix_of(path)
                ask[prefix].append((path, path[len(prefix):] or "/"))
        for prefix, asked in ask.items():
            service = routes[prefix or "/"]
            try:
                for i in range(0, max(1, len(asked)), ASK_AT_ONCE):  # at least once a sweep: the list of its own doors
                    part = asked[i:i + ASK_AT_ONCE]
                    said = self.controls.call(service, "doors", {"paths": sorted({within for _, within in part})})
                    for path, within in part:
                        self.answers[path] = (now, {**said["doors"][within], "service": service, "prefix": prefix})
                    self.own[service] = {f"{prefix}{d}": {**a, "service": service, "prefix": prefix} for d, a in said["own"].items()}
            except Exception:  # noqa: BLE001  restarting, or an older version without this control: nothing can be said about its doors now
                silent.add(service)
        for path in [p for p in self.answers if p not in wanted]:
            del self.answers[path]
        return silent

    def _doors(self, found: dict[str, dict[str, Any]], touches: list[dict[str, Any]], senders: dict[str, set[str]]) -> set[str]:
        silent, now = self._ask({t["path"] for t in touches}), state.stamp()
        before = {r["id"]: json.loads(r["details"]) for r in state.rows(self.store, "SELECT id, details FROM asset_register WHERE type = 'door'")}
        doors: dict[str, dict[str, Any]] = {}

        def door(said: dict[str, Any]) -> dict[str, Any]:
            return doors.setdefault(said["prefix"] + said["door"], {"said": said, "sources": {}, "attackers": set(), "visitors": set(), "asks": 0,
                                                                    "answered": 0, "last_attack": ""})
        for t in touches:
            said = self.answers.get(t["path"], (0.0, {"kind": "missing"}))[1]
            closed = said["kind"] == "missing" and t["answered"] and said.get("door")  # it answered once, and the application knows its name
            if said["kind"] not in ("page", "files") and not closed:
                continue  # it does not exist, or it is one of the SOC's own decoys
            who = "attack" if t["address"] in senders["attack"] else "visitors" if t["address"] in senders["visitors"] else ""
            if not who:
                continue
            d = door(said)
            d["sources"][who] = min(d["sources"].get(who, t["first"]), t["first"])
            d["attackers" if who == "attack" else "visitors"].add(t["address"])
            if who == "attack":
                d["asks"], d["answered"], d["last_attack"] = d["asks"] + t["asks"], d["answered"] + t["answered"], max(d["last_attack"], t["last"])
        for path, (_, said) in self.answers.items():
            if said["kind"] in ("page", "files") and path[len(said["prefix"]):] in COMMON:
                door(said)["sources"]["check"] = now
        for listed in self.own.values():
            for said in listed.values():
                door(said)["sources"]["code"] = now
        for path, d in doors.items():
            said, ident = d["said"], f"door:{path}"
            service, is_open = said["service"], said["kind"] != "missing"
            about = said if is_open else {**before.get(ident, {}), "weaknesses": []}
            found[ident] = {"type": "door", "name": path, "sources": d["sources"], "status": "open" if is_open else "closed", "confirmed": now, "details": {
                "what": about.get("what", "A page that answered before and no longer exists"), "opens_for": about.get("opens_for", "nobody now"),
                "service": service, "supports": BUSINESS.get(service, SECURITY), "leads_to": about.get("leads_to", []),
                "weaknesses": about.get("weaknesses", []), "every_weakness": about.get("every_weakness", []), "attackers": len(d["attackers"]),
                "visitors": len(d["visitors"]), "asks": d["asks"], "answered": d["answered"], "last_attack": d["last_attack"],
                "proof": f"The {service} says this door {'exists' if is_open else 'no longer exists'}"}}
        return silent

    # --- The systems, identities, data, software and suppliers the SOC can confirm by itself ---

    def _systems(self, found: dict[str, dict[str, Any]], senders: dict[str, set[str]]) -> set[str]:
        from .real import INVENTORY  # the company's list; imported here as in assets.py
        now, silent = state.stamp(), set()
        sensors = {s["component"]: s["state"] for s in self.store.sensors()}
        status: dict[str, dict[str, Any]] = {}
        for service in ("portal", "records"):
            try:
                status[service] = self.controls.call(service, "status")
            except Exception:  # noqa: BLE001  restarting: what it holds is kept as it was
                silent.add(service)

        def put(ident: str, name: str, how: str, confirmed: bool, since: dict[str, str] | None = None, **details: Any) -> None:
            found[ident] = {"type": ident.split(":", 1)[0], "name": name, "sources": {**{h: now for h in how.split()}, **(since or {})}, "status": "open",
                            "confirmed": now if confirmed else None, "details": {"supports": SECURITY, **details}}
        for name, about in INVENTORY.items():
            identity = about["type"] == "service account"
            reports = sensors.get(name) == "reporting"
            put(f"{'identity' if identity else 'system'}:{name}", name, "list sweep" if identity or reports else "list",
                identity and "records" in status or reports, what=about["purpose"], owner=about["owner"], importance=about["criticality"],
                service=name, supports=BUSINESS.get(name, SECURITY), watched=reports or identity, leads_to=list(LEADS.get(name, ())),
                decoy=about["type"] == "decoy",
                proof="The Records API accepts it" if identity else "It sends its log to this SOC" if reports else "")
        put("system:this-server", "This server", "sweep", True, what="The computer all of this runs on.", importance="critical",
            proof="The SOC runs on it", blind="Its open ports are swept, but its sign-ins and programs send no log to this SOC.")
        if "portal" in status:
            roles: dict[str, int] = defaultdict(int)
            for role in status["portal"]["accounts"].values():
                roles[role] += 1
            for role, n in roles.items():
                put(f"identity:{role}", f"{role.capitalize()} accounts", "sweep", True, what=f"{n} {role} account(s) on the Portal.", service="portal",
                    supports=BUSINESS["portal"], decoy=role == "decoy", importance="medium", proof="The Portal holds them")
            put("data:uploads", "Uploaded documents", "sweep", True, what=f"{len(status['portal']['uploads'])} file(s) that customers sent to the company.",
                service="portal", supports=BUSINESS["portal"], importance="high", proof="The Portal holds them")
        if "records" in status:
            for ident, title, key, what in (("customer-records", "Customer records", "customers", "customer record(s)"),
                                            ("payments", "Payments", "payments", "payment(s) since the last start")):
                put(f"data:{ident}", title, "list sweep", True, what=f"{status['records'][key]} {what}.", service="records",
                    supports=BUSINESS["records"], importance="critical", proof="The Records API holds them")
        if self.inventory is not None:
            self._computer(put)
        if self.applications is not None:
            silent |= self._applications(put, senders)
        for c in state.rows(self.store, "SELECT * FROM outside_computers ORDER BY last DESC LIMIT 500"):
            put(f"system:computer:{c['name']}", c["name"], "", False, {"tool": c["first"]}, what=f"A computer that {c['tool']} reports on.", importance="medium",
                tool=c["tool"], tool_id=c["device"], tool_alerts=c["alerts"], last_attack=c["last"],
                blind=f"Only {c['tool']} watches it: its own log does not reach this SOC.")
        built = self.supplychain.last if self.supplychain is not None else {}
        for ident, name, key in (("python", "Python packages", "packages"), ("web", "Web packages", "web_packages"), ("images", "Container images", "images")):
            if built.get(key):
                if ident == "images":
                    known = {"unchecked": "Not compared with any public list of known vulnerabilities: the image would have to be downloaded first."}
                else:
                    known = self.vulnscan.about(ident) if self.vulnscan is not None else {"unchecked": "Not compared with any public list of known vulnerabilities."}
                proofs = ["What is installed was compared with what was pinned"] if ident == "python" else []
                unchecked = [known["unchecked"]] if known["unchecked"] else []
                if ident == "web":  # installing checks each package's hash; nothing checks it afterwards
                    unchecked.append("What was installed for the web build is not compared with the list afterwards.")
                put(f"software:{ident}", name, "list", ident == "python", what=f"{built[key]}, each pinned to one version.", importance="medium",
                    vulnerable=known.get("vulnerable", []), unchecked=" ".join(unchecked), proof=". ".join(proofs + ([known["by"]] if known.get("by") else [])))
        for name, what in self.facts():
            put(f"supplier:{name[:80]}", name[:80], "sweep", False, what=what, importance="medium",
                blind="What the supplier does with the access cannot be seen from here.")
        return silent

    def _applications(self, put: Any, senders: dict[str, set[str]]) -> set[str]:
        """The other applications this SOC protects, and the pages each one answered (soc_app/applications.py)."""
        known = self.applications.kept()
        for ident in known:
            try:
                a = self.applications.asset(ident)
            except Exception:  # noqa: BLE001  the gateway is restarting: what is known is kept as it was
                return set(known)
            if a is None:
                continue
            watched = a["reach"] == "internet"
            by_page: dict[str, dict[str, Any]] = {}
            for t in state.rows(self.store, "SELECT * FROM app_touches WHERE app = ?", ident):
                attacker = t["address"] in senders["attack"]
                for place in {"", t["path"]}:  # the application as a whole, and the page
                    u = by_page.setdefault(place, {"since": {}, "attackers": set(), "visitors": set(), "asks": 0, "answered": 0, "refused": 0, "last_attack": ""})
                    if attacker or t["answered"]:  # what was only asked for, by somebody who is no attacker, proves nothing
                        who = "attack" if attacker else "visitors"
                        u["since"][who] = min(u["since"].get(who, t["first"]), t["first"])
                        u["attackers" if attacker else "visitors"].add(t["address"])
                    if attacker:
                        u["asks"], u["answered"], u["refused"] = u["asks"] + t["asks"], u["answered"] + t["answered"], u["refused"] + t["refused"]
                        u["last_attack"] = max(u["last_attack"], t["last"])

            def used(place: str) -> tuple[dict[str, str], dict[str, Any]]:
                u = by_page.get(place)
                return (u["since"], {**{k: u[k] for k in ("asks", "answered", "refused", "last_attack")}, "attackers": len(u["attackers"]),
                                     "visitors": len(u["visitors"])}) if u else ({}, {})
            since, counted = used("")
            put(f"system:{ident}", a["title"], "list check", a["answers"] is True, since, **counted, what=a["purpose"], service=ident, supports=a["title"], importance="high", watched=True,
                owner=a["owner"], vulnerable=[f"{f['what']} ({f['severity']})" for f in a["open_findings"] if f["severity"] != "low"] + a["vulnerable_packages"],
                unchecked="" if watched else "Only its log is read: the SOC can see an attack there, and cannot refuse it.",
                proof="It answers this SOC" if a["answers"] else "")
            for p in state.rows(self.store, "SELECT path, asks, answered, refused FROM app_pages WHERE app = ? AND answered > 0 ORDER BY asks DESC LIMIT 300", ident):
                since, counted = used(p["path"])
                put(f"door:{ident}{p['path']}", f"{ident}{p['path']}"[:120], "" if since else "visitors", True, since, **counted, what=f"A page of {a['title']}",
                    opens_for="whoever the application lets in", service=ident, supports=a["title"], importance="medium", owner=a["owner"], proof="The application answered it")
        return set()

    def _computer(self, put: Any) -> None:
        """The ports and devices the sweep of this computer found (soc_app/assets.py) that nobody declared."""
        at, places = self._places
        if time.time() - at > PLACES_EVERY:
            places = self.inventory.places() or {}
            self._places = (time.time(), places)
        for a in state.rows(self.store, "SELECT name, kind, details FROM assets WHERE declared = 0 AND status != 'gone' AND kind IN ('port', 'device')"):
            details = json.loads(a["details"])
            if a["kind"] == "device":
                put(f"system:{a['name']}", f"Device {details.get('address', '?')}", "sweep", False, what="Another device on this computer's network.",
                    importance="low", blind="It sends no log to this SOC.")
                continue
            port = int(a["name"][5:])
            if port >= EPHEMERAL:
                continue
            outside, usual = bool(reachable(places.get(port) or [str(details.get("listening_on", ""))])), USUALLY.get(port)
            put(f"door:port {port}", f"Port {port}", "sweep", True, port=port, importance="medium" if outside else "low",
                what=f"Something listens here. This number is usually {usual}." if usual else "Something listens here. What it is, is not known.",
                opens_for="this computer's network" if outside else "this computer only", proof="The operating system lists it",
                exposed="Others on the network can reach it, unless a firewall stops them." if outside else "", blind="Who connects to it is not logged here.")

    # --- 4. Expand, and what is missing ---

    def _around(self, found: dict[str, dict[str, Any]]) -> None:
        """Where each asset leads, whose it is, and its findings."""
        from .real import INVENTORY
        # Meant for the inside only, and the gateway passes it on from outside.
        passed = {s: p for p, s in self.routes.items() if INVENTORY.get(s, {}).get("reach") == "company network"}
        for a in found.values():
            d, findings = a["details"], []
            system = INVENTORY.get(d.get("service", ""), {})
            d["chain"] = self._chain(d.get("leads_to", []))
            d["owner"] = d.get("owner") or system.get("owner", "")
            d["importance"] = d.get("importance") or system.get("criticality", "medium")
            d["findings"] = findings
            if a["status"] == "closed" or d.get("decoy"):
                continue
            findings += [{"kind": "weak", "text": f"Open weak point {w}"} for w in d.get("weaknesses", [])]
            findings += [{"kind": "weak", "text": text} for text in d.get("vulnerable", [])]
            if a["type"] in ("door", "system") and d.get("service") in passed:
                findings.append({"kind": "claim", "text": f"The company's list says {d['service']} answers only inside the company network, but the "
                                                          f"gateway passes {passed[d['service']]} on to it from outside."})
            if a["type"] == "door" and d["opens_for"] == "anyone" and not d.get("weaknesses") and DATA & set(d.get("leads_to", [])):
                findings.append({"kind": "exposed", "text": "Opens for anyone, without a sign-in, and leads to the company's data."})
            findings += [{"kind": kind, "text": d[kind]} for kind in ("exposed", "blind", "unchecked") if d.get(kind)]
            if a["type"] == "system" and d.get("watched") is False:
                findings.append({"kind": "blind", "text": "Its log does not reach this SOC right now."})
        # What lies behind a door that stands open is not protected, however well it looks by itself.
        for ident, a in sorted(found.items()):
            ways = [f for f in a["details"]["findings"] if f["kind"] in ("weak", "exposed")] if a["type"] == "door" else []
            for thing in a["details"]["chain"] if ways else []:
                for behind in ASSET.get(thing, ()):
                    if behind in found:
                        found[behind]["details"]["findings"].append({"kind": "path", "text": f"Can be reached through the door {a['name']}, which stands open."})

    def _chain(self, first: list[str]) -> list[str]:
        """Everything that can be reached from here, nearest first."""
        seen, row = [], list(first)
        while row:
            thing = row.pop(0)
            if thing not in seen:
                seen.append(thing)
                row += LEADS.get(thing, ())
        return seen

    def _save(self, found: dict[str, dict[str, Any]], silent: set[str]) -> None:
        now = state.stamp()
        with self.store.lock, self.store.db:
            old = {r["id"]: dict(r) for r in self.store.db.execute("SELECT * FROM asset_register")}
            for ident, a in found.items():
                was = old.get(ident)
                sources = json.loads(was["sources"]) if was else {}
                for how, when in a["sources"].items():
                    sources[how] = min(sources.get(how, when), when)
                ended = None if a["status"] == "open" else (was["ended"] if was and was["status"] == "closed" else now)
                self.store.db.execute("""INSERT INTO asset_register VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET name = excluded.name,
                                         sources = excluded.sources, confirmed = COALESCE(excluded.confirmed, confirmed), status = excluded.status,
                                         ended = excluded.ended, details = excluded.details""",
                                      (ident, a["type"], a["name"], json.dumps(sources), a["confirmed"], a["status"], ended, json.dumps(a["details"])))
            for ident, was in old.items():
                details = json.loads(was["details"])
                if ident in found or was["status"] != "open" or details.get("service") in silent:
                    continue  # still there, known to be over, or its application did not answer: nothing new can be said
                closed = was["type"] == "door" and "port" not in details  # the application no longer names it: the door is closed
                if closed:
                    details |= {"weaknesses": [], "findings": [], "proof": f"The {details.get('service')} says this door no longer exists"}
                self.store.db.execute("UPDATE asset_register SET status = ?, ended = ?, details = ? WHERE id = ?",
                                      ("closed" if closed else "gone", now, json.dumps(details), ident))

    # --- 5. Secure ---

    def _secure(self, found: dict[str, dict[str, Any]]) -> None:
        """An open weak point behind a door that attackers asked for is closed first. The patcher acts only under the approved plan."""
        if self.patcher is None:
            return
        wanted = sorted(((a["details"]["attackers"], a["name"], a["details"]["weaknesses"]) for a in found.values()
                         if a["type"] == "door" and a["details"].get("attackers") and a["details"].get("weaknesses")), reverse=True)
        for attackers, name, weaknesses in wanted:
            self.patcher.secure(weaknesses, f"{attackers} attacking address(es) asked for {name}")

    # --- A person's word ---

    def claim(self, ident: str, owner: str, importance: str) -> dict[str, Any]:
        """A person puts an asset on the company's list, with who owns it and how much it matters."""
        owner = " ".join("".join(c for c in owner if c.isprintable()).split())[:60]
        if not owner or importance not in IMPORTANCE:
            raise ValueError("Say who owns it, and its importance: low, medium, high or critical.")
        if not state.rows(self.store, "SELECT 1 FROM asset_register WHERE id = ?", ident):
            raise ValueError("There is no such asset.")
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO asset_words VALUES (?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET owner = excluded.owner, "
                                  "importance = excluded.importance, time = excluded.time", (ident, owner, importance, state.stamp()))
        return {"id": ident, "owner": owner, "importance": importance}

    # --- Reading ---

    def assets(self) -> list[dict[str, Any]]:
        said = {r["id"]: r for r in state.rows(self.store, "SELECT * FROM asset_words")}
        out = []
        for r in state.rows(self.store, "SELECT * FROM asset_register WHERE status != 'gone' ORDER BY type, name"):
            d, sources, word = json.loads(r["details"]), json.loads(r["sources"]), said.get(r["id"])
            listed = "list" in sources  # from the start; what a person adds later was found some other way first
            how = "list" if listed else min(sources, key=sources.get)
            if word:
                d |= {"owner": word["owner"], "importance": word["importance"]}
            findings, over = d.pop("findings", []), r["status"] == "closed" or bool(d.get("decoy"))
            if not over and not listed and not word:
                findings.append({"kind": "unlisted", "text": "Not on the company's list."})
            if not over and not d["owner"]:
                findings.append({"kind": "owner", "text": "Nobody is named as its owner."})
            out.append({**d, "id": r["id"], "type": r["type"], "name": r["name"], "status": r["status"], "ended": r["ended"], "confirmed": r["confirmed"],
                        "sources": sources, "found_by": how, "found": sources[how], "claimed": listed or bool(word),
                        "seen": bool({"attack", "visitors", "sweep", "tool"} & set(sources)), "findings": findings,
                        "protected": r["status"] == "closed" or bool(r["confirmed"]) and not NOT_PROTECTED & {f["kind"] for f in findings}})
        return out

    def get(self, name: str) -> dict[str, Any] | None:
        """For the agents: one confirmed asset, by its name. Paths that were only asked for are not in here."""
        for a in self.assets():
            if name in (a["name"], a["id"]) and a["confirmed"]:
                return {"found_by": HOW[a["found_by"]], "findings": [f["text"] for f in a["findings"]],
                        **{k: a.get(k) for k in ("type", "name", "what", "status", "owner", "importance", "opens_for", "supports", "chain", "claimed",
                                                 "protected", "attackers")}}
        return None

    # --- Which assets an attack went to ---

    def about(self, alert: dict[str, Any], events: Callable[[], list[dict[str, Any]]]) -> list[str]:
        """The ids of the assets that an alert's evidence is about. A page is named only when the register holds it: what was only asked for is not."""
        known = self._shown.get(alert["id"])
        if known and known[0] == alert["hits"] and time.time() < known[1]:
            return known[2]
        from .real import INVENTORY
        systems, doors = [], []
        for e in events():
            d = e["data"]
            if app := d.get("app"):
                systems.append(f"system:{app}")
                doors.append(f"door:{app}{plain_path(e['path'] or '')}")
            elif e["component"] == "connector":
                if name := computer(d.get("host")):
                    systems.append(f"system:computer:{name}")
            else:
                service = d.get("service") if e["component"] == "gateway" else e["component"]
                if service in INVENTORY and INVENTORY[service]["type"] != "service account":
                    systems.append(f"system:{service}")
                said = self.answers.get(plain_path(e["path"] or ""), (0.0, {}))[1] if e["component"] == "gateway" else {}
                if said.get("kind") in ("page", "files"):
                    doors.append(f"door:{said['prefix']}{said['door']}")
        wanted = list(dict.fromkeys([*systems, *doors]))
        here = {r["id"] for r in state.rows(self.store, f"SELECT id FROM asset_register WHERE id IN ({','.join('?' * len(wanted))})", *wanted)} if wanted else set()
        found = [i for i in wanted if i in here]
        if len(self._shown) > 5000:
            self._shown.clear()
        self._shown[alert["id"]] = (alert["hits"], time.time() + (3600 if found and len(found) == len(wanted) else self.every), found)  # the next sweep may add one
        return found

    def involved(self, c: dict[str, Any], detector: Any) -> dict[str, Any]:
        """For one campaign: the assets it went to, by their id here, with what its addresses asked and got there, and what this SOC knows about the
        computers behind those addresses."""
        addresses = state.addresses(c["subjects"])[:200]
        # What an address did shortly before its first alert belongs to the attack as well: the scan comes before the rule that sees it.
        marks, since = ",".join("?" * len(addresses)), state.stamp(state.seconds(c["first_time"]) - CAMPAIGN_GAP) if c["first_time"] else ""
        got: dict[str, dict[str, Any]] = {}

        def add(ident: str, asks: int = 0, answered: int = 0, refused: int = 0) -> None:
            g = got.setdefault(ident, {"asks": 0, "answered": 0, "refused": 0, "alerts": []})
            g["asks"], g["answered"], g["refused"] = g["asks"] + asks, g["answered"] + answered, g["refused"] + refused
        for a in detector.alerts(campaign=c["id"], size=100):
            for ident in self.about(a, lambda a=a: detector.evidence(a["evidence"])):
                add(ident)
                got[ident]["alerts"].append(a["id"])
        for s in c["subjects"]:
            if s.startswith("host:"):
                add(f"system:computer:{s[5:]}")
        if addresses:
            for t in state.rows(self.store, f"SELECT * FROM app_touches WHERE address IN ({marks}) AND last >= ?", *addresses, since):
                add(f"system:{t['app']}", t["asks"], t["answered"], t["refused"])
                if t["path"]:
                    add(f"door:{t['app']}{t['path']}", t["asks"], t["answered"], t["refused"])
            for t in state.rows(self.store, f"SELECT * FROM asset_touches WHERE address IN ({marks}) AND last >= ?", *addresses, since):
                said = self.answers.get(t["path"], (0.0, {}))[1]
                if said.get("kind") in ("page", "files"):
                    add(f"system:{said['service']}", t["asks"], t["answered"])
                    add(f"door:{said['prefix']}{said['door']}", t["asks"], t["answered"])
        known = {a["id"]: a for a in self.assets()}
        out = [{**{k: known[i].get(k) for k in ("id", "name", "type", "what", "owner", "importance", "protected", "confirmed", "tool", "tool_id")},
                "part_of": f"system:{known[i].get('service')}" if known[i]["type"] == "door" else "", **g} for i, g in got.items() if i in known]
        devices = {json.loads(r["details"]).get("address"): f"system:{r['name']}" for r in state.rows(
            self.store, "SELECT name, details FROM assets WHERE kind = 'device' AND status != 'gone'")} if self.inventory is not None else {}
        senders = []
        for address in addresses[:50]:
            ident = devices.get(address) or ("system:this-server" if address.startswith("127.") or address == "::1" else "")
            senders.append({"address": address, "id": ident if ident in known else "", "name": known[ident]["name"] if ident in known else ""})
        return {"assets": sorted(out, key=lambda a: (a["type"] != "system", -a["asks"], a["name"]))[:40], "senders": senders,
                "unknown": sorted(i for i in got if i not in known and i.startswith("system:"))[:5]}

    def _work(self) -> dict[str, dict[str, Any]]:
        """For each weak point: when it was shielded at the gateway and closed, and the request that waits for a person."""
        out: dict[str, dict[str, Any]] = defaultdict(dict)
        for r in state.rows(self.store, "SELECT time, action, args FROM actions WHERE action IN ('virtual_patch', 'close_weakness') AND outcome = 'done' "
                                        "ORDER BY number"):
            if weakness := json.loads(r["args"]).get("weakness_id"):
                out[weakness]["shielded" if r["action"] == "virtual_patch" else "fixed"] = r["time"]
        for r in state.rows(self.store, "SELECT id, args FROM requests WHERE status = 'waiting' AND action = 'close_weakness'"):
            out[json.loads(r["args"]).get("weakness_id", "")]["waiting"] = r["id"]
        return out

    def _next(self, doors: list[dict[str, Any]], touches: list[dict[str, Any]], attackers: set[str]) -> list[dict[str, Any]]:
        """For the attackers active now: the doors they have not tried, by how many earlier attackers with a path in common asked for them."""
        asked: dict[str, set[str]] = defaultdict(set)
        active, since = set(), state.stamp(time.time() - RECENT)
        for t in touches:
            if t["address"] in attackers:
                said = self.answers.get(t["path"], (0.0, {}))[1]
                asked[t["address"]].add(said["prefix"] + said["door"] if said.get("door") and said["kind"] != "decoy" else t["path"])
                if t["last"] >= since:
                    active.add(t["address"])
        done = {path for a in active for path in asked[a]}
        alike = [a for a in asked if a not in active and asked[a] & done]
        likely = [{"door": d["name"], "chance": round(100 * sum(d["name"] in asked[a] for a in alike) / len(alike)), "earlier": len(alike),
                   "active": len(active), "protected": d["protected"]}
                  for d in doors if d["name"] not in done and d["status"] == "open" and "port" not in d] if alike else []
        return sorted((x for x in likely if x["chance"]), key=lambda x: -x["chance"])[:5]

    def overview(self) -> dict[str, Any]:
        assets, work = self.assets(), self._work()
        touches, attackers = state.rows(self.store, "SELECT * FROM asset_touches"), self.senders()["attack"]
        for a in assets:
            if a.get("every_weakness"):
                a["work"] = [{"id": w, "open": w in a["weaknesses"], **work.get(w, {})} for w in a["every_weakness"]]
        doors = {a["name"]: a for a in assets if a["type"] == "door"}
        wishes: dict[str, dict[str, Any]] = {}
        for t in touches:
            if t["address"] in attackers:
                w = wishes.setdefault(t["path"], {"path": t["path"], "attackers": 0, "asks": 0})
                w["attackers"], w["asks"] = w["attackers"] + 1, w["asks"] + t["asks"]
        for w in wishes.values():
            said = self.answers.get(w["path"], (0.0, {"kind": "not asked yet"}))[1]
            door = doors.get(said.get("prefix", "") + said.get("door", "")) if said["kind"] != "decoy" else None
            w["answer"] = door["status"] if door else said["kind"]
        own = {p for listed in self.own.values() for p in listed}
        only_in_code = sorted(p for p in own if p in doors and not set(doors[p]["sources"]) - {"code"})
        real = [a for a in assets if not a.get("decoy")]
        services: dict[str, dict[str, Any]] = {}
        for a in real:
            s = services.setdefault(a["supports"], {"name": a["supports"], "assets": 0, "protected": 0, "findings": 0})
            s["assets"], s["protected"], s["findings"] = s["assets"] + 1, s["protected"] + a["protected"], s["findings"] + len(a["findings"])
        return {"assets": assets, "types": TYPES, "how": HOW, "importance": IMPORTANCE, "services": sorted(services.values(), key=lambda s: s["name"]),
                "counts": {"all": len(real), "unlisted": sum(not a["claimed"] for a in real), "by_attack": sum(a["found_by"] == "attack" for a in real),
                           "protected": sum(a["protected"] for a in real), "confirmed": sum(bool(a["confirmed"]) for a in real),
                           "no_owner": sum(not a["owner"] for a in real)},
                "wishes": {"paths": len(wishes), "missing": sum(w["answer"] == "missing" for w in wishes.values()),
                           "top": sorted(wishes.values(), key=lambda w: (-w["attackers"], w["path"]))[:60]},
                "next": self._next(list(doors.values()), touches, attackers),
                "measure": {"doors": len(own), "found": len(own) - len(only_in_code), "only_in_code": only_in_code},
                "patching": self.patcher is not None and self.patcher.enabled(),
                "approved": self.patcher is not None and self.patcher.responder.approval() is not None,
                "last": self.last, "every_seconds": self.every, "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
