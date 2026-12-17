"""The Customer Portal: the company's application that faces the internet, reached through the gateway.

It has weak points planted on purpose, listed in WEAKNESSES, so that an attack can make real progress
and the SOC has something real to find and close. They stay inside the Portal's own folder:

- Uploaded files are stored and offered for download. Nothing uploaded is ever run.
- A file name may escape the upload folder only into the Portal's served files, never further.
- Every password, key and customer is made up.

Requests that do not come through the company's network (the gateway) are refused and logged as an
attempt to go around it. The SOC controls the Portal through /_control, with its own token.
"""

import base64
import hashlib
import html
import http.client
import json
import re
import secrets
import shutil
import threading
import time
from collections import defaultdict, deque
from email.parser import BytesParser
from email.policy import default as email_policy
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import Any

from .common import (HOST, KNOWN_GOOD, Handler, Service, Settings, compare, hash_password, read_json, serve, settings_from_command_line,
                     snapshot, totp, write_json)

VERSION = "2.4.1"
NAME = re.compile(r"[\w.@-]{1,64}")
SAFE_TYPES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt"}
SCRIPT_TYPES = {".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".py", ".sh", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".js", ".vbs", ".pl", ".cgi"}
MAX_UPLOAD = 256_000
LOCKOUT = (5, 15 * 60)  # failed sign-ins, and the minutes they count over and lock for
DECOYS = ("/admin-backup", "/old-portal", "/.env", "/.git", "/backup.zip", "/wp-admin")
DECOY_PATH = re.compile(r"/[A-Za-z0-9._\-/]{1,60}")  # a path the SOC may plant as a decoy (plant_decoy)
ROUTES = ("/", "/robots.txt", "/login", "/second-step", "/logout", "/account", "/upload", "/debug", "/help")
MAX_PLANTED = 20
MAX_ASKED = 200  # paths the SOC may ask about at a time (control "doors")
# What each of the Portal's own pages is, who it opens for, the weak points behind it, and what it leads to. Told to the SOC when it
# asks whether a path exists; which page answers is decided by Requests.place, the same code every visitor's request goes through.
ABOUT: dict[str, dict[str, Any]] = {
    "/": {"what": "The start page", "opens_for": "anyone"},
    "/robots.txt": {"what": "Tells search engines what not to open, and so names hidden pages to everyone", "opens_for": "anyone"},
    "/login": {"what": "Sign-in", "opens_for": "anyone", "weaknesses": ["W-NO-LOCKOUT", "W-NO-SECOND-STEP", "W-WEAK-PASSWORD"], "leads_to": ["accounts"]},
    "/second-step": {"what": "The second step of signing in", "opens_for": "anyone", "leads_to": ["accounts"]},
    "/logout": {"what": "Sign-out", "opens_for": "anyone"},
    "/account": {"what": "A customer's own account page", "opens_for": "signed-in", "leads_to": ["records-service"]},
    "/upload": {"what": "Sends a document to the company", "opens_for": "signed-in", "weaknesses": ["W-UPLOAD-TYPE", "W-UPLOAD-NAME"],
                "leads_to": ["uploads"]},
    "/debug": {"what": "Diagnostics page that shows the Records API service password", "opens_for": "anyone", "weaknesses": ["W-DEBUG-PAGE"],
               "leads_to": ["records-service"]},
    "/help": {"what": "Help", "opens_for": "anyone"},
    "/static/": {"what": "The Portal's own files", "opens_for": "anyone"},
    "/uploads/": {"what": "Uploaded documents, by file name", "opens_for": "anyone", "leads_to": ["uploads"]},
}
DECOY_USER = "qa.tester"
WEAK_USER = "j.doe"

# id: what is wrong, the setting that closes it, and its value when closed
WEAKNESSES: dict[str, tuple[str, str, Any]] = {
    "W-UPLOAD-TYPE": ("The upload form accepts any type of file, including scripts.", "upload_type_check", True),
    "W-UPLOAD-NAME": ("A file name can place an upload outside the upload folder, among the Portal's own files.", "upload_name_check", True),
    "W-DEBUG-PAGE": ("A diagnostics page is public and shows the Records API service password.", "debug_page", False),
    "W-NO-LOCKOUT": ("Sign-in has no limit on failed attempts.", "lockout", True),
    "W-NO-SECOND-STEP": ("Sign-in needs only a password.", "second_step", True),
    "W-WEAK-PASSWORD": (f"Staff account {WEAK_USER} has a common password.", "weak_password_reset", True),
}
OPEN = {setting: (not value if isinstance(value, bool) else None) for _, setting, value in WEAKNESSES.values()}
# For the self-test: passwords so common that a staff account must never have one. Checked by hashing, never stored elsewhere.
COMMON_PASSWORDS = ("Welcome123!", "Password1", "Winter2026!", "Summer2026!", "Company2026", "Qwerty123!")
# What a real secret looks like in a file. Findings carry a short fingerprint of the value, never the value.
SECRET_PATTERNS = (("cloud access key", re.compile(rb"AKIA[0-9A-Z]{16}")), ("private key", re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
                   ("password or key in a setting", re.compile(rb"(?i)(api[_-]?key|secret|passw(or)?d|token)\s*[:=]\s*['\"]?([^\s'\"<>]{12,})")))


def check_upload(options: dict[str, Any], given: str, size: int) -> tuple[str, str]:
    """The name an upload is stored under and why it is refused (empty: it is not), under the Portal's current settings. The upload
    form and the self-test both use it, so the self-test proves the very check that customers' uploads go through."""
    suffix = Path(given.replace("\\", "/")).suffix.lower()
    refuse = "too large" if size > MAX_UPLOAD else "file type not allowed" if options["upload_type_check"] and suffix not in SAFE_TYPES else ""
    if options["upload_name_check"]:
        given = Path(given.replace("\\", "/")).name  # the folder part is dropped: the file stays in the upload folder
        refuse = refuse or ("file name not allowed" if not re.fullmatch(r"[\w.-]{1,80}", given) else "")
    return given, refuse


# Browsers run only the approved script. If an attacker changes it, the integrity check stops it from running.
SCRIPT_INTEGRITY = "sha384-" + base64.b64encode(hashlib.sha384((KNOWN_GOOD / "static" / "app.js").read_bytes()).digest()).decode()
POLICY = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"


def page(title: str, body: str, signed_in: bool = False, narrow: bool = False, heading: bool = True) -> str:
    """One page of the Portal. `title` and `body` are the Portal's own text: whatever a visitor sent is escaped by the caller."""
    last = '<a href="/logout">Sign out</a>' if signed_in else '<a href="/login">Sign in</a>'
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{title} - Northwind Customer Portal</title><link rel="stylesheet" href="/static/style.css"></head><body>'
            '<header><a class="brand" href="/"><span class="mark" aria-hidden="true">N</span>Northwind <small>Customer Portal</small></a>'
            f'<nav><a href="/account">My account</a><a href="/upload">Send a document</a><a href="/help">Help</a>{last}</nav></header>'
            f'<main{" class=narrow" if narrow else ""}>{f"<h1>{title}</h1>" if heading else ""}{body}</main>'
            '<footer>Northwind Logistics &middot; Customer Portal &middot; <a href="/help">Help</a></footer>'
            f'<script src="/static/app.js" integrity="{SCRIPT_INTEGRITY}"></script></body></html>')


def size(count: int) -> str:
    return f"{count} bytes" if count < 1024 else f"{count / 1024:.0f} KB"


class Portal(Service):
    def __init__(self, settings: Settings):
        super().__init__("portal", settings.ports["portal"], Requests, settings)
        self.root = settings.state / "portal"
        self.site, self.uploads, self.quarantine = self.root / "site", self.root / "uploads", settings.state / "quarantine"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.users: dict[str, dict[str, Any]] = read_json(self.root / "users.json", {})
        self.options: dict[str, Any] = {**OPEN, "isolated": False, **read_json(self.root / "settings.json", {})}
        self.credential: str = read_json(self.root / "service.json", {}).get("credential") or settings.secrets["service_credential"]
        self.sessions: dict[str, dict[str, Any]] = {}
        self.pending: dict[str, dict[str, Any]] = {}  # passed the password, waiting for the second step
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.documents: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=5))  # what each account sent last, for its page

    def save(self) -> None:
        write_json(self.root / "users.json", self.users)
        write_json(self.root / "settings.json", self.options)
        write_json(self.root / "service.json", {"credential": self.credential})

    def open_weaknesses(self) -> list[dict[str, Any]]:
        return [{"id": i, "text": text, "open": self.options.get(setting) != value} for i, (text, setting, value) in WEAKNESSES.items()]


class Requests(Handler):
    server: Portal

    def respond(self) -> None:
        self.extra: dict[str, Any] = {}
        path = self.url.path
        if path.startswith("/_control/"):
            return self.control(path[len("/_control/"):])
        if not self.internal():
            self.server.log("bypass_attempt", client_address=self.client_address[0], path=path[:300], method=self.command[:10])
            return self.page(403, "Refused", "Requests must come through the company gateway.")
        if self.server.options["isolated"]:
            return self.page(503, "Unavailable", "This service is temporarily unavailable.")
        kind, door = self.place(path)
        if kind == "decoy":
            return self.decoy(path)
        if kind == "page":
            return {"/": self.home, "/robots.txt": self.robots, "/login": self.login, "/second-step": self.second_step, "/logout": self.logout,
                    "/account": self.account, "/upload": self.upload, "/debug": self.debug, "/help": self.help}[door]()
        if door == "/static/":
            name = path[len("/static/"):]
            # Only files in the approved copy are shown in a browser. Anything else is offered as a download.
            return self.static(self.server.site / "static", name, download=not (KNOWN_GOOD / "static" / name).is_file())
        if door == "/uploads/":
            self.server.log("uploaded_file_requested", file=path[len("/uploads/"):][:200], has_query=bool(self.url.query), **self.who())
            return self.static(self.server.uploads, path[len("/uploads/"):], download=True)
        self.page(404, "Not found", "There is no such page.")

    def place(self, path: str) -> tuple[str, str]:
        """What answers a path: ("page", the page), ("decoy", the path), ("files", the folder) or ("missing", ""). Every visitor's request
        goes through this, and so does the SOC's question whether a path exists, so the answer is about the very doors visitors meet."""
        if any(path == d or path.startswith(d + "/") for d in DECOYS) or path in self.server.options.get("planted_decoys", []):
            return "decoy", path
        if path in ROUTES:
            return "page", path
        folder = next((f for f in ("/static/", "/uploads/") if path.startswith(f)), "")
        return ("files", folder) if folder else ("missing", "")

    def doors(self, paths: Any) -> dict[str, Any]:
        """For the SOC: which of these paths are real doors, what each is and which of its weak points are open. Read-only: nothing is
        opened, so no decoy is touched. `own` is the Portal's whole list, for the SOC to measure its own discovery against."""
        if not isinstance(paths, list) or len(paths) > MAX_ASKED or not all(isinstance(p, str) and p.startswith("/") and len(p) <= 300 for p in paths):
            raise ValueError
        closed = {w["id"] for w in self.server.open_weaknesses() if not w["open"]}

        def there(path: str) -> bool:
            return path != "/debug" or bool(self.server.options["debug_page"])  # closed, the diagnostics page answers 404 as any missing page

        def about(path: str) -> dict[str, Any]:
            kind, door = self.place(path)
            if kind in ("missing", "decoy") or not there(door):
                return {"kind": "decoy" if kind == "decoy" else "missing", "door": door}
            known = ABOUT[door]
            return {"kind": kind, "door": door, **known, "weaknesses": [w for w in known.get("weaknesses", []) if w not in closed],
                    "every_weakness": known.get("weaknesses", [])}
        return {"doors": {p: about(p) for p in paths}, "own": {d: about(d) for d in ABOUT if there(d)}}

    def record(self) -> dict[str, Any]:
        return getattr(self, "extra", {})

    def send(self, status: int, body: bytes | str, kind: str = "text/html", headers: Any = None) -> None:
        extra = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        super().send(status, body, kind, [*extra, ("Content-Security-Policy", POLICY), ("X-Frame-Options", "DENY")])

    # --- Pages ---

    def show(self, status: int, title: str, body: str, headers: Any = None, **look: bool) -> None:
        self.send(status, page(title, body, signed_in=self.has_session(), **look), headers=headers)

    def page(self, status: int, title: str, text: str) -> None:
        self.show(status, title, f'<p class="lead">{text}</p><div class="actions"><a class="button plain" href="/">Back to the start</a></div>')

    def home(self) -> None:
        start = ('<a class="button" href="/account">Open my account</a>' if self.has_session() else '<a class="button" href="/login">Sign in</a>')
        self.show(200, "Welcome", f'<section class="hero"><h1>Your orders, documents and deliveries in one place</h1>'
                                  f'<p class="lead">Track your orders, update your details and send us documents.</p>'
                                  f'<div class="actions">{start}<a class="button plain" href="/help">How it works</a></div></section>'
                                  '<div class="cards"><section class="card"><h2>Track your orders</h2><p>See what is on its way and what has arrived.</p></section>'
                                  '<section class="card"><h2>Send us documents</h2><p>Invoices, delivery notes and photos reach the right team at once.</p></section>'
                                  '<section class="card"><h2>Help when you need it</h2><p>Answers to common questions, and the help desk for the rest.</p></section></div>',
                  heading=False)

    def robots(self) -> None:
        self.send(200, "User-agent: *\nDisallow: /admin-backup/\nDisallow: /old-portal/\nDisallow: /debug\n", "text/plain")

    def help(self) -> None:
        self.static(self.server.site, "help.html", download=False)

    def decoy(self, path: str) -> None:
        """Pages nobody legitimate has a reason to visit. Any visit is reported."""
        self.server.log("decoy_touched", decoy=path[:200], **self.who())
        if path == "/.env":
            key = self.server.settings.secrets["decoy_api_key"]
            return self.send(200, f"APP_ENV=production\nRECORDS_API_URL=/records-api\nRECORDS_API_KEY={key}\n", "text/plain")
        if path.startswith("/admin-backup"):
            return self.show(200, "Index of /admin-backup", '<ul><li><a href="/admin-backup/customers-2025.sql.gz">customers-2025.sql.gz</a></li>'
                                                            '<li><a href="/admin-backup/portal-config.bak">portal-config.bak</a></li></ul>')
        self.page(404, "Not found", "There is no such page.")

    def login(self) -> None:
        if self.command != "POST":
            # The comment below is bait: qa.tester is a decoy account that no real person uses.
            return self.show(200, "Sign in", '<!-- QA test login: qa.tester / Spring2026! (remove before release) -->'
                                             '<div class="card"><form method="post"><label>User name <input name="username" autocomplete="username" required></label>'
                                             '<label>Password <input name="password" type="password" autocomplete="current-password" required></label>'
                                             '<button>Sign in</button></form></div><p class="muted">Lost your password? <a href="/help">See Help</a>.</p>', narrow=True)
        form = self.form()
        name, password = form.get("username", "").strip(), form.get("password", "")
        shown = name if NAME.fullmatch(name) else "(not a valid name)"
        self.extra["username"] = shown
        portal, user = self.server, None
        with portal.lock:
            user = portal.users.get(name)
            if user and user["role"] == "decoy":
                portal.log("decoy_credential_used", username=shown, **self.who())
                user = None
            locked = bool(user) and (user.get("locked") or user.get("locked_until", 0) > time.time())
            salt = user["salt"] if user else "00" * 16
        ok = hash_password(password, salt)[1] == user["hash"] if user else (hash_password(password, salt), False)[1]
        if ok and not locked:
            portal.failures.pop(name, None)
            if portal.options["second_step"] or user.get("step_up"):  # step_up: the SOC asked this account to prove itself again
                pending = secrets.token_hex(16)
                with portal.lock:
                    portal.pending[pending] = {"user": name, "tries": 0, "until": time.time() + 300}
                portal.log("login_password_ok", username=shown, **self.who())
                return self.send(303, "", headers={"Location": "/second-step", "Set-Cookie": f"portal_pending={pending}; Path=/; HttpOnly; SameSite=Lax"})
            return self.start_session(name, shown)
        portal.log("login_blocked" if ok and locked else "login_failure", username=shown, known_user=bool(user), **self.who())
        if user and portal.options["lockout"] and not locked:
            with portal.lock:
                seen = portal.failures[name]
                seen.append(time.time())
                while seen and seen[0] < time.time() - LOCKOUT[1]:
                    seen.popleft()
                if len(seen) >= LOCKOUT[0]:
                    user["locked_until"] = time.time() + LOCKOUT[1]
                    portal.save()
                    portal.log("account_locked", username=shown, by="lockout rule")
        self.show(401, "Sign in", '<p class="notice bad">Sign-in failed.</p><p><a class="button" href="/login">Try again</a></p>', narrow=True)

    def second_step(self) -> None:
        portal, token = self.server, self.cookie("portal_pending")
        with portal.lock:
            waiting = portal.pending.get(token) if token else None
            if waiting and waiting["until"] < time.time():
                portal.pending.pop(token, None)
                waiting = None
        if not waiting:
            return self.send(303, "", headers={"Location": "/login"})
        if self.command != "POST":
            return self.show(200, "Second step", '<div class="card"><form method="post"><label>Code from your sign-in app '
                                                 '<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label>'
                                                 '<button>Continue</button></form></div>', narrow=True)
        user = portal.users[waiting["user"]]
        code = self.form().get("code", "")
        if code in (totp(user["totp"]), totp(user["totp"], time.time() - 30)):
            with portal.lock:
                portal.pending.pop(token, None)
            return self.start_session(waiting["user"], waiting["user"], second_step=True)
        with portal.lock:
            waiting["tries"] += 1
            if waiting["tries"] >= 5:
                portal.pending.pop(token, None)
        portal.log("second_step_failure", username=waiting["user"], **self.who())
        self.show(401, "Second step", '<p class="notice bad">That code is not right.</p><p><a class="button" href="/second-step">Try again</a></p>', narrow=True)

    def start_session(self, name: str, shown: str, second_step: bool = False) -> None:
        session = secrets.token_hex(16)
        with self.server.lock:
            self.server.sessions[session] = {"user": name, "since": time.time()}
        self.server.log("login_success", username=shown, role=self.server.users[name]["role"], second_step=second_step, **self.who())
        self.send(303, "", headers={"Location": "/account", "Set-Cookie": f"portal_session={session}; Path=/; HttpOnly; SameSite=Lax"})

    def logout(self) -> None:
        with self.server.lock:
            self.server.sessions.pop(self.cookie("portal_session"), None)
        self.send(303, "", headers={"Location": "/", "Set-Cookie": "portal_session=; Path=/; Max-Age=0"})

    def account(self) -> None:
        name = self.signed_in()
        if not name:
            return self.send(303, "", headers={"Location": "/login"})
        user = self.server.users[name]
        sent = "".join(f'<tr><td class="name">{html.escape(d["file"])}</td><td>{size(d["bytes"])}</td><td>{d["time"]} UTC</td></tr>'
                       for d in reversed(self.server.documents[name]))
        documents = (f'<section class="card"><h2>Documents you sent</h2><table><thead><tr><th>File</th><th>Size</th><th>Received</th></tr></thead>'
                     f'<tbody>{sent}</tbody></table></section>' if sent else
                     '<section class="card"><h2>Documents you sent</h2><p class="muted">Nothing yet since the Portal last started.</p></section>')
        send = '<div class="actions"><a class="button" href="/upload">Send us a document</a><a class="button plain" href="/logout">Sign out</a></div>'
        if user["role"] == "staff":
            return self.show(200, "Staff account", f'<p class="lead">Signed in as {html.escape(name)}.</p>{send}<p></p>{documents}')
        customer = self.records(f"/customers/{user['customer']}")
        if customer is None:
            return self.show(200, "My account", f'<p class="notice">Your details cannot be shown right now.</p>{send}')
        self.show(200, "My account", f'<p class="lead">Welcome back, {html.escape(customer["name"])}.</p>'
                                     f'<div class="tiles"><div class="tile"><b>{customer["orders"]}</b><span>orders</span></div>'
                                     f'<div class="tile"><b>{html.escape(customer["city"])}</b><span>delivery city</span></div>'
                                     f'<div class="tile"><b>{len(self.server.documents[name])}</b><span>documents sent lately</span></div></div>'
                                     f'{documents}{send}')

    def upload(self) -> None:
        name = self.signed_in()
        if not name:
            return self.send(303, "", headers={"Location": "/login"})
        if self.command != "POST":
            return self.show(200, "Upload a document", '<p class="lead">Send us an invoice, a delivery note or a photo.</p>'
                                                       '<div class="card"><form method="post" enctype="multipart/form-data">'
                                                       '<label>Choose a file <input type="file" name="file" required></label>'
                                                       '<p class="muted">PDF, image and text files, up to 250 KB.</p><button>Upload</button></form></div>', narrow=True)
        filename, data = self.uploaded_file()
        options, portal = self.server.options, self.server
        given = (filename or "")[:200]
        suffix = Path(given.replace("\\", "/")).suffix.lower()
        if not filename or data is None:
            refuse = "no file"
        else:
            given, refuse = check_upload(options, given, len(data))
        place = (portal.uploads / given.replace("\\", "/")).resolve() if given and not refuse else None
        # The planted weakness lets a name reach the Portal's served files. It can never reach anything else.
        if place and not any(place.is_relative_to(f.resolve()) and place != f.resolve() for f in (portal.uploads, portal.site)):
            refuse = "file name leaves the Portal"
        if refuse:
            portal.log("upload_refused", username=name, file=given, reason=refuse, **self.who())
            return self.show(400, "Upload a document", f'<p class="notice bad">Upload failed: {refuse}.</p>'
                                                       '<p><a class="button" href="/upload">Try again</a></p>', narrow=True)
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(data)
        stored = place.relative_to(portal.root.resolve()).as_posix()
        portal.log("file_uploaded", username=name, file=given, stored=stored, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                   script_like=suffix in SCRIPT_TYPES, outside_upload_folder=not place.is_relative_to(portal.uploads.resolve()), **self.who())
        with portal.lock:
            portal.documents[name].append({"file": Path(given.replace("\\", "/")).name[:80], "bytes": len(data), "time": time.strftime("%H:%M", time.gmtime())})
        self.show(200, "Upload a document", '<p class="notice good">Thank you. We received your document.</p>'
                                            '<div class="actions"><a class="button" href="/account">Back to my account</a>'
                                            '<a class="button plain" href="/upload">Send another</a></div>', narrow=True)

    def debug(self) -> None:
        if not self.server.options["debug_page"]:
            return self.page(404, "Not found", "There is no such page.")
        self.server.log("debug_page_viewed", **self.who())
        self.send_json({"app": "customer-portal", "version": VERSION, "environment": "production", "records_api": "/records-api",
                        "records_api_key": self.server.credential, "uptime_s": round(time.time() - self.server.started)})

    # --- Helpers ---

    def cookie(self, name: str) -> str:
        try:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        return jar[name].value if name in jar else ""

    def has_session(self) -> bool:
        """For the menu only. Unlike signed_in, it adds nothing to the request's log line."""
        with self.server.lock:
            return self.cookie("portal_session") in self.server.sessions

    def signed_in(self) -> str | None:
        with self.server.lock:
            session = self.server.sessions.get(self.cookie("portal_session"))
        if session:
            self.extra["username"] = session["user"]
        return session["user"] if session else None

    def uploaded_file(self) -> tuple[str | None, bytes | None]:
        kind = self.headers.get("Content-Type", "")
        if not kind.startswith("multipart/form-data"):
            return None, None
        message = BytesParser(policy=email_policy).parsebytes(f"Content-Type: {kind}\r\n\r\n".encode() + self.body())
        for part in message.iter_parts() if message.is_multipart() else []:
            if part.get_param("name", header="content-disposition") == "file":
                return part.get_filename(), part.get_payload(decode=True) or b""
        return None, None

    def static(self, folder: Path, name: str, download: bool) -> None:
        """Files are only ever sent as data. Nothing is run, whatever its name."""
        place = (folder / name).resolve()
        if not name or not place.is_relative_to(folder.resolve()) or not place.is_file():
            return self.page(404, "Not found", "There is no such file.")
        kind = {".css": "text/css", ".js": "text/javascript", ".html": "text/html", ".txt": "text/plain"}.get(place.suffix.lower())
        if download or not kind:
            return self.send(200, place.read_bytes(), "application/octet-stream", {"Content-Disposition": "attachment"})
        self.send(200, place.read_bytes(), kind)

    def records(self, path: str) -> Any:
        """Ask the Records API, as the Portal, with the service password."""
        link = http.client.HTTPConnection(HOST, self.server.settings.ports["records"], timeout=10)
        try:
            link.request("GET", path, headers={"X-Network-Secret": self.server.network, "X-Via": "portal",
                                               "X-Client-Id": self.headers.get("X-Client-Id", "")[:32],
                                               "X-Client-Address": self.headers.get("X-Client-Address", "")[:45],
                                               "Authorization": f"Bearer {self.server.credential}"})
            reply = link.getresponse()
            return json.loads(reply.read()) if reply.status == 200 else None
        except (OSError, ValueError):
            return None
        finally:
            link.close()

    # --- The SOC's controls ---

    def control(self, action: str) -> None:
        portal = self.server
        if not self.from_soc():
            portal.log("control_refused", path=self.url.path[:200], client_address=self.client_address[0])
            return self.send_json({"error": "Refused."}, 403)
        if self.command == "GET" and action == "status":
            return self.send_json(self.condition())
        if self.command != "POST":
            return self.send_json({"error": "Not found."}, 404)
        body = self.json_body()
        if action == "self_test":  # read-only: nothing changes, so nothing is logged as a change
            return self.send_json({"tests": self.self_test()})
        if action == "doors":
            return self.send_json(self.doors(body.get("paths")))
        if action == "scan_secrets":
            return self.send_json({"findings": self.scan_secrets()})
        user, reason = str(body.get("user", "")), str(body.get("reason", ""))[:300]
        with portal.lock:
            if action == "close_weakness":
                if body.get("id") not in WEAKNESSES:
                    raise ValueError
                _, setting, value = WEAKNESSES[body["id"]]
                if setting == "weak_password_reset":
                    self.reset_password(WEAK_USER)
                portal.options[setting] = value
                done = body["id"]
            elif action in ("lock_account", "unlock_account", "reset_password"):
                if user not in portal.users:
                    raise ValueError
                if action == "reset_password":
                    self.reset_password(user)
                else:
                    portal.users[user]["locked"] = action == "lock_account"
                    portal.users[user]["locked_until"] = 0
                done = user
            elif action in ("force_recheck", "clear_recheck"):
                if user not in portal.users:
                    raise ValueError
                portal.users[user]["step_up"] = action == "force_recheck"
                ended = [s for s, v in portal.sessions.items() if v["user"] == user] if action == "force_recheck" else []
                for s in ended:
                    portal.sessions.pop(s)
                done = f"{user}: {len(ended)} sessions ended, second step required" if action == "force_recheck" else f"{user}: second step as for everyone"
            elif action == "end_sessions":
                if user != "*" and user not in portal.users:
                    raise ValueError
                ended = [s for s, v in portal.sessions.items() if user == "*" or v["user"] == user]
                for s in ended:
                    portal.sessions.pop(s)
                done = f"{len(ended)} sessions of {user}"
            elif action in ("isolate", "reconnect"):
                portal.options["isolated"] = action == "isolate"
                done = "portal"
            elif action in ("plant_decoy", "remove_decoy"):
                # One more path answered as a decoy. Only a plain path that is none of the Portal's own pages or folders, at most
                # MAX_PLANTED of them: a decoy never hides a real page.
                path = str(body.get("path", ""))
                planted = portal.options.setdefault("planted_decoys", [])
                if action == "remove_decoy":
                    if path in planted:
                        planted.remove(path)
                elif not DECOY_PATH.fullmatch(path) or ".." in path or path in ROUTES or path.startswith(("/static/", "/uploads/", "/_control")) or len(planted) >= MAX_PLANTED:
                    raise ValueError
                elif path not in planted:
                    planted.append(path)
                done = path
            elif action == "quarantine":
                done = self.quarantine(str(body.get("path", "")))
            elif action == "rebuild":
                done = self.rebuild()
            elif action == "set_service_credential":
                credential = body.get("credential")
                if not isinstance(credential, str) or len(credential) < 20:
                    raise ValueError
                portal.credential = credential
                done = "service credential"
            else:
                return self.send_json({"error": "Not found."}, 404)
            portal.save()
        portal.log("control", action=action, target=done if isinstance(done, str) else "site", reason=reason)
        self.send_json({"ok": True, "action": action, "result": done})

    def self_test(self) -> dict[str, dict[str, Any]]:
        """For the SOC's self-scan: for each planted weak point, whether the Portal's own code still lets it through right now. Each test
        runs the same check that real requests go through, with a harmless made-up input, and changes nothing."""
        portal = self.server
        with portal.lock:
            options = dict(portal.options)
            staff = {n: (u["salt"], u["hash"]) for n, u in portal.users.items() if u["role"] == "staff"}
        _, script = check_upload(options, "self-test.php", 10)
        stored, _ = check_upload(options, "../site/self-test.txt", 10)
        cache = portal.__dict__.setdefault("common_cache", {})  # hashing is slow on purpose; a password that did not change is not hashed again
        weak = []
        for name, (salt, digest) in staff.items():
            if (name, digest) not in cache:
                cache[(name, digest)] = any(hash_password(p, salt)[1] == digest for p in COMMON_PASSWORDS)
            if cache[(name, digest)]:
                weak.append(name)
        return {
            "W-UPLOAD-TYPE": {"open": not script, "proof": "a .php upload would be stored" if not script else f"a .php upload is refused: {script}"},
            "W-UPLOAD-NAME": {"open": "/" in stored, "proof": f"the name ../site/self-test.txt would be stored as {stored}"},
            "W-DEBUG-PAGE": {"open": bool(options["debug_page"]), "proof": "/debug answers with the service password" if options["debug_page"]
                             else "/debug answers 404"},
            "W-NO-LOCKOUT": {"open": not options["lockout"], "proof": f"{LOCKOUT[0]} failed sign-ins lock an account" if options["lockout"]
                             else "failed sign-ins are never limited"},
            "W-NO-SECOND-STEP": {"open": not options["second_step"], "proof": "sign-in asks for a code from the sign-in app" if options["second_step"]
                                 else "a password alone signs in"},
            "W-WEAK-PASSWORD": {"open": bool(weak), "proof": f"staff account(s) {', '.join(sorted(weak))} use a common password" if weak
                                else f"no staff account uses one of {len(COMMON_PASSWORDS)} common passwords"},
        }

    def scan_secrets(self) -> list[dict[str, Any]]:
        """For the SOC's self-scan: real secrets in the files the Portal serves (its own files and uploads). Each finding names the file,
        the kind of secret and a short fingerprint. The value itself never leaves the Portal."""
        portal, found = self.server, []
        live = portal.credential.encode()
        for area, folder in (("site", portal.site), ("uploads", portal.uploads)):
            for name in sorted(snapshot(folder))[:2000]:
                try:
                    data = (folder / name).read_bytes()[:MAX_UPLOAD]
                except OSError:
                    continue
                hits = [("the Records API service password", live)] if live in data else []
                for kind, pattern in SECRET_PATTERNS:
                    for m in pattern.finditer(data):
                        value = m.group(m.lastindex or 0) if m.lastindex else m.group(0)
                        if value != live:
                            hits.append((kind, value))
                for kind, value in hits[:5]:
                    found.append({"file": f"{area}/{name}", "kind": kind, "fingerprint": hashlib.sha256(value).hexdigest()[:10],
                                  "live_service_password": value == live})
        return found

    def reset_password(self, name: str) -> None:
        user = self.server.users[name]
        user["salt"], user["hash"] = hash_password(secrets.token_urlsafe(18))  # the owner sets a new one through the help desk
        for s in [s for s, v in self.server.sessions.items() if v["user"] == name]:
            self.server.sessions.pop(s)

    def quarantine(self, relative: str) -> str:
        """Move one file out of reach, and keep it as evidence."""
        portal = self.server
        place = (portal.root / relative).resolve()
        if not any(place.is_relative_to(f.resolve()) for f in (portal.uploads, portal.site)) or not place.is_file():
            raise ValueError
        portal.quarantine.mkdir(parents=True, exist_ok=True)
        kept = portal.quarantine / f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}-{place.name}"
        shutil.move(str(place), kept)
        return place.relative_to(portal.root.resolve()).as_posix()

    def rebuild(self) -> dict[str, list[str]]:
        """Put the served files back exactly as the approved copy has them. Extra files are quarantined, not deleted."""
        portal = self.server
        difference = compare(snapshot(portal.site), snapshot(KNOWN_GOOD))
        for extra in difference["added"]:
            self.quarantine(f"site/{extra}")
        for name in difference["changed"] + difference["missing"]:
            (portal.site / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(KNOWN_GOOD / name, portal.site / name)
        return difference

    def condition(self) -> dict[str, Any]:
        """For the SOC: open weaknesses, locks, sessions and whether the served files match the approved copy."""
        portal = self.server
        with portal.lock:
            by_user: dict[str, int] = defaultdict(int)
            for s in portal.sessions.values():
                by_user[s["user"]] += 1
            # locked: by the SOC, until it is unlocked. locked_for_a_while: by the lockout rule, which ends by itself.
            return {"weaknesses": portal.open_weaknesses(), "isolated": portal.options["isolated"],
                    "accounts": {n: u["role"] for n, u in sorted(portal.users.items())},
                    "locked": sorted(n for n, u in portal.users.items() if u.get("locked")),
                    "rechecking": sorted(n for n, u in portal.users.items() if u.get("step_up")),
                    "locked_for_a_while": sorted(n for n, u in portal.users.items() if not u.get("locked") and u.get("locked_until", 0) > time.time()),
                    "sessions": len(portal.sessions), "sessions_by_user": dict(by_user), "site": compare(snapshot(portal.site), snapshot(KNOWN_GOOD)),
                    "uploads": snapshot(portal.uploads), "planted_decoys": list(portal.options.get("planted_decoys", [])),
                    "service_credential": hashlib.sha256(portal.credential.encode()).hexdigest()[:10]}


def make(settings: Settings) -> Portal:
    portal = Portal(settings)
    portal.started = time.time()
    return portal


if __name__ == "__main__":
    serve(make(settings_from_command_line()))
