"""Doors for any application: the gateway stands in front of an application somebody else built and hosts here or elsewhere.

A person gives the application's address. The gateway opens one more port for it, and everything that protects the company's own Portal
protects it too: blocks, limits, the shield, the model (mlgate.py) and the log the SOC reads. The application itself is not changed and needs
no agent or library. Visitors must use the guarded address: whoever can still reach the application's own address goes around the gateway,
so the SOC says so when that is possible (soc_app/applications.py).

The gateway cannot look inside such an application. What it can do for it, until its owner fixes the cause, is a virtual patch (PATCHES):
refuse, for everyone, one kind of request; or add what its answers lack. It also sees who signs in, because it passes the sign-in on: a password
is never logged, only whether it worked. From that, an account can be locked at the door.

The company's network secret never goes to such an application, and neither do the SOC's own cookies.
"""

import http.client
import ipaddress
import json
import re
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from .common import HOST, Log, Service, Settings

ID = re.compile(r"[a-z][a-z0-9-]{1,23}")
RESERVED = {"portal", "records", "gateway", "gateway-admin", "decoys", "host-sensor", "shipper", "soc", "wazuh", "connector", "records-service", "accounts",
            "applications"}
MAX_APPS = 10
MAX_UPLOAD = 25_000_000
PIECE = 65536
METADATA = {"169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254"}  # they hand out a cloud computer's credentials
USER_FIELDS = ("username", "user", "email", "login", "user_name", "userid", "account", "mail", "uid", "identifier")
PASSWORD_FIELD = re.compile(r"pass(word|wd)?|pwd", re.I)
NAME = re.compile(r"[\w.@+-]{1,48}")
NO_NAME = "(not a valid name)"
BACK_TO_SIGN_IN = re.compile(r"login|log-in|signin|sign-in|error|fail|denied", re.I)
ASKS_AGAIN = re.compile(rb"type\s*=\s*[\"']?password", re.I)
SAYS_NO = re.compile(rb"(invalid|incorrect|wrong|bad|unknown)[^<]{0,40}(password|credential|login|user|email)|(login|sign[- ]?in|authentication)[^<]{0,20}fail", re.I)
LOGIN_FAILURES = (5, 20, 15 * 60)  # for A-NO-LOCKOUT: failed sign-ins of one address for one account, and for all accounts together (an office
# shares an address, and one person's typing mistakes must not stop the others), and the seconds they count and hold for
# Files that tell an attacker how the application is built, and hold its secrets. No visitor needs them.
EXPOSED = re.compile(r"^/+(\.(git|svn|hg|env|aws|ssh|htaccess|htpasswd|ds_store|vscode|idea)([./-].*)?|.*\.(sql|bak|old|orig|swp|pem|key|log)|"
                     r"(docker-compose|config|secrets?|credentials)\.(ya?ml|json|php|ini)|wp-config\.php.*|backup[^/]*\.(zip|tar|gz|tgz|7z|rar))$", re.I)
HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin"}
TELLS = {"server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"}
# id: what the gateway does while the patch is on, and the shield's signatures and the model's labels it covers
PATCHES: dict[str, tuple[str, frozenset[str], frozenset[str]]] = {
    "A-INJECTION": ("refuses text made to be run by a database, a browser or a command line", frozenset({"injection"}), frozenset({"xss", "sqli"})),
    "A-TRAVERSAL": ("refuses addresses and values that climb out of their folder", frozenset({"traversal"}), frozenset({"traversal"})),
    "A-SCRIPT-UPLOAD": ("refuses uploads of scripts and file names that hold a folder", frozenset({"script_upload", "upload_path"}), frozenset()),
    "A-DEVELOPER-PAGE": ("refuses developers' pages", frozenset({"developer_page"}), frozenset()),
    "A-EXPOSED-FILE": ("refuses repository, settings, key and backup files", frozenset(), frozenset()),
    "A-NO-LOCKOUT": (f"stops an address after {LOGIN_FAILURES[0]} failed sign-ins for one account, or {LOGIN_FAILURES[1]} in all", frozenset(), frozenset()),
    "A-HEADERS": ("adds the security headers the answers lack, and takes out those that name versions", frozenset(), frozenset())}


def check_app(raw: dict[str, Any], taken: set[int]) -> dict[str, Any]:
    """The application as the gateway keeps it. Raises ValueError with words for a person."""
    ident, title = str(raw.get("id", "")), " ".join(str(raw.get("title", "")).split())[:60]
    if not ID.fullmatch(ident) or ident in RESERVED:
        raise ValueError("The short name is 2 to 24 small letters, digits and dashes, and not the name of a part of the SOC.")
    try:
        url = urlsplit(str(raw.get("upstream", "")).strip())
        host, port = url.hostname or "", url.port or (443 if url.scheme == "https" else 80)
    except ValueError:
        raise ValueError("The application's address is not valid.") from None
    if url.scheme not in ("http", "https") or not host or url.username or url.password:
        raise ValueError("The application's address begins with http:// or https:// and holds no user name or password.")
    try:
        if str(ip := ipaddress.ip_address(host)) in METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("That address is not an application's.")
        here = ip.is_loopback
    except ValueError as e:
        if "application's" in str(e):
            raise
        here = host.lower() == "localhost"
    listen = raw.get("port")
    if type(listen) is not int or not 1024 <= listen <= 65535 or listen in taken:
        raise ValueError("The guarded port is a free port from 1024 to 65535.")
    if here and (port in taken or port == listen):
        raise ValueError("That port belongs to the SOC, or is the guarded port itself.")
    shown = f"[{host}]" if ":" in host else host
    return {"id": ident, "title": title or ident, "upstream": f"{url.scheme}://{shown}:{port}", "port": listen}


def sign_in_name(kind: str, body: bytes | None) -> str | None:
    """Who a request tries to sign in as, if it is a sign-in at all: it holds a password. The password itself is not kept."""
    if not body or len(body) > 20_000:
        return None
    if "json" in kind:
        try:
            said = json.loads(body)
        except (ValueError, RecursionError):
            return None
        said = {str(k): v for k, v in said.items() if isinstance(v, str)} if isinstance(said, dict) else {}
    elif kind.startswith("application/x-www-form-urlencoded"):
        said = dict(parse_qsl(body.decode("utf-8", "replace")))
    else:
        return None
    if not any(PASSWORD_FIELD.search(k) for k in said):
        return None
    known = {k.lower().split("[")[-1].strip("]"): v for k, v in said.items()}
    name = next((known[f] for f in USER_FIELDS if known.get(f)), "")
    return name if NAME.fullmatch(name) else NO_NAME


def worked(status: int, headers: list[tuple[str, str]], start: bytes) -> bool | None:
    """Whether a sign-in worked, from the application's answer. None when the answer does not say."""
    if status in (400, 401, 403, 404, 422, 423, 429):
        return False
    if status >= 500:
        return None
    if status in (301, 302, 303, 307, 308):
        return not BACK_TO_SIGN_IN.search(next((v for k, v in headers if k.lower() == "location"), ""))
    if ASKS_AGAIN.search(start) or SAYS_NO.search(start):
        return False
    return True


class Apps:
    """The applications behind the gateway, with a server for each. What is refused for them is in the gateway's Enforcement."""

    def __init__(self, settings: Settings, enforcement: Any, log: Log, handler: type, hosts: list[str]):
        self.settings, self.enforcement, self.log, self.handler, self.hosts = settings, enforcement, log, handler, hosts
        self.events = Log(settings, "application")  # what the gateway sees of each application: sign-ins that worked or failed
        self.servers: dict[str, list[Service]] = {}
        self.problems: dict[str, str] = {}
        self.signed: dict[tuple[str, str], str] = {}  # (application, browser) -> who signed in there
        self.lock = threading.Lock()
        for ident in list(enforcement.apps):
            self.open(ident)

    def taken(self, but: str = "") -> set[int]:
        return {*self.settings.ports.values(), *self.settings.decoy_ports, *(a["port"] for i, a in self.enforcement.apps.items() if i != but)}

    def open(self, ident: str) -> None:
        app, made = self.enforcement.apps[ident], []
        try:
            for host in self.hosts:
                server = Service("gateway", app["port"], self.handler, self.settings, host=host, log=self.log)
                server.enforcement, server.app, server.apps = self.enforcement, ident, self
                made.append(server)
        except OSError:
            for server in made:
                server.server_close()
            self.problems[ident] = f"Port {app['port']} is in use by another program."
            return
        self.problems.pop(ident, None)
        self.servers[ident] = made
        for server in made:
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def close(self, ident: str) -> None:
        for server in self.servers.pop(ident, []):
            server.shutdown()
            server.server_close()

    def close_all(self) -> None:
        for ident in list(self.servers):
            self.close(ident)

    def add(self, raw: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            app = check_app(raw, self.taken(str(raw.get("id", ""))))
            if app["id"] not in self.enforcement.apps and len(self.enforcement.apps) >= MAX_APPS:
                raise ValueError(f"At most {MAX_APPS} applications.")
            before = self.enforcement.apps.get(app["id"])
            self.close(app["id"])
            self.enforcement.apps[app["id"]] = app
            self.open(app["id"])
            if problem := self.problems.pop(app["id"], ""):
                if before:
                    self.enforcement.apps[app["id"]] = before
                    self.open(app["id"])
                else:
                    del self.enforcement.apps[app["id"]]
                raise ValueError(problem)
        return app

    def remove(self, ident: str) -> None:
        with self.lock:
            if ident not in self.enforcement.apps:
                raise ValueError("There is no such application.")
            self.close(ident)
            for kept in (self.enforcement.apps, self.enforcement.app_patches, self.enforcement.app_locks, self.problems):
                kept.pop(ident, None)

    def remember(self, app: str, client: str, user: str) -> None:
        if len(self.signed) > 20_000:
            self.signed.pop(next(iter(self.signed)))
        self.signed[app, client] = user

    def status(self) -> dict[str, Any]:
        e, now = self.enforcement, time.time()
        return {i: {**a, "open": i in self.servers, "problem": self.problems.get(i, ""), "isolated": i in e.isolated,
                    "patches": {p: v for p, v in e.app_patches.get(i, {}).items() if v["until"] > now},
                    "locked": sorted(u for u, until in e.app_locks.get(i, {}).items() if until > now)} for i, a in e.apps.items()}


def passes(handler: Any, hop: set[str]) -> None:
    """Send the visitor's request to the application and its answer back, as it comes, so that a large download does not fill the memory."""
    app = handler.server.enforcement.apps[handler.server.app]
    place = urlsplit(app["upstream"])
    origin, mine = app["upstream"], handler.headers.get("Host", "")
    if place.port == (443 if place.scheme == "https" else 80):
        origin = origin.rsplit(":", 1)[0]
    drop = hop | {"cookie", "x-network-secret", "x-client-id", "x-client-address", "x-via", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
                  "x-real-ip", "forwarded"}
    headers = {k: v for k, v in handler.headers.items() if k.lower() not in drop}
    for name in ("Origin", "Referer"):  # an application that checks where a form came from expects its own address there
        if (said := handler.headers.get(name, "")).startswith((f"http://{mine}", f"https://{mine}")) and mine:
            headers[name] = origin + said.split("://", 1)[1][len(mine):]
    cookies = [c for c in handler.headers.get("Cookie", "").split(";") if c.strip() and not c.strip().startswith(("soc_session=", "gw_client="))]
    if cookies:
        headers["Cookie"] = ";".join(cookies).strip()
    headers.update({"Host": origin.split("://", 1)[1], "X-Forwarded-For": handler.peer, "X-Forwarded-Host": mine, "X-Forwarded-Proto": "http",
                    "Connection": "close"})
    body = handler.body() if handler.headers.get("Content-Length") else None
    user = sign_in_name(handler.headers.get("Content-Type", "").lower(), body) if handler.command in ("POST", "PUT") else None
    if user is not None:
        for name in [n for n in headers if n.lower() == "accept-encoding"]:
            del headers[name]  # the answer says whether the sign-in worked, and is read here
    host, port = place.hostname or HOST, place.port
    link = (http.client.HTTPSConnection(host, port, timeout=30, context=ssl.create_default_context()) if place.scheme == "https"
            else http.client.HTTPConnection(host, port, timeout=30))
    try:
        try:
            link.request(handler.command, handler.path, body, headers)
            reply = link.getresponse()
            start = reply.read1(PIECE) if user is None else reply.read(PIECE)  # an endless answer (live updates) must not wait to be full
        except (OSError, http.client.HTTPException):
            handler.outcome = "service did not answer"
            return handler.page(502, "Unavailable", "The application did not answer.")
        handler.outcome = "forwarded"
        answer(handler, reply, start, origin, hop)
        if user is not None:
            told(handler, user, worked(reply.status, reply.getheaders(), start))
    finally:
        link.close()


def answer(handler: Any, reply: Any, start: bytes, origin: str, hop: set[str]) -> None:
    patched = handler.patched_app("A-HEADERS")
    handler.status, handler.sent = reply.status, 0
    handler.send_response_only(reply.status)
    handler.send_header("Date", handler.date_time_string())
    seen = set()
    for name, value in reply.getheaders():
        low = name.lower()
        if low in hop and low != "content-length" or patched and low in TELLS or "\r" in value or "\n" in value:
            continue
        if low == "location" and value.startswith(origin):
            value = value[len(origin):] or "/"
        seen.add(low)
        handler.send_header(name, value)
    if patched:
        for name, value in HEADERS.items():
            if name.lower() not in seen:
                handler.send_header(name, value)
    if handler.new_client:
        handler.send_header("Set-Cookie", f"gw_client={handler.client}; Path=/; HttpOnly; SameSite=Lax")
    if "content-length" not in seen and reply.status not in (204, 304) and handler.command != "HEAD":
        handler.close_connection = True  # the end of the answer is the end of the connection
    if handler.close_connection:
        handler.send_header("Connection", "close")
    handler.end_headers()
    if handler.command == "HEAD":
        return
    piece = start
    try:
        while piece:
            handler.wfile.write(piece)
            handler.sent += len(piece)
            piece = reply.read1(PIECE)
    except (OSError, http.client.HTTPException):
        handler.close_connection = True  # one side went away in the middle: the visitor must not take it for the whole


def told(handler: Any, user: str, good: bool | None) -> None:
    """Report a sign-in to the SOC, under the account's name at this application."""
    if good is None:
        return
    app, apps = handler.server.app, handler.server.apps
    if good and user != NO_NAME:
        apps.remember(app, handler.client, user)
    if not good:
        with handler.server.enforcement.lock:
            handler.server.enforcement.too_many_at(app, handler.peer, user, failed=True)
    apps.events("login_success" if good else "login_failure", service=app, app=app, username=user if user == NO_NAME else f"{user}@{app}"[:64],
                path=handler.url.path[:300], status=handler.status, user_agent=handler.headers.get("User-Agent", "")[:160], **handler.who())


def exposed(path: str) -> bool:
    return bool(EXPOSED.match(unquote_plus(path)))
