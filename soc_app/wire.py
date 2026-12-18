"""How the SOC talks to a security tool outside it: a careful HTTP client, a small MCP client, and the parts every adapter in
soc_app/connectors.py shares.

A connected tool is outside the SOC's walls in both directions. What goes out carries a secret, so it goes only over https (plain http
only to this computer), only to the address that was checked, and never after a redirect. What comes back is untrusted: it is read up
to a limit, kept as text, and never becomes an instruction. An error names the host and the status, never a header, an address with a
key in it, or the answer's body.
"""

import base64
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

TIMEOUT = 15
MAX_ANSWER = 4_000_000
MCP_VERSION = "2026-07-28"   # each request stands alone: no handshake and no session
MCP_OLD = "2025-11-25"       # servers from before: initialize first, then a session
METADATA = {"169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254"}  # the clouds' metadata services, which hand out credentials
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
USER = re.compile(r"[\w.@+-]{1,254}")
MARK = "[Defender SOC]"  # begins every title this SOC sends out, so that its own alert coming back from a SIEM is recognized


class ConnectorError(Exception):
    """The outside tool did not do what was asked. The text is safe to show: no header, key or answer is in it."""


def refuse_address(address: str) -> str:
    """Why no connection goes to this address, or an empty string."""
    ip = ipaddress.ip_address(address.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if str(ip) in METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return "a link-local, multicast or cloud-metadata address"
    return ""


class _Pinned(http.client.HTTPConnection):
    """A connection to the one address that was checked, so a second look-up of the name cannot lead elsewhere."""

    def __init__(self, host: str, port: int, address: str, context: ssl.SSLContext | None, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.address, self.context = address, context

    def connect(self) -> None:
        self.sock = socket.create_connection((self.address, self.port), self.timeout)
        if self.context is not None:
            self.sock = self.context.wrap_socket(self.sock, server_hostname=self.host)


def tls(ca: str = "") -> ssl.SSLContext:
    """Certificates are always checked. A tool with the company's own certificate authority needs that certificate pasted in."""
    context = ssl.create_default_context()
    if ca.strip():
        try:
            context.load_verify_locations(cadata=ca)
        except (ssl.SSLError, ValueError):
            raise ConnectorError("The certificate is not a valid PEM certificate.") from None
    return context


def resolve(host: str, port: int) -> str:
    """The address to connect to. Refused if any address of the name is one nothing may be sent to."""
    try:
        found = [a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise ConnectorError(f"{host[:100]} has no address that this computer can find.") from None
    for address in found:
        if why := refuse_address(address):
            raise ConnectorError(f"{host[:100]} leads to {why}, so nothing is sent there.")
    return found[0]


@dataclass
class Answer:
    status: int
    headers: Any
    body: bytes
    host: str

    def json(self) -> Any:
        if not self.body.strip():
            return {}
        try:
            return json.loads(self.body)
        except ValueError:
            raise ConnectorError(f"{self.host} did not answer with JSON.") from None


class Http:
    def __init__(self, ca: str = "", timeout: float = TIMEOUT):
        self.ca, self.timeout = ca, timeout

    def send(self, method: str, url: str, headers: dict[str, str] | None = None, body: Any = None, form: dict[str, Any] | None = None,
             accept: tuple[int, ...] = ()) -> Answer:
        """One request. Anything but a 2xx answer (or a status in `accept`) is a ConnectorError."""
        parts = urlsplit(url)
        host = parts.hostname or ""
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise ConnectorError("The address has no valid port.") from None
        if parts.scheme not in ("https", "http") or not host or parts.username or parts.password:
            raise ConnectorError("The address must begin with https:// and hold no user name or password.")
        address = resolve(host, port)
        if parts.scheme == "http" and not ipaddress.ip_address(address.split("%")[0]).is_loopback:
            raise ConnectorError("Only https is used, except to this computer itself.")
        sent = {"User-Agent": "defender-soc", "Accept": "application/json", **(headers or {})}
        data = None
        if form is not None:
            data = urlencode(form).encode()
            sent.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            sent.setdefault("Content-Type", "application/json")
        if any("\r" in v or "\n" in v for v in sent.values()):
            raise ConnectorError("A setting holds a line break where none may be.")
        link = _Pinned(host, port, address, tls(self.ca) if parts.scheme == "https" else None, self.timeout)
        deadline = time.monotonic() + 2 * self.timeout
        try:
            link.request(method, (parts.path or "/") + (f"?{parts.query}" if parts.query else ""), data, sent)
            reply = link.getresponse()
            pieces, size = [], 0
            while piece := reply.read1(65536):
                pieces.append(piece)
                size += len(piece)
                if size > MAX_ANSWER:
                    raise ConnectorError(f"{host} answered with more than {MAX_ANSWER // 1_000_000} MB.")
                if time.monotonic() > deadline:
                    raise ConnectorError(f"{host} answered too slowly.")
        except ssl.SSLCertVerificationError:
            raise ConnectorError(f"The certificate of {host} could not be checked. If your company signs its own certificates, paste that "
                                 "authority's certificate (PEM) into the connector.") from None
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise ConnectorError(f"{host} could not be reached ({type(e).__name__}).") from None
        finally:
            link.close()
        if 300 <= reply.status < 400:
            raise ConnectorError(f"{host} answered with a redirect ({reply.status}), which is not followed. Use the tool's final address.")
        if not 200 <= reply.status < 300 and reply.status not in accept:
            why = {400: "it did not accept the request", 401: "the key or password was not accepted", 403: "this account may not do that",
                   404: "nothing is at that address", 429: "too many requests"}.get(reply.status, "it failed")
            raise ConnectorError(f"{host} answered {reply.status}: {why}.")
        return Answer(reply.status, reply.headers, b"".join(pieces), host)


# --- What adapters share ---

@dataclass(frozen=True)
class Field:
    """One setting of a tool. A secret one is kept in local/connectors.json only and never leaves the SOC's API."""
    name: str
    label: str
    secret: bool = False
    required: bool = True
    hint: str = ""
    default: str = ""
    choices: tuple[str, ...] = ()


CA = Field("ca", "The company's own certificate authority (PEM)", required=False, hint="Only if the tool's certificate is not from a public authority.")


def basic(user: str, word: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{word}".encode()).decode()


class Adapter:
    """One connected tool. `can` names the exchanges it has a method for:

    alerts_in       pull(since) -> outside alerts          alerts_out      send_alert(alert)
    indicators_in   marks(since) -> marks for the feed     message_out     message(note), message_end(note)
    case_out        open(case) -> id, note(id, text), close(id, text), state(id)
    indicators_out  share(campaign, indicators)            verdict_out     say(outside id, text)
    actions         act(action, target, reason) -> (text, reference), undo(action, target, reference)
    exposure_in     exposed() -> what the internet sees    usage_in        usage(since) -> the AI provider's own count
    """

    id = title = kind = about = ""
    fields: tuple[Field, ...] = ()
    can: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    preset: dict[str, Any] = {}  # how the vendor's own MCP server is filled in on the Settings page: url, header, note, steps

    def __init__(self, settings: dict[str, str], http_: Http | None = None):
        self.s = {f.name: f.default for f in self.fields} | {k: v for k, v in settings.items() if isinstance(v, str)}
        self.http = http_ or Http(self.s.get("ca", ""))
        self._bearer, self._until, self._lock = "", 0.0, threading.Lock()

    @property
    def base(self) -> str:
        return self.s.get("url", "").strip().rstrip("/")

    def auth(self) -> dict[str, str]:
        return {}

    def ask(self, method: str, path: str, body: Any = None, query: dict[str, Any] | None = None, **more: Any) -> Any:
        """One request to the tool's own API, answered as JSON."""
        url = (path if path.startswith("http") else self.base + path) + (f"?{urlencode(query, quote_via=quote)}" if query else "")
        headers = {**self.auth(), **more.pop("headers", {})}
        return self.http.send(method, url, headers, body, **more).json()

    def oauth(self, url: str, form: dict[str, str]) -> str:
        """An OAuth 2 client-credentials token, asked for again a minute before it ends."""
        with self._lock:
            if time.time() >= self._until:
                got = self.http.send("POST", url, form={"grant_type": "client_credentials", **form}).json()
                if not isinstance(got, dict) or not isinstance(got.get("access_token"), str):
                    raise ConnectorError(f"{urlsplit(url).hostname} gave no access token.")
                try:
                    lasts = float(got.get("expires_in", 600))
                except (TypeError, ValueError):
                    lasts = 600
                self._bearer, self._until = got["access_token"], time.time() + max(30, lasts - 60)
            return self._bearer

    def test(self) -> str:
        """A harmless read that proves the address and the key. Returns what was seen."""
        raise NotImplementedError


# --- Reading what an outside tool sends. Every value is data ---

def text(value: Any, limit: int = 300) -> str:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    return "".join(c if c.isprintable() else " " for c in str(value))[:limit].strip()


def dig(value: Any, path: str) -> Any:
    """A field by its dotted path, also when the object keeps the whole path as one key (as Elastic does)."""
    if not isinstance(value, dict):
        return None
    if path in value:
        return value[path]
    head, _, rest = path.partition(".")
    while rest:
        if head in value:
            return dig(value[head][0] if isinstance(value[head], list) and value[head] else value[head], rest)
        more, _, rest = rest.partition(".")
        head = f"{head}.{more}"
    return None


def moment(value: Any) -> str:
    """Any usual form of a time as the ISO time the store keeps: ISO text, seconds or milliseconds. Never later than now."""
    now = time.time()
    at = None
    if isinstance(value, (int, float)) and not isinstance(value, bool) or isinstance(value, str) and re.fullmatch(r"\d{9,16}(\.\d+)?", value):
        at = float(value)
        while at > 1e11:
            at /= 1000
    elif isinstance(value, str) and value:
        try:
            at = _iso(value)
        except ValueError:
            at = None
    return datetime.fromtimestamp(min(at, now) if at and at > 0 else now, timezone.utc).isoformat(timespec="milliseconds")


def _iso(value: str) -> float:
    found = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", value.strip()))
    return (found if found.tzinfo else found.replace(tzinfo=timezone.utc)).timestamp()


def zulu(when: str) -> str:
    """An ISO time as most APIs want it: 2026-12-17T10:00:00.000Z."""
    return datetime.fromtimestamp(_iso(when), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(_iso(when) * 1000) % 1000:03d}Z"


def millis(when: str) -> int:
    return int(_iso(when) * 1000)


WORDS = {"critical": "critical", "fatal": "critical", "emergency": "critical", "highest": "critical", "p1": "critical", "sev1": "critical",
         "high": "high", "error": "high", "major": "high", "p2": "high", "sev2": "high", "malicious": "high",
         "medium": "medium", "moderate": "medium", "warning": "medium", "warn": "medium", "p3": "medium", "suspicious": "medium",
         "low": "low", "minor": "low", "info": "low", "informational": "low", "information": "low", "none": "low", "p4": "low", "p5": "low"}


def severity(value: Any, top: float = 0) -> str:
    """An outside severity as one of the SOC's four. `top` is the highest number the tool gives; unknown: 10 or 100 by size."""
    if isinstance(value, str) and (word := re.sub(r"^sev_(\d+_)?", "", value.strip().lower())) in WORDS:  # Cortex writes SEV_040_HIGH
        return WORDS[word]
    try:
        share = float(value)
    except (TypeError, ValueError):
        return "medium"
    share /= top or (10 if share <= 10 else 100)
    return "critical" if share >= 0.9 else "high" if share >= 0.7 else "medium" if share >= 0.4 else "low"


def address(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(text(value, 60)))
    except ValueError:
        return ""


GUESS = {"id": ("id", "_id", "alert_id", "alertId", "event_id", "sid", "uuid", "key", "composite_id", "number"),
         "title": ("title", "name", "rule_name", "rule.description", "rule.name", "search_name", "alert_name", "displayName", "summary", "message", "description"),
         "severity": ("severity", "urgency", "priority", "level", "rule.level", "risk_score", "risk"),
         "time": ("time", "timestamp", "@timestamp", "created", "createdAt", "created_at", "createdDateTime", "_time", "date"),
         "address": ("address", "src_ip", "source_ip", "source.ip", "srcip", "src", "ip", "ipAddress", "client_ip", "remote_ip", "data.srcip"),
         "user": ("user", "username", "user.name", "user_name", "userPrincipalName", "account", "dstuser"),
         "host": ("host", "hostname", "host.name", "computer", "device", "agent.name", "computerDnsName"),
         "technique": ("technique", "technique_id", "mitre", "mitre_technique", "rule.mitre.id"),
         "tactic": ("tactic", "stage", "mitre_tactic", "rule.mitre.tactic"),
         "hash": ("sha256", "file_hash", "file.hash.sha256", "process.hash.sha256", "file_sha256"),
         "program": ("process_name", "process.name", "filename", "file_name", "image"),
         "command": ("command_line", "cmdline", "process.command_line", "process_command_line", "commandLine"),
         "device": ("device_id", "device.device_id", "endpoint_id", "endpoint.id", "agent_id", "agent.id", "host.id", "machineId", "deviceId", "aid"),
         "handled": ("action_taken", "disposition", "action_pretty", "pattern_disposition_description", "remediation_status")}
STOPPED = re.compile(r"^\s*(prevent|block|quarantin|kill|remediat|contain|clean)", re.I)  # how a tool says that it stopped the thing itself. Only at the start:
# "Detection, process would have been blocked if ..." says that it did not


def outside(id: Any = "", title: Any = "", severity_: str = "medium", time_: Any = None, address_: Any = "", user: Any = "", host: Any = "",
            technique: Any = "", tactic: Any = "", **more: Any) -> dict[str, str]:
    """One alert of an outside tool, in the one form the engine takes."""
    technique = text(technique, 20).upper()
    when = moment(time_)
    return {**({"time_as_sent": text(time_, 60)} if time_ not in (None, "") and text(time_, 60) != when else {}), "id": text(id, 200), "title": text(title, 200), "severity": severity_, "time": when, "address": address(address_),
            "user": text(user, 64), "host": text(host, 120), "technique": technique if re.fullmatch(r"T\d{4}(\.\d{3})?", technique) else "",
            "tactic": text(tactic, 60).lower().replace("_", " ").replace("-", " "),
            **{k: text(more[k], 400 if k == "command" else 160) for k in ("hash", "program", "command", "device", "handled") if more.get(k) not in (None, "", [], {})}}


def loose(item: dict[str, Any], names: dict[str, str] | None = None) -> dict[str, str]:
    """An alert from a tool whose form is not known: the usual names are tried, or the ones the person gave."""
    def get(what: str) -> Any:
        if names and names.get(what):
            return dig(item, names[what])
        return next((v for n in GUESS[what] if (v := dig(item, n)) not in (None, "", [], {}) and not isinstance(v, dict)), None)
    return outside(get("id"), get("title"), severity(get("severity")), get("time"), get("address"), get("user"), get("host"), get("technique"), get("tactic"),
                   **{k: get(k) for k in ("hash", "program", "command", "device", "handled")})


def items_of(value: Any, path: str = "") -> list[dict[str, Any]]:
    """The list of objects in an answer: at `path`, or the first one found."""
    if path:
        value = dig(value, path)
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    if isinstance(value, dict):
        for inner in value.values():
            if isinstance(inner, list) and inner and isinstance(inner[0], dict):
                return [v for v in inner if isinstance(v, dict)]
        for inner in value.values():
            if isinstance(inner, dict) and (found := items_of(inner)):
                return found
    return []


# --- MCP: the Streamable HTTP transport, as a plain client in code ---

class Mcp:
    """Asks an MCP server for its tools and calls one. No AI takes part: the person chose which tool does which exchange, and the
    server's descriptions and answers are shown and stored as text. The newest form of the protocol is tried first; a server that does
    not know it gets the older handshake."""

    def __init__(self, url: str, secret: str, http_: Http, header: str = "Authorization"):
        self.url, self.http = url, http_
        self.headers = {header: f"Bearer {secret}" if header.lower() == "authorization" and " " not in secret else secret} if secret else {}
        self.session, self.version, self.number, self.old = "", "", 0, False
        self.lock = threading.RLock()

    def _post(self, method: str, params: dict[str, Any] | None, answer: bool = True) -> tuple[int, dict[str, Any]]:
        """One message. Returns the HTTP status and the server's JSON-RPC message ({} when it sent none)."""
        self.number += 1
        params = dict(params or {})
        headers = {**self.headers, "Accept": "application/json, text/event-stream"}
        if self.old:
            if self.session:
                headers["Mcp-Session-Id"] = self.session
            if self.version:
                headers["MCP-Protocol-Version"] = self.version
        else:
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": self.version or MCP_VERSION,
                               "io.modelcontextprotocol/clientInfo": {"name": "defender-soc", "version": "1"},
                               "io.modelcontextprotocol/clientCapabilities": {}}
            headers |= {"MCP-Protocol-Version": self.version or MCP_VERSION, "Mcp-Method": method}
            if isinstance(params.get("name"), str):
                headers["Mcp-Name"] = params["name"]
        body = {"jsonrpc": "2.0", "method": method, **({"params": params} if params else {}), **({"id": self.number} if answer else {})}
        reply = self.http.send("POST", self.url, headers, body, accept=(400, 404, 405))
        if session := reply.headers.get("Mcp-Session-Id"):
            self.session = session[:200] if session.isprintable() else ""
        if "text/event-stream" in (reply.headers.get("Content-Type") or ""):
            found: list[Any] = []
            for block in re.split(r"\r?\n\r?\n", reply.body.decode("utf-8", "replace")):
                try:
                    found.append(json.loads("\n".join(line[5:].removeprefix(" ") for line in block.splitlines() if line.startswith("data:"))))
                except ValueError:
                    continue
        else:
            try:
                found = [json.loads(reply.body)]
            except ValueError:
                found = []
        own = [m for m in found if isinstance(m, dict) and (m.get("id") == self.number or "error" in m and m.get("id") is None)]
        return reply.status, own[0] if own else {}

    def _ask(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        for _ in range(3):
            status, said = self._post(method, params)
            error = said.get("error") if isinstance(said.get("error"), dict) else None
            if status == 200 and error is None and isinstance(said.get("result"), dict):
                return said["result"]
            code = error.get("code") if error else None
            if not self.old:
                if code == -32022 and not self.version:  # it knows this form of the protocol, in another version
                    offered = dig(error, "data.supported")
                    newer = [v for v in offered if isinstance(v, str) and v >= MCP_VERSION] if isinstance(offered, list) else []
                    if newer:
                        self.version = text(max(newer), 20)
                        continue
                if code in (None, -32022, -32600, -32601, -32000) or not self.version and status in (400, 404, 405):
                    self._handshake()
                    continue
            elif status == 404 and self.session:  # the session ended: a new one
                self._handshake()
                continue
            raise ConnectorError(f"The MCP server refused {method} (code {text(code, 10) or status}).")
        raise ConnectorError(f"The MCP server did not answer {method}.")

    def _handshake(self) -> None:
        self.old, self.session, self.version = True, "", ""
        status, said = self._post("initialize", {"protocolVersion": MCP_OLD, "capabilities": {}, "clientInfo": {"name": "defender-soc", "version": "1"}})
        if status != 200 or not isinstance(said.get("result"), dict):
            raise ConnectorError("The server at this address does not speak MCP over Streamable HTTP.")
        self.version = text(said["result"].get("protocolVersion"), 20) or MCP_OLD
        self._post("notifications/initialized", None, answer=False)

    def tools(self) -> list[dict[str, Any]]:
        with self.lock:
            found, cursor = [], ""
            for _ in range(10):
                got = self._ask("tools/list", {"cursor": cursor} if cursor else {})
                found += [{"name": text(t.get("name"), 120), "about": text(t.get("description"), 240),
                           "takes": sorted(text(k, 60) for k in (dig(t, "inputSchema.properties") or {}))[:30]}
                          for t in got.get("tools", []) if isinstance(t, dict)]
                cursor = got.get("nextCursor") if isinstance(got.get("nextCursor"), str) else ""
                if not cursor:
                    break
            return found[:300]

    def call(self, tool: str, arguments: dict[str, Any]) -> Any:
        """What the tool answered: its structured content, or its text read as JSON when it is JSON."""
        with self.lock:
            got = self._ask("tools/call", {"name": tool, "arguments": arguments})
        if got.get("isError"):
            raise ConnectorError(f"The MCP server's tool {tool[:60]} reported an error.")
        if isinstance(got.get("structuredContent"), dict):
            return got["structuredContent"]
        said = "\n".join(str(c.get("text", "")) for c in got.get("content", []) if isinstance(c, dict) and c.get("type") == "text")
        try:
            return json.loads(said)
        except ValueError:
            return said[:20_000]
