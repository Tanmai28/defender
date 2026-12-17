"""The gateway: the only way into the company's applications. It is a sensor and an enforcement point.

Every request is logged with who sent it. What the SOC blocks is refused here for real: a blocked
address or client gets 403, a rate-limited one 429, and an isolated service 503.

The gateway also has a shield (shield.py): it recognizes requests that are an attack whoever sends them, from the one
request, before an application sees it. It only reports them until a person in the SOC turns stopping on; then it
refuses them and their sender.

Clients are told apart by their address and by a cookie the gateway gives them, because on one
computer several clients can share an address. Only the SOC can change what is refused, through a
separate admin port that needs the SOC's token.
"""

import http.client
import ipaddress
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import Any

from .common import HOST, Handler, Service, Settings, read_json, serve, settings_from_command_line, write_json
from .shield import HOLD_MINUTES, MODES, SIGNATURES, Shield, content

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
       "content-length", "host"}
INTERNAL = {"x-network-secret", "x-client-id", "x-client-address", "x-via"}  # a client may never set these itself
CLIENT = re.compile(r"[0-9a-f]{16}")
SERVICES = ("portal", "records")
RECORDS_PREFIX = "/records-api"
MAX_REPLY = 5_000_000
# Virtual patches: the gateway stands in for a fix of the Portal that is not in place yet. Each covers one planted weak point, for
# everyone, until the SOC lifts it or it expires. A weak point the shield has a signature for is covered by refusing that signature;
# the missing sign-in lockout is covered by the gateway counting failed sign-ins itself.
PATCHABLE = {covers: signature for signature, (_, covers) in SIGNATURES.items() if covers} | {"W-NO-LOCKOUT": "lockout"}
LOGIN_FAILURES = (5, 15 * 60)  # what the stand-in lockout allows: failed sign-ins per address, and the seconds they count and hold for


def target(value: Any) -> str:
    """`address:127.0.0.66` or `client:` and the 16-character id from the gateway's cookie. Raises ValueError."""
    kind, _, rest = str(value).partition(":")
    if kind == "address":
        return f"address:{ipaddress.ip_address(rest)}"
    if kind == "client" and CLIENT.fullmatch(rest):
        return f"client:{rest}"
    raise ValueError("target must be address:IP or client:ID")


class Enforcement:
    """What the gateway refuses. Kept in a file, so a restart does not lift a block."""

    def __init__(self, file: Path):
        saved = read_json(file, {})
        self.file, self.lock = file, threading.Lock()
        self.blocks: dict[str, dict[str, Any]] = saved.get("blocks", {})  # target -> until (0: until lifted), reason
        self.limits: dict[str, int] = saved.get("limits", {})              # target -> requests per minute
        self.isolated: set[str] = set(saved.get("isolated", []))
        self.recent: dict[str, deque[float]] = defaultdict(deque)
        self.shield = Shield(saved.get("shield", {}))
        self.patches: dict[str, dict[str, Any]] = {k: v for k, v in saved.get("patches", {}).items() if k in PATCHABLE}  # weak point -> until, reason
        self.login_failures: dict[str, deque[float]] = defaultdict(deque)

    def save(self) -> None:
        write_json(self.file, {"blocks": self.blocks, "limits": self.limits, "isolated": sorted(self.isolated), "shield": self.shield.saved(),
                               "patches": self.patches})

    def status(self) -> dict[str, Any]:
        with self.lock:
            now = time.time()
            return {"blocks": {t: b for t, b in self.blocks.items() if not b["until"] or b["until"] > now}, "limits": dict(self.limits),
                    "isolated": sorted(self.isolated), "shield": self.shield.status(),
                    "patches": {w: p for w, p in self.patches.items() if p["until"] > now}, "patchable": sorted(PATCHABLE),
                    "routes": {"/": "portal", RECORDS_PREFIX: "records"}}  # what the gateway passes on from outside, and to whom

    def patched(self, weakness: str) -> bool:
        patch = self.patches.get(weakness)
        return bool(patch) and patch["until"] > time.time()

    def too_many_failures(self, address: str, failed: bool = False) -> bool:
        """The stand-in for the Portal's lockout: count a failed sign-in, or say whether this address has had too many lately."""
        now, seen = time.time(), self.login_failures[address]
        while seen and seen[0] < now - LOGIN_FAILURES[1]:
            seen.popleft()
        if failed:
            seen.append(now)
        return len(seen) >= LOGIN_FAILURES[0]

    def refused(self, address: str, client: str) -> str:
        """Why this request is refused, or an empty string."""
        now, mine = time.time(), (f"address:{address}", f"client:{client}")
        with self.lock:
            for t in mine:
                block = self.blocks.get(t)
                if block and (not block["until"] or block["until"] > now):
                    return f"blocked {t.split(':')[0]}"
            for t in mine:
                if limit := self.limits.get(t):
                    seen = self.recent[t]
                    while seen and seen[0] < now - 60:
                        seen.popleft()
                    if len(seen) >= limit:
                        return "rate limited"
                    seen.append(now)
        return ""


class Public(Handler):
    """Requests from clients: customers, staff, and anyone else."""

    def respond(self) -> None:
        enforcement: Enforcement = self.server.enforcement
        self.peer, self.client, self.new_client = self.client_address[0], self._client(), False
        if not self.client:
            self.client, self.new_client = secrets.token_hex(8), True
        self.service = "records" if self.url.path == RECORDS_PREFIX or self.url.path.startswith(RECORDS_PREFIX + "/") else "portal"
        reason = enforcement.refused(self.peer, self.client)
        if reason:
            self.outcome = reason
            return self.page(429 if reason == "rate limited" else 403, "Refused", "The security gateway refused this request.")
        if self.service in enforcement.isolated:
            self.outcome = "service isolated"
            return self.page(503, "Unavailable", "This service is temporarily unavailable.")
        try:
            sent = self.body() if self.headers.get("Content-Length") else None
        except ValueError:
            sent = None  # too large to read: the application refuses it as before
        found = content(self.url.path, self.url.query, self.headers.get("User-Agent", ""), self.headers.get("Content-Type", "").lower(), sent)
        if found and self._virtual_patch(SIGNATURES[found][1], found):
            return
        sign_in = self.command == "POST" and self.service == "portal" and self.url.path == "/login"
        if sign_in and enforcement.patched("W-NO-LOCKOUT"):
            with enforcement.lock:
                over = enforcement.too_many_failures(self.peer)
            if over:
                return self._virtual_patch("W-NO-LOCKOUT", "lockout", status=429)
        if found and self._shield(found):
            return
        self._forward()
        if sign_in and getattr(self, "status", 0) == 401:
            with enforcement.lock:
                enforcement.too_many_failures(self.peer, failed=True)
        if getattr(self, "status", 0) == 404 and enforcement.shield.guessed(self.peer):
            self._shield("guessing", answered=True)

    def _virtual_patch(self, weakness: str, signature: str, status: int = 403) -> bool:
        """Refuse a request that would use a weak point the SOC has covered with a virtual patch, whoever sends it. True if refused.
        Unlike the shield's stop mode, the sender is not held: the patch closes the door, it does not judge the person."""
        enforcement: Enforcement = self.server.enforcement
        if not weakness or not enforcement.patched(weakness):
            return False
        self.outcome = f"virtual patch {weakness}"
        self.server.log("virtual_patch", weakness=weakness, signature=signature, path=self.url.path[:300], **self.who())
        self.page(status, "Refused", "The security gateway refused this request.")
        return True

    def _shield(self, signature: str, answered: bool = False) -> bool:
        """Report what the shield recognized. In stop mode also refuse the request, unless it was `answered` already, and hold
        the sender. True when the request was refused here."""
        enforcement: Enforcement = self.server.enforcement
        shield, what = enforcement.shield, SIGNATURES[signature][0]
        with enforcement.lock:
            stop = shield.mode == "stop"
            kept = shield.may_hold(self.peer) if stop else ""
            held = stop and not kept
            if held:
                until = time.time() + 60 * HOLD_MINUTES
                for t in (f"address:{self.peer}", *([] if self.new_client else [f"client:{self.client}"])):
                    now = enforcement.blocks.get(t)
                    if not now or 0 < now["until"] < until:  # never shorten a block the SOC placed
                        enforcement.blocks[t] = {"until": until, "reason": f"shield: {what}"[:300], "by": "shield"}
                enforcement.save()
            refused = stop and not answered
            shield.counts["recognized"] += 1
            shield.counts["refused"] += refused
            shield.counts["senders_held"] += held
        if not stop:
            did = "let it through and reported it, because stopping at the gateway is not turned on"
        else:
            did = (("refused it" if refused else "had answered it already")
                   + (f", and refuses everything from this sender for {HOLD_MINUTES} minutes" if held else f". The sender is not held: {kept}"))
        self.server.log("shield", signature=signature, what=what, action="refused" if refused else "held" if held else "seen", held=held,
                        did=did, mode=shield.mode, path=self.url.path[:300], **self.who())
        if refused:
            self.outcome = "refused by shield"
            self.page(403, "Refused", "The security gateway refused this request.")
        return refused

    def _client(self) -> str:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        value = cookie["gw_client"].value if "gw_client" in cookie else ""
        return value if CLIENT.fullmatch(value) else ""

    def _forward(self) -> None:
        settings: Settings = self.server.settings
        port = settings.ports[self.service]
        path = self.path if self.service == "portal" else (self.path[len(RECORDS_PREFIX):] or "/")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP | INTERNAL | {"cookie"}}
        # Browsers send every cookie for 127.0.0.1 to every port. The SOC's own session must never reach the applications.
        cookies = [c for c in self.headers.get("Cookie", "").split(";") if c.strip() and not c.strip().startswith(("soc_session=", "gw_client="))]
        if cookies:
            headers["Cookie"] = ";".join(cookies).strip()
        headers.update({"Host": f"{HOST}:{port}", "X-Network-Secret": self.server.network, "X-Client-Id": self.client,
                        "X-Client-Address": self.peer, "X-Via": "gateway", "Connection": "close"})
        body = self.body() if self.headers.get("Content-Length") else None
        link = http.client.HTTPConnection(HOST, port, timeout=15)
        try:
            link.request(self.command, path, body, headers)
            reply = link.getresponse()
            data = reply.read(MAX_REPLY + 1)
        except OSError:
            self.outcome = "service did not answer"
            return self.page(502, "Unavailable", "The service did not answer.")
        finally:
            link.close()
        if len(data) > MAX_REPLY:
            self.outcome = "reply too large"
            return self.page(502, "Unavailable", "The service did not answer.")
        self.outcome = "forwarded"
        passed = [(k, v) for k, v in reply.getheaders()
                  if k.lower() not in HOP | {"content-type", "cache-control", "x-content-type-options", "server", "date"}]
        if self.new_client:
            passed.append(("Set-Cookie", f"gw_client={self.client}; Path=/; HttpOnly; SameSite=Lax"))
        self.send(reply.status, data, reply.getheader("Content-Type", "application/octet-stream"), passed)

    def who(self) -> dict[str, str]:
        return {"client_address": self.client_address[0], "client_id": getattr(self, "client", ""), "via": "internet"}

    def record(self) -> dict[str, Any]:
        return {"service": getattr(self, "service", ""), "outcome": getattr(self, "outcome", ""), "new_client": getattr(self, "new_client", False)}


class Admin(Handler):
    """The SOC's controls. Nothing here answers without the SOC's token."""

    def respond(self) -> None:
        if not self.from_soc():
            self.server.log("control_refused", path=self.url.path[:200], client_address=self.client_address[0])
            return self.send_json({"error": "Refused."}, 403)
        enforcement: Enforcement = self.server.enforcement
        if self.command == "GET" and self.url.path == "/status":
            return self.send_json(enforcement.status())
        if self.command != "POST":
            return self.send_json({"error": "Not found."}, 404)
        body, action = self.json_body(), self.url.path.strip("/")
        reason = str(body.get("reason", ""))[:300]
        with enforcement.lock:
            if action == "block":
                minutes = int(body.get("minutes", 0))
                if not 0 <= minutes <= 1440:
                    raise ValueError
                t = target(body.get("target"))
                enforcement.blocks[t] = {"until": time.time() + 60 * minutes if minutes else 0, "reason": reason}
            elif action == "unblock":
                t = target(body.get("target"))
                enforcement.blocks.pop(t, None)
            elif action == "limit":
                per_minute, t = int(body.get("per_minute", 0)), target(body.get("target"))
                if not 0 <= per_minute <= 10_000:
                    raise ValueError
                if per_minute:
                    enforcement.limits[t] = per_minute
                else:
                    enforcement.limits.pop(t, None)
            elif action in ("isolate", "reconnect"):
                t = str(body.get("service"))
                if t not in SERVICES:
                    raise ValueError
                (enforcement.isolated.add if action == "isolate" else enforcement.isolated.discard)(t)
            elif action == "virtual_patch":  # minutes 0 lifts it
                t, minutes = str(body.get("weakness")), int(body.get("minutes", 0))
                if t not in PATCHABLE or not 0 <= minutes <= 1440:
                    raise ValueError
                if minutes:
                    enforcement.patches[t] = {"until": time.time() + 60 * minutes, "reason": reason, "signature": PATCHABLE[t]}
                else:
                    enforcement.patches.pop(t, None)
            elif action == "shield":  # the mode, and the established customers the shield must never hold
                mode, trusted = body.get("mode"), body.get("trusted", [])
                if mode not in MODES or not isinstance(trusted, list) or len(trusted) > 5000:
                    raise ValueError
                known, t = {str(ipaddress.ip_address(a)) for a in trusted}, f"shield:{mode}"
                changed, same = mode != enforcement.shield.mode, known == enforcement.shield.trusted
                enforcement.shield.mode, enforcement.shield.trusted = mode, known
                if not changed:  # the SOC sends its list of customers again and again: only a change of mode is news
                    if not same:
                        enforcement.save()
                    return self.send_json({"ok": True, "action": action, "target": t})
            else:
                return self.send_json({"error": "Not found."}, 404)
            enforcement.save()
        self.server.log("control", action=action, target=t, reason=reason)
        self.send_json({"ok": True, "action": action, "target": t})


def addresses(public_host: str) -> list[str]:
    """Where the gateway listens. One network address only: customers on this computer still need a way in."""
    return [public_host] if public_host in (HOST, "0.0.0.0", "::") else [public_host, HOST]


def make(settings: Settings) -> tuple[Service, ...]:
    enforcement = Enforcement(settings.state / "gateway" / "enforcement.json")
    first, *more = addresses(settings.public_host)
    public = Service("gateway", settings.ports["gateway"], Public, settings, host=first)  # the only way in
    servers = [public, *(Service("gateway", settings.ports["gateway"], Public, settings, host=h, log=public.log) for h in more)]
    admin = Service("gateway_admin", settings.ports["gateway_admin"], Admin, settings)
    for server in (*servers, admin):
        server.enforcement = enforcement
    return (*servers, admin)


if __name__ == "__main__":
    serve(*make(settings_from_command_line()))
