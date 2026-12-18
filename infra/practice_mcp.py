"""A practice MCP server that stands in for CrowdStrike's and Palo Alto's while the team has no account with either.

    python -m infra.practice_mcp            # http://127.0.0.1:8300/mcp, with the access token it prints

It speaks real MCP over Streamable HTTP and offers two tools under the names the vendors' own servers use: falcon_search_detections and
get_issues. What they return is INVENTED: every title begins with [Practice], every address is from the ranges reserved for documentation,
and every host is named practice-... . The path it proves is real: the Settings page, the SOC's MCP client, the cleaning of the data, the
rules, the verdicts. Connect the real servers in the same form with their own address and key.

Like real tools it is untidy on purpose: three notations of time, severities as words and as numbers, and the same alert sent twice.
It listens on this computer only and never reads or changes anything.
"""

import argparse
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PORT, EVERY, MOST = 8300, 45, 40  # one new alert every 45 seconds; at most the newest 40 are offered
VERSION = "2025-06-18"
# what happened, technique, tactic, severity as a word and as a number to 100
STORY = (("Credential dumping from LSASS memory", "T1003.001", "Credential Access", "critical", 92), ("Encoded PowerShell started by a document", "T1059.001", "Execution", "high", 74),
         ("Outbound connection to a listed control server", "T1071.001", "Command and Control", "high", 78), ("Many files renamed within a minute", "T1486", "Impact", "critical", 95),
         ("New scheduled task from a temporary folder", "T1053.005", "Persistence", "medium", 52), ("Port scan inside the network", "T1046", "Discovery", "medium", 44))
TOOLS = [
    {"name": "falcon_search_detections", "description": "PRACTICE DATA. Find detections and return their details.",
     "inputSchema": {"type": "object", "properties": {"filter": {"type": "string"}, "limit": {"type": "integer"}, "sort": {"type": "string"}}}},
    {"name": "get_issues", "description": "PRACTICE DATA. Fetch issues.", "inputSchema": {"type": "object", "properties": {}}}]


def alerts(now: float, started: float) -> list[dict[str, Any]]:
    """The same list for the same moment: alert number n happened `n * EVERY` seconds after the start."""
    last = int((now - started) / EVERY)
    return [{"n": n, "at": started + n * EVERY, "story": STORY[n % len(STORY)], "host": f"practice-host-{n % 7 + 1}", "user": f"practice.user{n % 5 + 1}",
             "address": f"203.0.113.{n % 200 + 1}"} for n in range(max(0, last - MOST + 1), last + 1)]


def falcon(a: dict[str, Any]) -> dict[str, Any]:
    title, technique, tactic, _, number = a["story"]
    moment = datetime.fromtimestamp(a["at"], timezone.utc)
    return {"composite_id": f"practice:ind:{int(a['at'])}", "display_name": f"[Practice] {title}", "severity": number, "source_ip": a["address"], "user_name": a["user"],
            "created_timestamp": moment.isoformat().replace("+00:00", "000Z") if a["n"] % 2 else moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "device": {"hostname": a["host"], "device_id": f"practice-device-{a['host'].rsplit('-', 1)[-1]}"}, "technique_id": technique, "tactic": tactic}


def issue(a: dict[str, Any]) -> dict[str, Any]:
    title, technique, tactic, word, _ = a["story"]
    local = datetime.fromtimestamp(a["at"], timezone(timedelta(hours=5, minutes=30)))  # another time zone, or milliseconds
    return {"id": f"practice-{int(a['at'])}", "name": f"[Practice] {title}", "severity": f"SEV_{word.upper()}" if a["n"] % 2 else word,
            "time": int(a["at"] * 1000) if a["n"] % 2 else local.isoformat(), "ip": a["address"], "user_name": a["user"], "hostname": a["host"], "endpoint_id": f"practice-endpoint-{a['host'].rsplit('-', 1)[-1]}",
            "technique": technique}


class Handler(BaseHTTPRequestHandler):
    server: "Server"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:
        pass

    def _send(self, status: int, body: Any = None, **headers: str) -> None:
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)), **headers}.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._send(405)

    def do_POST(self) -> None:
        size = self.headers.get("Content-Length", "")
        if not size.isdecimal() or int(size) > 100_000:
            self.close_connection = True
            return self._send(413)
        raw = self.rfile.read(int(size))
        given = self.headers.get("x-api-key") or (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        if self.path != "/mcp":
            return self._send(404)
        if not hmac.compare_digest(given.encode(), self.server.token.encode()):
            return self._send(401)
        try:
            asked = json.loads(raw)
            method, params, ident = asked["method"], asked.get("params") or {}, asked.get("id")
        except (ValueError, KeyError, TypeError, AttributeError):
            return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Not a request."}})
        if ident is None:
            return self._send(202)
        answer = lambda result: self._send(200, {"jsonrpc": "2.0", "id": ident, "result": result})  # noqa: E731
        if method == "initialize":
            return answer({"protocolVersion": VERSION, "capabilities": {"tools": {}}, "serverInfo": {"name": "defender-practice", "version": "1"}})
        if "_meta" in params:  # the newer form: this server, like most today, knows the older one
            return self._send(400, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32600, "message": "Send initialize first."}})
        if method == "tools/list":
            return answer({"tools": TOOLS})
        if method == "tools/call" and isinstance(params, dict) and params.get("name") in ("falcon_search_detections", "get_issues"):
            found = alerts(time.time(), self.server.started)
            name = params["name"]
            made = [falcon(a) for a in found] if name.startswith("falcon") else [issue(a) for a in found]
            made += made[-1:]  # the newest one twice, as happens with real tools
            data = {"resources": made, "pagination": {"total": len(made)}} if name.startswith("falcon") else {"issues": made}
            return answer({"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data})
        self._send(200, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "No such method or tool."}})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows it would let two of these share the port, each with its own token

    def __init__(self, port: int = PORT, token: str = ""):
        super().__init__(("127.0.0.1", port), Handler)
        self.token, self.started = token or secrets.token_urlsafe(18), time.time() - 3 * EVERY  # a few alerts are there from the start
        self.url = f"http://127.0.0.1:{self.server_port}/mcp"


def main() -> None:
    parser = argparse.ArgumentParser(description="A practice MCP server with invented alerts, for this computer only.")
    parser.add_argument("--port", type=int, default=PORT)
    server = Server(parser.parse_args().port)
    print(f"Practice MCP server, INVENTED alerts: {server.url}\nAccess token, new at every start: {server.token}\n"
          "On the Settings page choose CrowdStrike Falcon or Palo Alto Cortex XDR, then 'Through an MCP server'. Ctrl+C stops it.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
