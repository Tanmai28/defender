"""A dynamic scan (DAST) of the SOC itself: its web server and API, the collector, the gateway and the gateway's admin port.

It starts its own SOC on free ports in a temporary folder (as `tests/test_whole.py` does), so a live SOC and its data are never touched,
attacks it from outside with real requests, and prints each check with PASS or FAIL. It sends nothing anywhere but this computer.

    .\\.venv\\Scripts\\python.exe security\\dast.py            # prints the checks; exit code 1 if any failed
    .\\.venv\\Scripts\\python.exe security\\dast.py --json f   # also writes them to a file
"""

import argparse
import http.client
import json
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

INJECTIONS = ["' OR '1'='1", "\" OR 1=1 --", "1; DROP TABLE events; --", "<script>alert(1)</script>", "../../../../etc/passwd",
              "..\\..\\..\\windows\\win.ini", "%00", "${jndi:ldap://x}", "{{7*7}}", "`id`", "a" * 5000, "\u202e\u0000\ufeff"]
TRAVERSALS = ["/../AGENTS.md", "/..%2f..%2fAGENTS.md", "/%2e%2e/%2e%2e/AGENTS.md", "/assets/..%5c..%5c..%5cAGENTS.md", "/....//....//AGENTS.md",
              "/..\\..\\AGENTS.md", "/C:/Windows/win.ini", "/C:%5cWindows%5cwin.ini", "/%5c%5clocalhost%5cc$%5cWindows%5cwin.ini",
              "/\\\\localhost\\c$\\Windows\\win.ini", "/.env", "/local/infra.json", "/runs/soc.db", "/web/dist/../../.env"]
SECRET_MARKS = ["LLM_API_KEY", "[fonts]", "for 16-bit app support", "root:x:0:0", "\"control\"", "SQLite format 3", "Agentic SOC"]


class Probe:
    def __init__(self) -> None:
        self.results: list[dict] = []

    def check(self, area: str, what: str, ok: bool, seen: str = "") -> None:
        self.results.append({"area": area, "check": what, "ok": bool(ok), "seen": seen[:300]})
        print(f"{'PASS' if ok else 'FAIL'}  [{area}] {what}" + (f"  -> {seen[:160]}" if not ok and seen else ""))


def raw(port: int, data: bytes, wait: float = 5) -> bytes:
    """A request exactly as written, for what a normal client would tidy up."""
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as s:
        s.sendall(data)
        got = b""
        try:
            while chunk := s.recv(65536):
                got += chunk
                if len(got) > 2_000_000:
                    break
        except (socket.timeout, ConnectionResetError):
            pass
    return got


def ask(port: int, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, dict, bytes]:
    link = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    link.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    sent = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    for k, v in sent.items():
        if v is not None:
            link.putheader(k, v)
    if body is not None:
        link.putheader("Content-Length", str(len(body)))
    link.endheaders(body)
    reply = link.getresponse()
    data = reply.read()
    link.close()
    return reply.status, {k.lower(): v for k, v in reply.getheaders()}, data


def soc(probe: Probe, port: int, cookie: str, key: str) -> None:
    from soc_app.server import GET
    origin = f"http://127.0.0.1:{port}"
    signed = {"Cookie": cookie}

    # 1. Authentication: every API answer needs a session
    for path in sorted(GET):
        status, _, _ = ask(port, "GET", path)
        probe.check("auth", f"GET {path} without a session is refused", status == 401, str(status))
    for forged in ("soc_session=x", "soc_session=" + "A" * 32, "soc_session=" + cookie.split("=", 1)[1][:-2] + "zz", "soc_session=; soc_session=x"):
        status, _, _ = ask(port, "GET", "/api/overview", headers={"Cookie": forged})
        probe.check("auth", f"a forged session is refused ({forged[:24]}...)", status == 401, str(status))
    status, _, _ = ask(port, "GET", "/signin?key=wrong")
    probe.check("auth", "a wrong sign-in key gives no session", status in (403, 429), str(status))
    status, head, _ = ask(port, "GET", f"/signin?key={key}&next=https://evil.example/")
    probe.check("auth", "sign-in sends only to the SOC's own page (no open redirect)", status == 303 and head.get("location") == "/", head.get("location", ""))
    cookie_flags = head.get("set-cookie", "")
    probe.check("session", "the session cookie is HttpOnly and SameSite=Strict", "HttpOnly" in cookie_flags and "SameSite=Strict" in cookie_flags, cookie_flags)
    fails = [ask(port, "GET", "/signin?key=guess%d" % n)[0] for n in range(24)]
    probe.check("auth", "guessing the sign-in key is slowed down (429 after repeated failures)", 429 in fails, str(fails))

    # 2. Other websites: Host and Origin
    status, _, _ = ask(port, "GET", "/api/overview", headers={**signed, "Host": "evil.example"})
    probe.check("csrf", "another Host name is refused (DNS rebinding)", status == 403, str(status))
    for bad in (None, "http://evil.example", "null", f"http://127.0.0.1:{port}.evil.example", "https://127.0.0.1"):
        status, _, _ = ask(port, "POST", "/api/response/kill", json.dumps({"on": True}).encode(),
                           {**signed, "Content-Type": "application/json", **({"Origin": bad} if bad else {})})
        probe.check("csrf", f"a change from another origin is refused (Origin {bad})", status == 403, str(status))
    status, _, _ = ask(port, "POST", "/api/response/kill", b"on=true", {**signed, "Origin": origin, "Content-Type": "application/x-www-form-urlencoded"})
    probe.check("csrf", "a form post (no JSON) is refused", status in (403, 415), str(status))
    status, _, _ = ask(port, "POST", "/api/response/kill", b"{}", {"Origin": origin, "Content-Type": "application/json"})
    probe.check("auth", "a change without a session is refused", status == 401, str(status))

    # 3. Input: broken, oversized, and injection in every parameter
    for body, label in ((b"{", "broken JSON"), (b"[]", "a JSON list"), (b"\xff\xfe", "not UTF-8"), (b"1" * 9_000, "a number of 9000 digits")):
        status, _, data = ask(port, "POST", "/api/response/act", body, {**signed, "Origin": origin, "Content-Type": "application/json"})
        probe.check("input", f"{label} is refused without an error page", status in (400, 413), f"{status} {data[:80]!r}")
    reply = raw(port, f"POST /api/response/act HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nCookie: {cookie}\r\n"
                      f"Content-Type: application/json\r\nContent-Length: 50000000\r\n\r\n{{".encode())
    probe.check("input", "a 50 MB body is refused before it is read", reply.startswith(b"HTTP/1.1 413"), reply[:40].decode("latin-1"))
    reply = raw(port, f"POST /api/response/act HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nCookie: {cookie}\r\n"
                      f"Content-Type: application/json\r\nContent-Length: -1\r\n\r\n".encode())
    probe.check("input", "a negative Content-Length is refused", reply.startswith(b"HTTP/1.1 413") or reply.startswith(b"HTTP/1.1 400"), reply[:40].decode("latin-1"))
    reply = raw(port, f"POST /api/response/act HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nCookie: {cookie}\r\n"
                      f"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{{}}xx\r\n0\r\n\r\n".encode())
    probe.check("input", "a chunked body (no length) is refused", b" 413 " in reply[:20] or b" 400 " in reply[:20] or b" 411 " in reply[:20], reply[:40].decode("latin-1"))
    params = {"/api/entities/one": "name", "/api/trajectory": "campaign", "/api/trajectory/timeline": "campaign", "/api/pipeline/profile": "source",
              "/api/detection/alerts": "campaign", "/api/detection/replay": "rule", "/api/cost": "terabytes", "/api/activity": "run",
              "/api/telemetry/events": "component", "/api/export/stix": "campaign", "/api/export/report": "campaign", "/api/dataset/file": "name"}
    from urllib.parse import quote
    for path, name in params.items():
        worst = []
        for value in INJECTIONS:
            status, head, data = ask(port, "GET", f"{path}?{name}={quote(value)}", headers=signed)
            text = data.decode("utf-8", "replace")
            kind = head.get("content-type", "")
            if status >= 500 or "Traceback" in text or "sqlite3" in text or "<script>" in text and not kind.startswith("application/json"):
                worst.append(f"{value[:20]!r}: {status}")
        probe.check("injection", f"{path}?{name}= with {len(INJECTIONS)} injections: no server error, trace or reflection", not worst, "; ".join(worst))
    posts = {"/api/response/act": {"action": "{v}", "args": {"target": "{v}", "reason": "{v}"}}, "/api/signals/verdict": {"alert": "{v}", "real": True},
             "/api/applications/show": {"id": "{v}"}, "/api/register/claim": {"id": "{v}", "owner": "{v}", "importance": "{v}"},
             "/api/response/go-ahead": {"seconds": "{v}"}, "/api/azure/save": {"workspace": "{v}", "on": False},
             "/api/applications/add": {"title": "{v}", "address": "{v}", "mine": False}}
    for path, shape in posts.items():
        worst = []
        for value in INJECTIONS:
            body = json.dumps(shape).replace("{v}", json.dumps(value)[1:-1]).encode()
            status, _, data = ask(port, "POST", path, body, {**signed, "Origin": origin, "Content-Type": "application/json"})
            text = data.decode("utf-8", "replace")
            if status >= 500 or "Traceback" in text or "sqlite3." in text:
                worst.append(f"{value[:20]!r}: {status} {text[:60]}")
        probe.check("injection", f"POST {path} with {len(INJECTIONS)} injections: no server error or trace", not worst, "; ".join(worst))

    # 4. Files: nothing outside the built page
    for path in TRAVERSALS:
        try:
            reply = raw(port, f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
        except OSError as e:
            reply = str(e).encode()
        text = reply.decode("utf-8", "replace")
        leaked = [m for m in SECRET_MARKS if m in text and not (m == "Agentic SOC" and "<!doctype html>" in text.lower())]
        probe.check("files", f"GET {path} gives no file outside the page", not leaked, ", ".join(leaked) or text[:60])

    # 5. Methods and headers
    for method in ("PUT", "DELETE", "PATCH", "TRACE", "OPTIONS", "CONNECT"):
        try:
            status, _, data = ask(port, method, "/api/overview", headers=signed)
        except (http.client.HTTPException, OSError) as e:
            status, data = 0, str(e).encode()
        probe.check("methods", f"{method} is not served", status in (0, 400, 403, 404, 405, 501), str(status))
    status, head, _ = ask(port, "GET", "/", headers=signed)
    for name, want in (("x-content-type-options", "nosniff"), ("content-security-policy", "frame-ancestors 'none'"), ("cache-control", "no-store")):
        probe.check("headers", f"the page sends {name}", want in head.get(name, ""), head.get(name, "missing"))
    probe.check("headers", "the page sends a Referrer-Policy", "referrer-policy" in head, head.get("referrer-policy", "missing"))
    server = head.get("server", "")
    probe.check("headers", "the Server header does not name the Python version", "Python" not in server, server)
    status, _, data = ask(port, "GET", "/api/nothing-here", headers=signed)
    probe.check("errors", "an unknown API path is a plain 404", status == 404 and b"Traceback" not in data, str(status))

    # 6. Slow and many connections do not stop the SOC
    holders = []
    for _ in range(40):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # never finished
        holders.append(s)
    started = time.time()
    status, _, _ = ask(port, "GET", "/api/pulse", headers=signed)
    probe.check("availability", "40 unfinished requests do not stop the SOC answering", status == 200 and time.time() - started < 5, f"{status} in {time.time() - started:.1f} s")
    for s in holders:
        s.close()


def service(probe: Probe, name: str, port: int, paths: list[tuple[str, str]], token_header: str | None) -> None:
    """A part with its own token (the collector, the gateway's admin port): nothing without the token."""
    for method, path in paths:
        try:
            status, head, data = ask(port, method, path, b"{}" if method == "POST" else None, {"Content-Type": "application/json"})
        except (http.client.HTTPException, OSError) as e:
            status, head, data = 0, {}, str(e).encode()
        probe.check(name, f"{method} {path} without the token is refused", status in (0, 401, 403, 404, 405), f"{status} {data[:60]!r}")
        probe.check(name, f"{method} {path}: no Python version in the answer", "Python" not in head.get("server", ""), head.get("server", ""))
        if token_header:
            status, _, _ = ask(port, method, path, b"{}" if method == "POST" else None, {"Content-Type": "application/json", token_header: "Bearer wrong"})
            probe.check(name, f"{method} {path} with a wrong token is refused", status in (401, 403, 404, 405), str(status))


def gateway(probe: Probe, port: int) -> None:
    reply = raw(port, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
    probe.check("gateway", "the gateway does not name the Python version", b"Python/" not in reply.split(b"\r\n\r\n")[0], reply[:200].decode("latin-1"))
    for path in TRAVERSALS[:10]:
        reply = raw(port, f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
        text = reply.decode("utf-8", "replace")
        leaked = [m for m in SECRET_MARKS[:6] if m in text]
        probe.check("gateway", f"GET {path} through the gateway gives no file of this computer", not leaked, ", ".join(leaked))
    reply = raw(port, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".encode())
    probe.check("gateway", "a request with both Content-Length and chunked (request smuggling) is not passed on as two", reply.count(b"HTTP/1.") <= 1,
                reply[:60].decode("latin-1"))
    reply = raw(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 10.66.66.66\r\nConnection: close\r\n\r\n")
    probe.check("gateway", "the gateway answers with a status line", reply.startswith(b"HTTP/1."), reply[:40].decode("latin-1"))
    reply = raw(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Header: a\r\n b\r\nConnection: close\r\n\r\n")
    probe.check("gateway", "a folded header line does not crash the gateway", reply.startswith(b"HTTP/1."), reply[:40].decode("latin-1"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", help="also write the checks to this file")
    args = parser.parse_args()
    import unittest
    from soc_app.runs import Company
    from soc_app.server import App, Server
    from soc_app.telemetry import Collector
    from tests.test_response import Responding

    class Target(Responding):
        def runTest(self) -> None:  # noqa: N802
            pass

    target = Target()
    target.setUp()
    probe = Probe()
    try:
        root = Path(target.folder.name)
        app = App(pace=0, company=Company(root / "created.json"), phone_file=root / "phone.json")
        app.connectors_file = root / "connectors.json"
        collector = Collector(0, target.store, "token")
        threading.Thread(target=collector.serve_forever, daemon=True).start()
        app.attach(target.store, collector, target.responder.controls, root / "real_cases")
        server = Server(0, app)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cookie = f"soc_session={server.new_session()}"
        print(f"The SOC under test: web {server.server_port}, collector {collector.server_port}, gateway {target.settings.ports['gateway']}")
        soc(probe, server.server_port, cookie, server.key)
        service(probe, "collector", collector.server_port, [("POST", "/collect"), ("POST", "/hook/x"), ("GET", "/")], "Authorization")
        ports = target.settings.ports
        admin = ports.get("gateway_admin")
        if admin:
            service(probe, "gateway admin", admin, [("POST", "/control/status"), ("POST", "/control/block"), ("GET", "/control/status")], "Authorization")
        gateway(probe, ports["gateway"])
        server.shutdown()
        server.server_close()
        collector.shutdown()
        collector.server_close()
    finally:
        target.doCleanups()
        target.tearDown() if hasattr(target, "tearDown") else None
    failed = [r for r in probe.results if not r["ok"]]
    print(f"\n{len(probe.results)} checks, {len(failed)} failed")
    if args.json:
        Path(args.json).write_text(json.dumps(probe.results, indent=1), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    unittest_quiet = tempfile  # noqa: F841  the temporary folders are the test harness's own
    raise SystemExit(main())
