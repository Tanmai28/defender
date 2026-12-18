"""What every part of the infrastructure shares: settings, secrets, logs and a base for its web servers.

Every server listens on this computer only, except the gateway and the decoy ports when `public_host` is set (python run.py
--listen ADDRESS), so that an attacker on another machine can reach the company the way the internet would. The Portal, the
Records API, the gateway's admin port and the SOC never listen on the network. Each one writes its own log, one JSON object per line,
which is what the SOC reads. Logs never contain passwords, keys or session values.
"""

import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import netwatch

ROOT = Path(__file__).resolve().parent.parent
KNOWN_GOOD = Path(__file__).resolve().parent / "site"  # the approved copy of the Portal's files, for rebuilds
HOST = "127.0.0.1"
PORTS = {"gateway": 8100, "gateway_admin": 8110, "portal": 8101, "records": 8102, "collector": 8120}  # the collector is the SOC's
DECOY_PORTS = {2222: "SSH", 2323: "Telnet", 5901: "VNC", 6380: "Redis"}
MAX_BODY = 1_000_000
HEARTBEAT = 15  # seconds between "still working" reports from each sensor


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def fingerprint(value: str) -> str:
    """A short, one-way label for a secret, so logs can tell secrets apart without showing them."""
    return hashlib.sha256(value.encode()).hexdigest()[:10]


def totp(secret: str, at: float | None = None) -> str:
    """The six-digit code a sign-in app shows (RFC 6238, 30-second steps)."""
    step = int((time.time() if at is None else at) // 30)
    digest = hmac.new(secret.encode(), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100_000).hex()


def same(a: str | None, b: str) -> bool:
    return isinstance(a, str) and hmac.compare_digest(a.encode(), b.encode())


@dataclass
class Settings:
    """Where the infrastructure keeps its state, which ports it uses and its secrets."""
    state: Path
    secrets_file: Path
    ports: dict[str, int] = field(default_factory=lambda: dict(PORTS))
    decoy_ports: dict[int, str] = field(default_factory=lambda: dict(DECOY_PORTS))
    public_host: str = HOST  # where the gateway and the decoys listen; everything else stays on HOST

    @classmethod
    def load(cls, state: Path) -> "Settings":
        config = json.loads((state / "config.json").read_text(encoding="utf-8"))
        return cls(state, Path(config["secrets_file"]), config["ports"], {int(k): v for k, v in config["decoy_ports"].items()},
                   config.get("public_host", HOST))

    def save(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "config.json").write_text(json.dumps({"secrets_file": str(self.secrets_file), "ports": self.ports,
                                                            "decoy_ports": self.decoy_ports, "public_host": self.public_host}, indent=1),
                                               encoding="utf-8")

    @property
    def secrets(self) -> dict[str, Any]:
        return json.loads(self.secrets_file.read_text(encoding="utf-8"))


class Log:
    """One component's log. Safe to call from many threads."""

    def __init__(self, settings: Settings, component: str):
        self.component, self.file = component, settings.state / "logs" / f"{component}.jsonl"
        self.file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def __call__(self, kind: str, **fields: Any) -> None:
        line = json.dumps({"time": now(), "component": self.component, "kind": kind, **fields})
        with self._lock, self.file.open("a", encoding="utf-8") as out:
            out.write(line + "\n")


def snapshot(folder: Path) -> dict[str, str]:
    """Every file under a folder, with the SHA-256 of its content."""
    found = {}
    for path in sorted(folder.rglob("*")) if folder.exists() else []:
        if path.is_file() and not path.name.endswith(".part"):
            try:
                found[path.relative_to(folder).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                pass  # removed while being read
    return found


def compare(now: dict[str, str], good: dict[str, str]) -> dict[str, list[str]]:
    return {"added": sorted(set(now) - set(good)), "missing": sorted(set(good) - set(now)),
            "changed": sorted(p for p in set(now) & set(good) if now[p] != good[p])}


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path: Path, value: Any) -> None:
    """Never leaves half a file behind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(path.suffix + ".part")
    part.write_text(json.dumps(value, indent=1), encoding="utf-8")
    for wait in (0.02, 0.05, 0.1, 0.2, 0.4, None):  # Windows refuses while a scanner has the file open
        try:
            return os.replace(part, path)
        except PermissionError:
            if wait is None:
                raise
            time.sleep(wait)


def _parent_gone(every: float = 0.5) -> None:
    """Returns when the other end of our input is closed.

    On Windows the pipe is looked at, never read: while one thread waits in a read of it, loading a library such as NumPy hangs, because the
    library asks what kind of input the process has and Windows answers only after the read.
    """
    import sys

    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetFileType.argtypes = [wintypes.HANDLE]
        kernel.PeekNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID, wintypes.LPVOID]
        handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        if kernel.GetFileType(handle) == 3:  # a pipe
            while kernel.PeekNamedPipe(handle, None, 0, None, None, None):
                time.sleep(every)
            return
    while sys.stdin.buffer.read(1024):
        pass


def exit_with_parent(stopped: threading.Event | None = None) -> None:
    """Stop when the program that started this one ends, however it ended: it held our input open.

    Without `stopped`, the process ends at once. Only for processes started with input from a pipe.
    """
    def wait() -> None:
        try:
            _parent_gone()
        except (OSError, ValueError):
            pass
        if stopped is None:
            os._exit(0)
        stopped.set()

    threading.Thread(target=wait, daemon=True).start()


def settings_from_command_line() -> Settings:
    """Each component runs as its own process: python -m infra.gateway --state FOLDER [--with-parent]"""
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--with-parent", action="store_true", help="stop when the launcher stops")
    args = parser.parse_args()
    if args.with_parent:
        exit_with_parent()
    return Settings.load(args.state)


def serve(*servers: ThreadingHTTPServer) -> None:
    """Serve until the process is stopped."""
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.server_close()


class Service(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows, reuse would let two servers share one port

    def __init__(self, name: str, port: int, handler: type, settings: Settings, host: str = HOST, log: "Log | None" = None):
        """`log`: share another server's log, for a second address of the same service; only the first one reports heartbeats."""
        super().__init__((host, port), handler)
        self.name, self.settings, self.log = name, settings, log or Log(settings, name)
        self.network = settings.secrets["network"]  # proves a request came through the company's own network
        self.control = settings.secrets["control"]  # only the SOC has it
        if log is None:
            beat(self.log, lambda: self.socket.fileno() != -1)
            netwatch.install(self.log)

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)  # a client that hangs up is not an error worth printing


def beat(log: Log, alive: Any = lambda: True) -> None:
    """Report that this sensor is alive, now and every HEARTBEAT seconds, so that the SOC notices when it stops."""
    def loop() -> None:
        while alive():
            try:
                log("heartbeat")
            except OSError:
                return
            time.sleep(HEARTBEAT)
    threading.Thread(target=loop, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    """Answers and logs every request. Subclasses implement `respond`."""

    server: Service
    protocol_version = "HTTP/1.1"
    timeout = 20
    max_body = MAX_BODY
    server_version = "CompanyWeb/2.4"
    sys_version = ""

    def do_GET(self) -> None:
        self._serve()

    do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = do_GET

    def log_message(self, *args: Any) -> None:
        pass  # every request is logged as JSON instead

    # --- For subclasses ---

    def respond(self) -> None:
        raise NotImplementedError

    def record(self) -> dict[str, Any]:
        """Extra fields for this request's log line."""
        return {}

    @property
    def url(self) -> Any:
        return urlsplit(self.path)

    @property
    def query(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self.url.query).items()}

    def body(self) -> bytes:
        if self._body is None:
            size = self.headers.get("Content-Length", "0")
            if not size.isdecimal() or int(size) > self.max_body:
                raise ValueError("body too large")
            self._body = self.rfile.read(int(size)) if int(size) else b""
        return self._body

    def form(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self.body().decode("utf-8", "replace")).items()}

    def json_body(self) -> dict[str, Any]:
        try:
            value = json.loads(self.body() or b"{}")
        except ValueError:
            value = None
        return value if isinstance(value, dict) else {}

    def internal(self) -> bool:
        return same(self.headers.get("X-Network-Secret"), self.server.network)

    def from_soc(self) -> bool:
        return same(self.headers.get("Authorization"), f"Bearer {self.server.control}")

    def send(self, status: int, body: bytes | str, kind: str = "text/html",
             headers: dict[str, str] | list[tuple[str, str]] | None = None) -> None:
        data = body.encode() if isinstance(body, str) else body
        self.status, self.sent = status, len(data)
        self.send_response(status)
        if kind.startswith(("text/", "application/json")) and ";" not in kind:
            kind += "; charset=utf-8"
        extra = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        for name, value in [("Content-Type", kind), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                            ("X-Content-Type-Options", "nosniff"), *extra]:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, value: Any, status: int = 200) -> None:
        self.send(status, json.dumps(value), "application/json")

    # --- Every request ---

    def _serve(self) -> None:
        self._body, self.status, self.sent, started = None, 0, 0, time.perf_counter()
        try:
            self.respond()
        except ValueError:
            if not self.status:
                self.send_json({"error": "Bad request."}, 400)
        except Exception as e:  # noqa: BLE001  a broken request must never stop the server
            self.server.log("server_error", path=self.url.path[:200], error=type(e).__name__)
            if not self.status:
                self.send_json({"error": "Something went wrong."}, 500)
        if self._body is None and self.headers.get("Content-Length", "0") not in ("", "0"):
            self.close_connection = True  # an unread body would be taken for the next request
        if self.status == 200 and self.own_poll():
            return
        self.server.log("request", method=self.command[:10], path=self.url.path[:300], query=self.url.query[:300], status=self.status,
                        bytes=self.sent, ms=round(1000 * (time.perf_counter() - started), 1), user_agent=self.headers.get("User-Agent", "")[:160],
                        **self.who(), **self.record())

    def own_poll(self) -> bool:
        """The SOC asking, with its own token and from this computer, how a service is: it does so several times a second, and those
        answers are no activity to watch. Anyone else who asks, a refusal, and every change through the controls are logged as before."""
        return (self.command == "GET" and self.url.path in ("/status", "/_control/status") and not self.url.query
                and self.client_address[0] == "127.0.0.1" and not self.internal() and self.from_soc())

    def page(self, status: int, title: str, text: str) -> None:
        self.send(status, f"<!doctype html><title>{title}</title><h1>{title}</h1><p>{text}</p>")

    def who(self) -> dict[str, str]:
        """Who sent the request. Behind the gateway, the gateway says who; otherwise it is the connection's own address."""
        if self.internal():
            return {"client_address": self.headers.get("X-Client-Address", "")[:45], "client_id": self.headers.get("X-Client-Id", "")[:32],
                    "via": self.headers.get("X-Via", "")[:20]}
        return {"client_address": self.client_address[0], "client_id": "", "via": "direct"}
