"""An application's own log files as a source: for an application on this computer that does not stand behind the gateway.

A person gives the path of a log file, or of a folder with log files. Every EVERY seconds the new lines are read, put into the SOC's form (intake.py) and
stored, and each request in them is also read by the shield's signs and by the model, as the gateway would have done. So the same rules, the same
Verifier and the same pages work on them. Reading a log only shows what has already happened: nothing can be refused this way, and the
pages say so. To stop an attack on its way, the application must stand behind the gateway (applications.py).

Understood: the common and combined format (nginx, Apache), IIS (W3C), and JSON lines. Any other line is kept as text that a person and an agent can
search. Files are only read, never changed. A path inside the SOC's own folder is refused: it would read itself, or its keys.
"""

import json
import re
import threading
from pathlib import Path
from typing import Any

from infra.mlgate import Gate
from infra.shield import SIGNATURES, content

from . import state
from .intake import rename, when
from .telemetry import Store

EVERY = 2
READ = 1_000_000          # bytes read of one file in one round
FIRST = 2_000_000         # bytes of an existing file that are read when a person asks for its past too
BATCH = 500
MAX_FILES = 20
LONGEST = 8000            # characters of a line that are read
ROOT = Path(__file__).resolve().parent.parent
SUFFIXES = (".log", ".jsonl", ".ndjson", ".txt")
ROTATED = re.compile(r".+\.log\.[0-9][0-9-]{0,15}", re.I)  # a log a day or a number at a time: access.log.2026-12-18 (Juice Shop), access.log.1
COMBINED = re.compile(r'^(?P<client_address>\S+) \S+ (?P<username>\S+) \[(?P<time>[^\]]+)\] "(?P<line>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
                      r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<user_agent>(?:[^"\\]|\\.)*)")?')
STARTS = re.compile(r"^(?P<time>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)\s+(?P<rest>.*)$")
SECRET = re.compile(r"(?i)(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|authorization)([\"']?\s*[=:]\s*[\"']?(?:bearer\s+)?)([^\s\"'&,;}]+)")

GATEWAY = ("127.0.0.1", "::1")  # where the gateway's own requests come from, as an application on this computer sees them
SECRET_NAME = re.compile(r"(?i)pass(word|wd)?$|pwd|secret|token|api[_-]?key|authorization|cookie")


def hide(text: str) -> str:
    """A log may hold what it should not. The value of anything named like a secret is taken out before it is stored."""
    return SECRET.sub(r"\1\2(hidden)", text)


def request_of(line: str) -> dict[str, Any] | None:
    if not (found := COMBINED.match(line)):
        return None
    e = {k: v for k, v in found.groupdict().items() if v not in (None, "-", "")}
    parts = e.pop("line", "").split(" ")
    target = " ".join(parts[1:-1]) if len(parts) > 2 and parts[-1].startswith("HTTP/") else " ".join(parts[1:]) or parts[0]
    path, _, query = target.partition("?")
    return {**e, "kind": "request", "method": parts[0][:10] if len(parts) > 1 else "", "path": path[:300], "query": query[:300]}


def parse(line: str, names: list[str]) -> dict[str, Any] | None:
    """One line of a log in the SOC's form. `names`: the columns an IIS log named last; changed here when it names them."""
    line = line.strip()[:LONGEST]
    if not line:
        return None
    if line.startswith("#"):  # IIS says its columns itself
        if line.startswith("#Fields:"):
            names[:] = line.split()[1:]
        return None
    if found := request_of(line):
        return found
    if line.startswith("{"):
        try:
            said = json.loads(line)
        except (ValueError, RecursionError):
            said = None
        if isinstance(said, dict):
            said = {str(k)[:60]: v for k, v in said.items() if not SECRET_NAME.search(str(k))}
            e, _ = rename(said)
            e = {**{k: v for k, v in e.items() if isinstance(v, (str, int, float, bool)) and k not in ("component", "uid", "app", "tool")}}
            if isinstance(e.get("path"), str) and (e.get("status") not in (None, "") or e.get("method")):
                path, _, query = re.sub(r"^https?://[^/]+", "", e["path"]).partition("?")
                return {**e, "kind": "request", "path": path[:300], "query": str(e.get("query") or query)[:300]}
            return {**e, "kind": str(e.get("kind") or "log_line")[:60]}
    if names and len(parts := line.split(" ")) == len(names):
        row = {n: v.replace("+", " ") if n == "cs(User-Agent)" else v for n, v in zip(names, parts) if v != "-"}
        if "cs-uri-stem" in row:
            e, _ = rename(row)
            e = {k: e[k] for k in ("client_address", "username", "path", "query", "method", "status", "user_agent") if e.get(k)}
            return {**e, "kind": "request", "time": f"{row.get('date', '')} {row.get('time', '')}".strip()}
    said = STARTS.match(line)
    return {"kind": "log_line", "time": said["time"] if said else "", "text": (said["rest"] if said else line)[:500]}


class LogSource:
    def __init__(self, store: Store, every: float = EVERY):
        self.store, self.every = store, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.gate: Gate | None = None  # opened with the first source: it takes a moment
        self.busy = threading.Lock()
        self.names: dict[str, list[str]] = {}
        self.behind: set[str] = set()  # the applications behind the gateway, set by soc_app/applications.py
        state.prepare(store)

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                self.step()
            except Exception:  # noqa: BLE001  a file may be moved while it is read; the next round tries again
                self.errors += 1

    # --- What a person chose ---

    def sources(self) -> dict[str, dict[str, Any]]:
        return state.get(self.store, "log_sources", {})

    def files(self, path: Path) -> list[Path]:
        if path.is_file():
            return [path]
        found = [p for p in path.rglob("*") if (p.suffix.lower() in SUFFIXES or ROTATED.fullmatch(p.name)) and p.is_file() and not {"node_modules", ".git", ".venv", "venv"} & set(p.parts)
                 and p.name.lower() not in ("requirements.txt", "robots.txt", "license.txt", "readme.txt")]
        return sorted(found, key=lambda p: -p.stat().st_mtime)[:MAX_FILES]

    def add(self, app: str, where: str, past: bool = False) -> dict[str, Any]:
        path = Path(where.strip().strip('"')).expanduser()
        if not path.is_absolute() or where.strip().startswith(("\\\\", "//")):
            raise ValueError("Give the whole path on this computer, such as C:\\logs\\shop\\access.log.")
        try:
            path = path.resolve(strict=True)
        except OSError:
            raise ValueError("There is no file or folder at that path.") from None
        if path == ROOT or ROOT in path.parents or path in ROOT.parents:
            raise ValueError("That is the SOC's own folder, or one around it. Choose the application's log.")
        if not (files := self.files(path)):
            raise ValueError("There is no log file in that folder (.log, .jsonl, .ndjson or .txt, or a dated one such as access.log.2026-12-18).")
        offsets = {str(f): max(0, f.stat().st_size - FIRST) if past else f.stat().st_size for f in files}
        with self.busy:
            kept = {"path": str(path), "since": state.stamp(), "offsets": offsets, "lines": 0, "error": ""}
            state.put(self.store, "log_sources", {**self.sources(), app: kept})
        return {"path": str(path), "files": len(files)}

    def remove(self, app: str) -> None:
        with self.busy:
            state.put(self.store, "log_sources", {k: v for k, v in self.sources().items() if k != app})

    # --- Reading ---

    def step(self) -> int:
        with self.busy:
            sources, total, changed = self.sources(), 0, False
            for app, s in sources.items():
                if self.gate is None:
                    self.gate = Gate({})
                try:
                    files = self.files(Path(s["path"]))
                    error = "" if files else "The file or folder is gone."
                except OSError as e:
                    files, error = [], f"It could not be read ({type(e).__name__})."
                for file in files:
                    n = self._read(app, s, file)
                    total, s["lines"], changed = total + n, s["lines"] + n, changed or bool(n)
                changed, s["error"] = changed or error != s["error"], error
            if changed:
                state.put(self.store, "log_sources", sources)
            return total

    def _read(self, app: str, s: dict[str, Any], file: Path) -> int:
        key, size = str(file), file.stat().st_size
        start = s["offsets"].setdefault(key, 0)  # a file that appears later is read from its beginning
        if size < start:
            start = 0  # the log was rotated or emptied
        if size == start:
            s["offsets"][key] = start
            return 0
        names = self.names.setdefault(key, [])
        with file.open("rb") as source:
            if not names and start:  # an IIS log names its columns at the top
                for line in source.read(4000).splitlines():
                    if line.startswith(b"#Fields:"):
                        names[:] = line.decode("utf-8", "replace").split()[1:]
            source.seek(start)
            chunk = source.read(READ)
        events, at, lines = [], start, 0
        for raw in chunk.splitlines(keepends=True):
            if not raw.endswith(b"\n") and len(chunk) < READ:
                break  # still being written
            made = parse(raw.decode("utf-8", "replace"), names)
            if made is not None:
                events += self._events(app, f"log/{app}/{file.name}/{s['since']}/{at}", made)
                lines += 1
            at += len(raw)
        for i in range(0, len(events), BATCH):
            self.store.add(events[i:i + BATCH])
        s["offsets"][key] = at
        return lines

    def _events(self, app: str, uid: str, e: dict[str, Any]) -> list[dict[str, Any]]:
        e = {k: hide(v)[:500] if isinstance(v, str) else v for k, v in e.items()}
        if when(e.get("time")) is None:
            e["time"] = state.stamp()  # the line does not say when: now is the moment it was written, as nearly as can be known
        event = {**e, "uid": uid, "component": "applog", "app": app, "service": app}
        if e["kind"] != "request":
            return [event]
        if app in self.behind and event.get("client_address") in (*GATEWAY, None, ""):
            # The gateway passed this request on, and has already reported it with the visitor's real address. Here it is only the second half of it.
            return [{**{k: v for k, v in event.items() if k != "client_address"}, "via_gateway": True}]
        about = {**{k: event[k] for k in ("time", "client_address", "remote_addr", "src_ip", "ip", "clientip", "client_ip") if k in event}, "component": "applog",
                 "app": app, "service": app, "path": e["path"], "mode": "watch", "action": "seen", "did": "only saw it in the application's log, so nothing could be refused"}
        out = [event]
        if found := content(e["path"], e.get("query", ""), str(e.get("user_agent", "")), "", None):
            out.insert(0, {**about, "uid": uid + "/shield", "kind": "shield", "signature": found, "what": SIGNATURES[found][0], "held": False})
        if self.gate and (predicted := self.gate.predict(e["path"], str(e.get("query", "")))):
            from infra.mlgate import WHAT
            out.insert(0, {**about, "uid": uid + "/model", "kind": "prediction", "label": predicted[0], "what": WHAT[predicted[0]], "confidence": round(predicted[1], 4)})
        return out

    def overview(self) -> dict[str, dict[str, Any]]:
        return {a: {"path": s["path"], "since": s["since"], "lines": s["lines"], "files": len(s["offsets"]), "error": s["error"]} for a, s in self.sources().items()}
