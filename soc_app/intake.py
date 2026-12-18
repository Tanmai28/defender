"""Intake: what happens to every event before the SOC looks at it. In code, without an AI.

Data from outside arrives as its source wrote it: other names for the same field, times in six notations and other time zones, an address with
a port behind it, a status as text, the same line twice, and page furniture nobody needs. Each event goes through these steps, and each step
counts what it did, per source and hour, so that a person can see how good a source's data is (the Pipeline page):

1. Names: the field names of common products become this SOC's (ALIASES). What was sent under its own name is kept beside it.
2. Time: every notation becomes UTC. A time in the future is a wrong clock: the moment of arrival is used and the sent one kept.
3. Values: an address without its port, IPv4 in IPv6 as IPv4, a status as a number, text without control characters.
4. Noise: pictures, styles and fonts that an application served as usual are counted, not stored. Only for applications behind the gateway and
   log files, only while one client asks for no more than NOISE_PER_MINUTE: a flood of them is an attack and is stored.
5. Validity and repeats are the store's own checks (telemetry.py): an event without a time or kind is refused, a repeat is stored once.

Nothing is guessed: a value that cannot be read stays empty and is counted. An event of this company's own sensors already has the SOC's form and
passes unchanged.
"""

import ipaddress
import json
import re
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from . import state
from .telemetry import Store

STAGES = ("received", "names", "time", "values", "noise", "invalid", "repeated", "kept")
AHEAD = 300              # seconds an event may lie in the future before its clock counts as wrong
NOISE_PER_MINUTE = 120
PROFILE = 5000           # events looked at for a source's profile
FURNITURE = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm)$", re.I)
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
CLF = re.compile(r"(\d{1,2}/[A-Z][a-z]{2}/\d{4}):(\d\d:\d\d:\d\d)(?:\.\d+)? ?([+-]\d{4})?")
# This SOC's field: what others call it, most exact first (Elastic's common schema, Palo Alto, CrowdStrike, AWS, nginx, IIS, common JSON loggers).
ALIASES = {
    "time": ("timestamp", "@timestamp", "event_time", "eventTime", "time_generated", "detection_timestamp", "created_timestamp", "created_at", "date", "datetime",
             "ts", "time_local", "asctime"),
    "client_address": ("client_ip", "clientip", "clientIp", "remote_addr", "remote_ip", "remoteAddress", "src_ip", "source_ip", "sourceIPAddress", "src", "source.ip",
                       "client.ip", "c-ip", "ip", "action_remote_ip", "host_ip"),  # never X-Forwarded-For: a visitor writes it
    "username": ("user", "user_name", "userName", "user.name", "src_user", "account", "login", "cs-username", "email"),
    "path": ("url_path", "url.path", "uri", "request_uri", "url", "cs-uri-stem", "endpoint"),
    "query": ("query_string", "url.query", "cs-uri-query"),
    "method": ("http_method", "request_method", "http.request.method", "cs-method", "verb"),
    "status": ("status_code", "statusCode", "http_status", "response_code", "http.response.status_code", "sc-status", "code"),
    "user_agent": ("http_user_agent", "user_agent.original", "userAgent", "agent", "cs(User-Agent)"),
    "kind": ("event_type", "eventType", "event.action", "event", "action", "type")}


def when(value: Any, now: float | None = None) -> float | None:
    """The moment a source wrote, in any notation it is likely to use, as seconds since 1970. None when it cannot be read."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)) or isinstance(value, str) and re.fullmatch(r"\d{9,19}(\.\d+)?", value.strip()):
        number = float(value)
        for size in (1e17, 1e14, 1e11):  # nanoseconds, microseconds, milliseconds
            if number >= size:
                number /= {1e17: 1e9, 1e14: 1e6, 1e11: 1e3}[size]
                break
        return number if 1e8 < number < 1e10 else None
    if not isinstance(value, str) or not (text := value.strip()[:60]):
        return None
    if match := CLF.search(text):
        return datetime.strptime(f"{match[1]} {match[2]} {match[3] or '+0000'}", "%d/%b/%Y %H:%M:%S %z").timestamp()
    iso = re.sub(r"(\.\d{6})\d+", r"\1", text.replace(",", "."))
    for form in (iso, iso.replace("Z", "+00:00"), iso.replace("/", "-")):
        try:
            moment = datetime.fromisoformat(form)
            return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
        except (ValueError, OverflowError):
            pass
    try:
        moment = parsedate_to_datetime(text)
        return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    try:  # syslog: no year and no zone. The year in which it is not in the future
        year = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc).year
        moment = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        return (moment if moment.timestamp() <= (time.time() if now is None else now) + 86400 else moment.replace(year=year - 1)).timestamp()
    except ValueError:
        return None


def place(value: Any) -> str:
    """One plain address: without a port, brackets or a list of proxies. Empty when it is none."""
    if isinstance(value, list):
        value = value[0] if value else ""
    text = str(value or "").split(",")[0].strip().strip('"')
    if match := re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::\d+)?|(\d{1,3}(?:\.\d{1,3}){3}):\d+", text):
        text = match[1] or match[2]
    try:
        found = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return ""
    return str(getattr(found, "ipv4_mapped", None) or found)


def _find(raw: dict[str, Any], name: str) -> Any:
    if name in raw:
        return raw[name]
    value: Any = raw
    for part in name.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def source(event: Any) -> str:
    """Whose data it is, for the counts: an application, a connected tool, or one of the company's own sensors."""
    if not isinstance(event, dict):
        return "unknown"
    for key, kind in (("app", "application"), ("tool", "tool")):
        if isinstance(event.get(key), str) and event[key]:
            return f"{kind}: {event[key][:40]}"
    return str(event.get("component") or "unknown")[:40]


def rename(raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """The same event under this SOC's names. Says whether anything had another name."""
    out, changed = dict(raw), False
    for name, others in ALIASES.items():
        if out.get(name) in (None, ""):
            for other in others:
                if (value := _find(raw, other)) not in (None, "", [], {}):
                    out[name], changed = value, True
                    break
    return out, changed


class Intake:
    source = staticmethod(source)

    def __init__(self, store: Store):
        self.store = store
        self.pending: dict[tuple[str, int], Counter] = defaultdict(Counter)
        self.furniture: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("CREATE TABLE IF NOT EXISTS intake (source TEXT NOT NULL, hour INTEGER NOT NULL, stage TEXT NOT NULL, n INTEGER NOT NULL, "
                             "PRIMARY KEY (source, hour, stage))")

    # --- Each event ---

    def event(self, raw: dict[str, Any], now: float) -> tuple[dict[str, Any] | None, list[str]]:
        """The event in the SOC's form, or None if it is noise, and the steps that changed it."""
        steps = []
        out, renamed = rename(raw) if not raw.get("component") or raw.get("component") == "applog" else (raw, False)
        if renamed:
            steps.append("names")
        sent = out.get("time")
        if not (isinstance(sent, str) and sent.endswith("+00:00")) or sent[:4] > "2000" and self._ahead(sent, now):
            moment = when(sent, now)
            late = moment is not None and moment > now + AHEAD
            if moment is not None:
                out = {**out, "time": datetime.fromtimestamp(now if late else moment, timezone.utc).isoformat(timespec="milliseconds")}
                if late:
                    out["time_sent"] = str(sent)[:60]
                steps.append("time")
        fixed = self._values(out)
        if fixed is not out:
            steps.append("values")
        return (None, steps) if self._noise(fixed, now) else (fixed, steps)

    @staticmethod
    def _ahead(sent: str, now: float) -> bool:
        return sent > (datetime.fromtimestamp(now, timezone.utc) + timedelta(seconds=AHEAD)).isoformat(timespec="milliseconds")

    @staticmethod
    def _values(e: dict[str, Any]) -> dict[str, Any]:
        new: dict[str, Any] = {}
        address = e.get("client_address")
        if address not in (None, "") and (clean := place(address)) != address:
            new["client_address"] = clean
        if isinstance(status := e.get("status"), str):
            new["status"] = int(status) if status.strip().isdecimal() and len(status) < 5 else None
        for name in ("path", "query", "username", "user_agent", "title"):
            if isinstance(value := e.get(name), str) and CONTROL.search(value):
                new[name] = CONTROL.sub(" ", value)
        if isinstance(kind := e.get("kind"), str) and not re.fullmatch(r"[a-z_]{1,40}", kind):
            new["kind"] = re.sub(r"[^a-z]+", "_", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", kind).lower()).strip("_")[:40]
        return {**e, **new} if new else e

    def _noise(self, e: dict[str, Any], now: float) -> bool:
        if not (e.get("app") and e.get("kind") == "request" and e.get("method") in ("GET", "HEAD") and e.get("status") in (200, 304)
                and not e.get("query") and FURNITURE.search(str(e.get("path", "")))):
            return False
        if len(self.furniture) > 5000:
            self.furniture.clear()
        seen = self.furniture[str(e["app"]), str(e.get("client_address", ""))]
        seen.append(now)
        while seen[0] < now - 60:
            seen.popleft()
        return len(seen) <= NOISE_PER_MINUTE

    def prepare(self, raw: list[Any]) -> list[Any]:
        """Called by the store before it checks and keeps a delivery. Never raises: an event it cannot read is left for the store to refuse."""
        now, out = time.time(), []
        for e in raw:
            count = self.pending[source(e), int(now // 3600)]
            count["received"] += 1
            if not isinstance(e, dict):
                out.append(e)
                continue
            try:
                made, steps = self.event(e, now)
            except Exception:  # noqa: BLE001
                made, steps = e, []
            count.update(steps)
            if made is None:
                count["noise"] += 1
                count["bytes"] += len(json.dumps(e, default=str))
            else:
                out.append(made)
        return out

    def translated(self, tool: str, names: int, times: int, repeated: int) -> None:
        """What an adapter (connectors.py) did to a tool's alerts before they came here: renamed, time converted, left out because sent twice at once."""
        count = self.pending[f"tool: {tool[:40]}", int(time.time() // 3600)]
        count.update({"received": repeated, "names": names, "time": times, "repeated": repeated})

    def stored(self, db: Any, events: list[dict[str, Any]], kept: list[bool], refused: list[Any]) -> None:
        """Called by the store inside its own transaction: what it kept, had already, and refused."""
        hour = int(time.time() // 3600)
        for e, new in zip(events, kept):
            count = self.pending[e["source"], hour]
            count["kept" if new else "repeated"] += 1
            count["bytes"] += len(e["data"])
        for e in refused:
            self.pending[source(e), hour]["invalid"] += 1
        todo, self.pending = self.pending, defaultdict(Counter)
        db.executemany("INSERT INTO intake VALUES (?, ?, ?, ?) ON CONFLICT (source, hour, stage) DO UPDATE SET n = n + excluded.n",
                       [(s, h, stage, n) for (s, h), count in todo.items() for stage, n in count.items() if n])

    # --- For people ---

    def overview(self, hours: int = 24) -> dict[str, Any]:
        found: dict[str, Counter] = defaultdict(Counter)
        for r in state.rows(self.store, "SELECT source, stage, SUM(n) AS n FROM intake WHERE hour > ? GROUP BY source, stage", int(time.time() // 3600) - hours):
            found[r["source"]][r["stage"]] = r["n"]
        with self.store.lock:  # counted, and not stored before the next event comes
            for (name, _), count in list(self.pending.items()):
                found[name].update(count)
        sources = []
        for name, c in found.items():
            whole = max(1, c["received"])
            good = 1 - (c["invalid"] + 0.5 * c["time"] + 0.25 * c["values"]) / whole  # refused counts in full, a repair in part
            sources.append({"source": name, **{s: c[s] for s in STAGES}, "bytes": c["bytes"], "quality": round(100 * max(0.0, min(1.0, good)))})
        total = {s: sum(x[s] for x in sources) for s in (*STAGES, "bytes")}
        return {"hours": hours, "sources": sorted(sources, key=lambda s: -s["received"]), "total": total}

    def profile(self, name: str) -> dict[str, Any]:
        """A first look at one source's latest data: which fields are filled, what is in them, and what stands out."""
        kind, _, value = name.partition(": ")
        if value:
            sql, arg = "data LIKE ? ESCAPE '\\'", '%"' + ("app" if kind == "application" else "tool") + '": ' + json.dumps(value).replace("%", "\\%").replace("_", "\\_") + "%"
        else:
            sql, arg = "component = ?", name
        rows = state.rows(self.store, f"SELECT time, received, kind, data FROM events WHERE {sql} AND kind != 'heartbeat' ORDER BY id DESC LIMIT ?", arg, PROFILE)
        if not rows:
            return {"source": name, "events": 0, "fields": [], "notes": ["Nothing from this source is stored yet."]}
        data = [json.loads(r["data"]) for r in rows]
        fields = []
        for field in sorted({k for d in data for k in d} - {"time", "component", "kind"}):
            values = [d[field] for d in data if d.get(field) not in (None, "")]
            top = Counter(str(v)[:60] for v in values)
            fields.append({"field": field[:40], "filled": round(100 * len(values) / len(data)), "different": len(top), "top": [[v, n] for v, n in top.most_common(3)],
                           **({"least": min(values), "most": max(values)} if values and all(type(v) in (int, float) for v in values) else {})})
        times = sorted(state.seconds(r["time"]) for r in rows)
        late = sorted(r["received"] - state.seconds(r["time"]) for r in rows)
        hosts = Counter(d.get("client_address") for d in data if d.get("client_address"))
        notes = []
        if hosts and hosts.most_common(1)[0][1] > 0.5 * len(data) and len(hosts) > 2:
            notes.append(f"One address sent {round(100 * hosts.most_common(1)[0][1] / len(data))}% of these events.")
        if late[len(late) // 2] > 600:
            notes.append(f"Half of the events arrived more than {round(late[len(late) // 2] / 60)} minutes after they happened.")
        statuses = Counter(d["status"] // 100 for d in data if isinstance(d.get("status"), int))
        if sum(statuses.values()) >= 20 and (bad := (statuses[4] + statuses[5]) / sum(statuses.values())) > 0.3:
            notes.append(f"{round(100 * bad)}% of the answers were refusals or errors.")
        empty = [f["field"] for f in fields if f["filled"] < 50]
        if empty:
            notes.append(f"Filled in less than half of the events: {', '.join(empty[:8])}.")
        return {"source": name, "events": len(rows), "from": state.stamp(times[0]), "to": state.stamp(times[-1]), "kinds": Counter(r["kind"] for r in rows).most_common(12),
                "fields": fields, "delay_s": round(late[len(late) // 2], 1), "notes": notes}
