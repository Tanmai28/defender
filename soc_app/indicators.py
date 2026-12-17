"""The indicator feed: marks known to belong to attack tools, matched against every event as it arrives.

Behaviour comes first in this SOC: its detections look at what a client does, not at what it calls itself. A list of known marks
is the cheap second line, and the one an AI-driven framework gives away for free while its builds are unchanged (ARTEX: static
fingerprints). A mark comes from one of three places, and the feed says which:

- a person adds it on the Settings page, or imports a STIX 2.1 bundle;
- a connected tool supplies it (soc_app/connect.py: a threat-intelligence platform, an EDR, a SIEM);
- this SOC learns it: the gateway's id of a client that took part in a campaign the Verifier rated real, unless a customer uses
  the same id. That client is then recognized at its first request from any new address.

A match is an alert, DET-119, judged by the Verifier like any other: a list can be old or wrong, so a match alone blocks nobody.
A mark of a kind that can be broad (a program's name, a path) is set aside by itself once it matches BROAD established customers.
Marks expire. What a mark says is data from outside: it is stored and shown as text and never given to an AI as an instruction.
"""

import ipaddress
import json
import re
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from . import audit, state
from .detection import INDICATOR_RULE
from .telemetry import Store

FEED_EVERY = 1.0        # seconds between rounds of matching
LEARN_EVERY = 60        # seconds between looking at the campaigns for marks to learn
BATCH = 500             # events matched in one round
MAX_INDICATORS = 5000   # marks kept; the oldest expired or learned ones go first
MAX_BROAD_KINDS = 500   # marks of the kinds compared by text (program, path): each is tried on every event
MAX_LEARNED = 300
DAYS = 30               # how long a mark is kept unless its source says otherwise
BROAD = 3               # established customers a program or path mark may match before it is set aside
KINDS = {"address": "Address", "client": "Client id (the gateway's)", "program": "Program name (part of the user agent)",
         "path": "Path (how it begins)", "hash": "File (SHA-256)", "host": "Destination host (for connections out)"}
CLIENT = re.compile(r"[0-9a-f]{16,32}")
HASH = re.compile(r"[0-9a-f]{64}")
HOST = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
MATCH_TEXT = "{key} carries a mark that is listed as an attack tool's: the {mark_kind} {mark}. Listed by {mark_source}."
PATTERNS = (  # the comparisons of a STIX pattern this feed understands, each to one kind of mark
    ("address", re.compile(r"ipv[46]-addr:value\s*=\s*'([^']{2,64})'")),
    ("host", re.compile(r"domain-name:value\s*=\s*'([^']{4,253})'")),
    ("url", re.compile(r"url:value\s*=\s*'([^']{8,400})'")),
    ("hash", re.compile(r"file:hashes\.'?SHA-?256'?\s*=\s*'([0-9a-fA-F]{64})'")),
    ("program", re.compile(r"request_header\.'?User-Agent'?\s*=\s*'([^']{6,120})'")),
)


class NotAMark(ValueError):
    pass


def tidy(kind: str, value: Any) -> str:
    """The mark as the feed keeps it, or NotAMark saying what is wrong with it."""
    if kind not in KINDS or not isinstance(value, str):
        raise NotAMark(f"A mark is one of: {', '.join(KINDS)}, with its value as text.")
    value = value.strip()
    if kind == "address":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise NotAMark("An address mark is one IPv4 or IPv6 address.") from None
    if kind == "client":
        value = value.lower().removeprefix("client:")
        if not CLIENT.fullmatch(value):
            raise NotAMark("A client mark is the gateway's client id: 16 to 32 hex digits.")
        return value
    if kind == "hash":
        if not HASH.fullmatch(value.lower()):
            raise NotAMark("A file mark is a SHA-256: 64 hex digits.")
        return value.lower()
    if kind == "host":
        value = value.lower().strip(".")
        if not HOST.fullmatch(value):
            raise NotAMark("A host mark is a host name, such as files.example.net.")
        return value
    if not value.isprintable():
        raise NotAMark("A mark is plain text.")
    if kind == "program":
        if not 6 <= len(value) <= 120:
            raise NotAMark("A program mark is 6 to 120 characters of the user agent: shorter ones match too much.")
        return value.lower()
    if not (value.startswith("/") and 4 <= len(value) <= 200):
        raise NotAMark("A path mark begins with / and has 4 to 200 characters.")
    return value


def from_stix(bundle: Any) -> list[dict[str, Any]]:
    """The marks in a STIX 2.1 bundle (or a list of its objects): one for each indicator whose pattern this feed understands."""
    objects = bundle.get("objects") if isinstance(bundle, dict) else bundle
    found = []
    for item in objects if isinstance(objects, list) else []:
        if not isinstance(item, dict) or item.get("type") != "indicator" or item.get("revoked") is True:
            continue
        pattern = item.get("pattern")
        if not isinstance(pattern, str) or item.get("pattern_type", "stix") != "stix":
            continue
        until = item.get("valid_until") if isinstance(item.get("valid_until"), str) else None
        for kind, shape in PATTERNS:
            for value in shape.findall(pattern[:4000])[:20]:
                if kind == "url":
                    kind_, value = "host", urlsplit(value).hostname or ""
                else:
                    kind_ = kind
                try:
                    found.append({"kind": kind_, "value": tidy(kind_, value), "until": until})
                except NotAMark:
                    continue
    return found


class Feed:
    def __init__(self, store: Store, detector: Any = None, verifier: Any = None, behavior: Any = None, every: float = FEED_EVERY):
        self.store, self.detector, self.verifier, self.behavior, self.every = store, detector, verifier, behavior, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.lock = threading.Lock()
        self.marks: dict[str, dict[str, dict[str, Any]]] = {k: {} for k in KINDS}  # kind -> value -> the mark, only those in force
        self.loaded = -1.0
        self.changed = 0.0
        self.broad: dict[int, set[str]] = {}  # mark -> established customers it matched
        self.learned_at = 0.0
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS indicators (
                number INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
                origin TEXT NOT NULL DEFAULT '', added TEXT NOT NULL, until TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
                hits INTEGER NOT NULL DEFAULT 0, last_hit TEXT, UNIQUE (kind, value))""")
            audit.prepare(store.db)
        self.last = state.get(store, "indicators_last_event")
        if self.last is None:  # a new feed begins with what arrives from now on: old events were judged without it
            with store.lock:
                self.last = store.db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]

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
                while self.step() and not self.stopped.is_set():
                    pass
                if time.time() - self.learned_at >= LEARN_EVERY:
                    self.learned_at = time.time()
                    self.learn()
            except Exception:  # noqa: BLE001  the next round reads from the same event
                self.errors += 1
            self.stopped.wait(self.every)

    # --- The list ---

    def add(self, kind: str, value: Any, source: str, note: str = "", days: float = DAYS, until: str | None = None, origin: str = "",
            by: str = "") -> dict[str, Any]:
        """Put one mark on the list, or keep it longer if it is there already. `source` is who listed it, in the SOC's own words."""
        value = tidy(kind, value)
        end = state.stamp(time.time() + 86400 * max(1 / 24, min(float(days), 365)))
        if until:
            try:
                end = state.stamp(min(state.seconds(until), time.time() + 86400 * 365))
            except (TypeError, ValueError):
                pass
        with self.store.lock, self.store.db:
            total, broad = self.store.db.execute("SELECT COUNT(*), COALESCE(SUM(kind IN ('program', 'path')), 0) FROM indicators").fetchone()
            old = self.store.db.execute("SELECT number FROM indicators WHERE kind = ? AND value = ?", (kind, value)).fetchone()
            if old is None:
                if total >= MAX_INDICATORS:
                    self.store.db.execute("DELETE FROM indicators WHERE number IN (SELECT number FROM indicators ORDER BY "
                                          "status = 'active', source LIKE 'this SOC%' DESC, until LIMIT 50)")
                if kind in ("program", "path") and broad >= MAX_BROAD_KINDS:
                    raise NotAMark(f"The feed already holds {MAX_BROAD_KINDS} program and path marks. Remove some first.")
                self.store.db.execute("INSERT INTO indicators (kind, value, source, note, origin, added, until) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                      (kind, value, source[:80], "".join(c for c in note[:200] if c.isprintable()), origin[:20], state.stamp(), end))
            else:
                self.store.db.execute("UPDATE indicators SET until = MAX(until, ?), status = CASE WHEN status = 'expired' THEN 'active' ELSE status END "
                                      "WHERE number = ?", (end, old["number"]))
            if by:
                audit.append(self.store.db, by, "indicator_added", f"{kind}:{value}"[:120], {"source": source[:80]})
        self.changed = time.time()
        return {"kind": kind, "value": value, "new": old is None}

    def add_many(self, marks: list[dict[str, Any]], source: str, by: str = "") -> dict[str, int]:
        """Marks from a bundle or a connected tool. What is not a mark is skipped and counted."""
        added = known = skipped = 0
        for mark in marks[:2000]:
            try:
                done = self.add(str(mark.get("kind", "")), mark.get("value"), source, str(mark.get("note", "")), until=mark.get("until"))
            except NotAMark:
                skipped += 1
                continue
            added, known = added + done["new"], known + (not done["new"])
        skipped += max(0, len(marks) - 2000)
        if by and added:
            with self.store.lock, self.store.db:
                audit.append(self.store.db, by, "indicators_imported", source[:80], {"added": added, "known": known, "skipped": skipped})
        return {"added": added, "known": known, "skipped": skipped}

    def remove(self, number: int, by: str = "person") -> bool:
        with self.store.lock, self.store.db:
            row = self.store.db.execute("SELECT kind, value FROM indicators WHERE number = ?", (number,)).fetchone()
            if row is None:
                return False
            self.store.db.execute("DELETE FROM indicators WHERE number = ?", (number,))
            audit.append(self.store.db, by, "indicator_removed", f"{row['kind']}:{row['value']}"[:120], {})
        self.changed = time.time()
        return True

    def _load(self) -> None:
        """The marks in force, in memory. Read again only when the list changed or a minute passed (marks expire)."""
        if self.loaded >= self.changed and time.time() - self.loaded < 60:
            return
        now = state.stamp()
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE indicators SET status = 'expired' WHERE status = 'active' AND until < ?", (now,))
            rows = [dict(r) for r in self.store.db.execute("SELECT * FROM indicators WHERE status = 'active'")]
        marks: dict[str, dict[str, dict[str, Any]]] = {k: {} for k in KINDS}
        for r in rows:
            marks[r["kind"]][r["value"]] = r
        with self.lock:
            self.marks, self.loaded = marks, time.time()

    def hosts(self) -> dict[str, dict[str, Any]]:
        """The host marks in force, for the egress watch."""
        self._load()
        return self.marks["host"]

    # --- Matching ---

    def step(self) -> int:
        """Match the next events. Returns how many were read."""
        self._load()
        with self.store.lock:
            rows = self.store.db.execute("SELECT id, time, kind, client_address, client_id, path, data FROM events WHERE id > ? ORDER BY id LIMIT ?",
                                         (self.last, BATCH)).fetchall()
        if not rows:
            return 0
        marks = self.marks
        if any(marks[k] for k in ("address", "client", "program", "path", "hash")):
            subjects: dict[str, set[str]] = {}
            for row in rows:
                if row["kind"] != "heartbeat":
                    for mark in self._matches(marks, row):
                        self._hit(mark, row, subjects)
        self.last = rows[-1]["id"]
        state.put(self.store, "indicators_last_event", self.last)
        return len(rows)

    @staticmethod
    def _matches(marks: dict[str, dict[str, dict[str, Any]]], row: Any) -> list[dict[str, Any]]:
        found = [m for m in (marks["address"].get(row["client_address"] or ""), marks["client"].get(row["client_id"] or "")) if m]
        if marks["path"] and row["path"]:
            found += [m for value, m in marks["path"].items() if row["path"].startswith(value)]
        if marks["program"] or marks["hash"]:
            try:
                data = json.loads(row["data"])
            except ValueError:
                data = {}
            agent = str(data.get("user_agent", "")).lower()
            if agent:
                found += [m for value, m in marks["program"].items() if value in agent]
            if m := marks["hash"].get(str(data.get("sha256", "")).lower()):
                found.append(m)
        return found

    def _hit(self, mark: dict[str, Any], row: Any, subjects: dict[str, set[str]]) -> None:
        address = row["client_address"] or ""
        if mark["origin"] and address:  # a mark this SOC learned says nothing new about the addresses it learned it from
            if mark["origin"] not in subjects:
                with self.store.lock:
                    found = self.store.db.execute("SELECT subjects FROM campaigns WHERE id = ?", (mark["origin"],)).fetchone()
                subjects[mark["origin"]] = set(json.loads(found[0])) if found else set()
            if f"address:{address}" in subjects[mark["origin"]]:
                return
        if mark["kind"] in ("program", "path") and address and self.verifier is not None:
            try:
                customer = self.verifier.established(address)
            except Exception:  # noqa: BLE001
                customer = False
            if customer:
                seen = self.broad.setdefault(mark["number"], set())
                seen.add(address)
                if len(seen) >= BROAD:  # it matches the customers: set aside, and nothing more is raised on it
                    with self.store.lock, self.store.db:
                        self.store.db.execute("UPDATE indicators SET status = 'too_broad' WHERE number = ?", (mark["number"],))
                        audit.append(self.store.db, "soc feed", "indicator_set_aside", f"{mark['kind']}:{mark['value']}"[:120],
                                     {"why": f"it matched {BROAD} established customers"})
                    self.changed = time.time()
                return  # a customer carrying a broad mark is no alert
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE indicators SET hits = hits + 1, last_hit = ? WHERE number = ?", (row["time"], mark["number"]))
        if self.detector is None:
            return
        clean = lambda text: str(text).replace("{", "(").replace("}", ")")[:80]  # noqa: E731  shown as data, never as a template
        text = (MATCH_TEXT.replace("{mark_kind}", KINDS[mark["kind"]].split(" (")[0].lower()).replace("{mark}", clean(mark["value"]))
                .replace("{mark_source}", clean(mark["source"])))
        key, value = ("client_address", address) if address else ("component", "feed")
        event = {"component": "soc", "time": row["time"], "client_id": row["client_id"] or "", "path": row["path"] or ""}
        self.detector.raise_in_code(INDICATOR_RULE, key, value, event, [row["id"]], 1, text)

    # --- Learning from this SOC's own campaigns ---

    def learn(self) -> int:
        """The gateway's client ids of campaigns the Verifier rated real become marks, unless a customer uses the same id."""
        if self.behavior is None or not state.rows(self.store, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'verdicts'"):
            return 0
        found = state.rows(self.store, """SELECT DISTINCT c.id, c.subjects FROM campaigns c JOIN alerts a ON a.campaign = c.id
                                          JOIN verdicts v ON v.alert = a.id WHERE v.verdict = 'real' AND c.status != 'joined'
                                          ORDER BY c.number DESC LIMIT 50""")
        if not found:
            return 0
        with self.behavior.lock:
            customers = {i for c in self.behavior.clients.values() if c.users for i in c.ids}
        learned = state.rows(self.store, "SELECT COUNT(*) AS n FROM indicators WHERE source LIKE 'this SOC%'")[0]["n"]
        added = 0
        for campaign in found:
            for subject in json.loads(campaign["subjects"]):
                kind, _, value = subject.partition(":")
                if kind != "client" or value in customers or value in self.marks["client"] or learned + added >= MAX_LEARNED:
                    continue
                try:
                    added += self.add("client", value, f"this SOC ({campaign['id']})", "Took part in a campaign rated real.",
                                      origin=campaign["id"])["new"]
                except NotAMark:
                    continue
        return added

    # --- Reading ---

    def overview(self, size: int = 300) -> dict[str, Any]:
        rows = state.rows(self.store, "SELECT * FROM indicators ORDER BY status != 'active', number DESC LIMIT ?", size)
        counts = state.rows(self.store, "SELECT kind, status, COUNT(*) AS n FROM indicators GROUP BY kind, status")
        sources = state.rows(self.store, "SELECT source, COUNT(*) AS n, COALESCE(SUM(hits), 0) AS hits FROM indicators GROUP BY source ORDER BY n DESC LIMIT 20")
        return {"indicators": rows, "counts": counts, "sources": sources, "kinds": KINDS,
                "in_force": sum(c["n"] for c in counts if c["status"] == "active"),
                "limits": {"most": MAX_INDICATORS, "days": DAYS, "broad_after": BROAD},
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}

    def in_force(self) -> int:
        return state.rows(self.store, "SELECT COUNT(*) AS n FROM indicators WHERE status = 'active'")[0]["n"]
