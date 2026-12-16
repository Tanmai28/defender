"""Wazuh, the open-source SIEM, as a source of signals.

A Wazuh manager writes every alert it raises to one file, `alerts.json`, one JSON object per line. This adapter follows that file
and stores each alert as an event of the component `wazuh`, so the SOC's rules, verdicts and campaigns use the SIEM as one more
sensor, independent of the SOC's own rules. `infra/wazuh/` holds the manager's configuration: it reads the infrastructure's logs
and raises alerts on them with its own rules.

Nothing is made up when Wazuh is not there: the adapter reports that the file does not exist, and the Observability page shows
that. An alert's text is untrusted, like every other event: it is stored and shown as data, never used as an instruction.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import state
from .telemetry import Store

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FILE = ROOT / "runs" / "wazuh" / "logs" / "alerts" / "alerts.json"  # where infra/wazuh/docker-compose.yml puts the manager's logs
MIN_LEVEL = 5       # Wazuh's levels run from 0 to 15; below this an alert is routine (a sign-in that worked, a service that started)
MAX_LINE = 200_000  # bytes of one alert line; a longer one is skipped
MAX_BATCH = 2_000   # alerts taken in one round
# Wazuh's own reading of its levels in its dashboard: low up to 6, medium 7 to 11, high 12 to 14, critical 15.
SEVERITY = ((15, "critical"), (12, "high"), (7, "medium"), (0, "low"))
# ATT&CK tactics, as Wazuh names them, in the stages this SOC follows an attack through.
STAGE = {"reconnaissance": "reconnaissance", "discovery": "reconnaissance", "resource development": "reconnaissance",
         "credential access": "credential_access", "initial access": "initial_access",
         "execution": "persistence", "persistence": "persistence", "privilege escalation": "persistence",
         "lateral movement": "lateral_movement", "collection": "collection", "exfiltration": "collection",
         "command and control": "collection", "impact": "collection", "defense evasion": "defense_evasion"}


def file_from_environment() -> Path:
    value = os.environ.get("WAZUH_ALERTS_FILE", "").strip()
    return Path(value) if value else DEFAULT_FILE


def when(text: Any) -> str | None:
    """Wazuh's timestamp (2026-12-16T10:15:02.123+0000) as the ISO time the store keeps, or None."""
    if not isinstance(text, str):
        return None
    for form in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, form).astimezone(timezone.utc).isoformat(timespec="milliseconds")
        except ValueError:
            continue
    return None


def convert(alert: Any) -> dict[str, Any] | None:
    """One Wazuh alert as an event for the store, or None if it is not an alert worth keeping."""
    if not isinstance(alert, dict) or not isinstance(alert.get("rule"), dict):
        return None
    rule, moment, ident = alert["rule"], when(alert.get("timestamp")), alert.get("id")
    level = rule.get("level")
    if moment is None or not isinstance(ident, str) or not ident or not isinstance(level, int) or isinstance(level, bool) or level < MIN_LEVEL:
        return None
    data = alert["data"] if isinstance(alert.get("data"), dict) else {}
    text = lambda value, limit: value[:limit] if isinstance(value, str) else ""  # noqa: E731
    mitre = rule["mitre"] if isinstance(rule.get("mitre"), dict) else {}
    tactics = [t.lower() for t in mitre.get("tactic", []) if isinstance(t, str)]
    groups = [text(g, 40) for g in rule.get("groups", []) if isinstance(g, str)][:10]
    # The rules written for this infrastructure name the stage themselves (group stage_...); Wazuh's own rules name a tactic.
    named = [g[6:] for g in groups if g.startswith("stage_") and g[6:] in STAGE.values()]
    agent = alert["agent"] if isinstance(alert.get("agent"), dict) else {}
    address = text(data.get("client_address"), 45) or text(data.get("srcip"), 45)
    status = data.get("status")
    return {
        "uid": f"wazuh-{ident[:80]}", "time": moment, "component": "wazuh", "kind": "siem_alert",
        "client_address": address, "client_id": text(data.get("client_id"), 32), "username": text(data.get("username"), 64) or text(data.get("dstuser"), 64),
        "path": text(data.get("path"), 300), "status": int(status) if isinstance(status, (int, str)) and str(status).isdecimal() else None,
        "rule_id": str(rule.get("id", ""))[:20], "level": level, "severity": next(name for least, name in SEVERITY if level >= least),
        "description": text(rule.get("description"), 300), "groups": groups,
        "mitre": [text(t, 12) for t in mitre.get("id", []) if isinstance(t, str)][:6],
        "stage": named[0] if named else next((STAGE[t] for t in tactics if t in STAGE), ""),
        "agent": text(agent.get("name"), 80), "location": text(alert.get("location"), 200),
        # What the alert is about, when it came from one of the infrastructure's own log lines.
        "about_component": text(data.get("component"), 40), "about_kind": text(data.get("kind"), 40),
        "subject": address or text(agent.get("name"), 80) or "unknown",
    }


class Wazuh:
    """Follows the manager's alert file. It keeps its place in the file, so a restart neither repeats nor loses an alert."""

    def __init__(self, store: Store, file: Path | None = None, every: float = 2.0):
        self.store, self.file, self.every = store, file or file_from_environment(), every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        state.prepare(store)
        self.place: dict[str, Any] = state.get(store, "wazuh_place", {"offset": 0, "alerts": 0, "skipped": 0, "last": None, "first_line": ""})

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
            except Exception:  # noqa: BLE001  the next round reads from the same place
                self.errors += 1
            self.stopped.wait(self.every)

    def step(self) -> int:
        """Take the alerts written since the last round. Returns how many lines were read."""
        try:
            size = self.file.stat().st_size
        except OSError:
            return 0  # no Wazuh, or not yet: nothing is stored and the overview says so
        with self.file.open("rb") as file:
            first = file.readline(200).decode("utf-8", "replace")
            # Wazuh starts a new file every day and keeps the old one elsewhere: begin again at the top.
            if size < self.place["offset"] or (self.place["offset"] and first != self.place["first_line"]):
                self.place["offset"] = 0
            file.seek(self.place["offset"])
            events, read, skipped = [], 0, 0
            while read < MAX_BATCH:
                line = file.readline(MAX_LINE + 1)
                if not line.endswith(b"\n"):
                    if len(line) > MAX_LINE:  # far too long for an alert: step over the rest of it
                        while line and not line.endswith(b"\n"):
                            line = file.readline(MAX_LINE)
                        read, skipped = read + 1, skipped + 1
                        continue
                    break  # the end, or a line the manager is still writing
                read += 1
                try:
                    event = convert(json.loads(line))
                except ValueError:
                    event = None
                if event is None:
                    skipped += 1
                else:
                    events.append(event)
            offset = file.tell() if read else self.place["offset"]
            if read and not line.endswith(b"\n"):
                offset -= len(line)  # the unfinished line is read again next time
        if not read:
            return 0
        stored = self.store.add(events) if events else {"accepted": 0, "rejected": 0}
        self.place = {"offset": offset, "alerts": self.place["alerts"] + stored["accepted"], "skipped": self.place["skipped"] + skipped + stored["rejected"],
                      "last": events[-1]["time"] if events else self.place["last"], "first_line": first}
        state.put(self.store, "wazuh_place", self.place)
        return read

    def overview(self) -> dict[str, Any]:
        try:
            found = self.file.stat()
            exists, size, changed = True, found.st_size, found.st_mtime
        except OSError:
            exists, size, changed = False, 0, None
        with self.store.lock:
            levels = [dict(r) for r in self.store.db.execute(
                """SELECT json_extract(data, '$.severity') AS severity, COUNT(*) AS count FROM events WHERE component = 'wazuh' AND kind = 'siem_alert'
                   GROUP BY 1""")]
            rules = [dict(r) for r in self.store.db.execute(
                """SELECT json_extract(data, '$.rule_id') AS rule, json_extract(data, '$.description') AS description,
                          MAX(json_extract(data, '$.level')) AS level, COUNT(*) AS count, MAX(time) AS last
                   FROM events WHERE component = 'wazuh' AND kind = 'siem_alert' GROUP BY 1 ORDER BY count DESC LIMIT 15""")]
        state_ = ("not connected" if not exists else "connected" if self.place["offset"] or size == 0 else "reading")
        return {"file": str(self.file), "exists": exists, "state": state_, "size": size, "read_up_to": self.place["offset"],
                "file_changed_s": round(time.time() - changed) if changed else None, "alerts": self.place["alerts"], "skipped": self.place["skipped"],
                "last": self.place["last"], "min_level": MIN_LEVEL, "by_severity": {r["severity"]: r["count"] for r in levels}, "rules": rules,
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
