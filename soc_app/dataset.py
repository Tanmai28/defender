"""The dataset: the events the infrastructure's sensors really sent, each with the label the SOC's own work gives it.

Nothing is generated here. An event's label comes from the alerts whose evidence names it and the Verifier's verdict on them,
from the campaign its sender belongs to, and, where a round was scored, from the attacker's own log of what it did. So the same
file serves to train a detector, to measure false alarms, and to compare the SOC's labels with the ground truth.

Event content is untrusted: paths, names and programs are what the sender chose. A dataset is data, never instructions.
"""

import bisect
import csv
import json
import re
import time
from pathlib import Path
from typing import Any

from . import state
from .response import Refused
from .telemetry import Store

MAX_EVENTS = 500_000
NEAR = 5            # seconds between an attacker's logged action and an event from the same address for them to be one thing
AROUND = 120        # seconds before and after a campaign in which its addresses' other events count as the attacker's
KEEP = 20           # dataset files kept; older ones are removed
NAME = re.compile(r"dataset-\d{8}-\d{6}\.(jsonl|csv)")
LABELS = {
    "attack": "Evidence of an alert the Verifier rated real.",
    "attacker_activity": "No rule fired on it, but it came from an address or client in a campaign rated real, while that campaign ran.",
    "false_alarm": "Evidence of an alert the Verifier, the application's owner or an analyst rated a false alarm.",
    "unsure": "Evidence of an alert nobody could settle.",
    "normal": "Everything else: customers and the systems themselves.",
}
FIELDS = ("id", "time", "source", "kind", "client_address", "client_id", "username", "path", "status", "label", "alerts", "rules", "techniques",
          "stages", "verdicts", "campaign", "round", "truth_action", "truth_stage", "truth_technique", "truth_result")
ORDER = ("unsure", "false_alarm")  # an event in several alerts, none of them real, takes the first of these that applies


class Dataset:
    def __init__(self, store: Store, folder: Path):
        self.store, self.folder = store, folder
        state.prepare(store)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS datasets (
                number INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created TEXT NOT NULL, format TEXT NOT NULL, minutes INTEGER NOT NULL,
                events INTEGER NOT NULL, labels TEXT NOT NULL, sources TEXT NOT NULL, first_time TEXT, last_time TEXT, bytes INTEGER NOT NULL,
                truth_events INTEGER NOT NULL DEFAULT 0)""")

    # --- What the labels are worked out from ---

    def _alerts(self) -> dict[int, list[dict[str, Any]]]:
        """For each event id, the alerts that keep it as evidence."""
        by_event: dict[int, list[dict[str, Any]]] = {}
        for a in state.rows(self.store, """SELECT a.id, a.rule, a.technique, a.stage, a.campaign, a.evidence, COALESCE(v.verdict, 'unsure') AS verdict
                                           FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id ORDER BY a.number"""):
            for event in json.loads(a["evidence"]):
                by_event.setdefault(event, []).append(a)
        return by_event

    def _campaigns(self) -> dict[str, list[tuple[float, float, str]]]:
        """For each address or client id of a campaign rated real: when that campaign ran."""
        real = {r["campaign"] for r in state.rows(self.store, """SELECT DISTINCT a.campaign FROM alerts a JOIN verdicts v ON v.alert = a.id
                                                                 WHERE v.verdict = 'real' AND a.campaign IS NOT NULL""")}
        spans: dict[str, list[tuple[float, float, str]]] = {}
        for c in state.rows(self.store, "SELECT id, first_time, last_time, subjects FROM campaigns WHERE status != 'joined'"):
            if c["id"] not in real or not c["first_time"]:
                continue
            span = (state.seconds(c["first_time"]) - AROUND, state.seconds(c["last_time"] or c["first_time"]) + AROUND, c["id"])
            for subject in json.loads(c["subjects"]):
                kind, _, value = subject.partition(":")
                if kind in ("address", "client") and value:
                    spans.setdefault(subject if kind == "client" else value, []).append(span)
        return spans

    def _truth(self) -> list[dict[str, Any]]:
        """Scored rounds with the attacker's own log: its actions by source address, in order of time."""
        rounds = []
        for r in state.rows(self.store, "SELECT id, started_at, ended_at, truth FROM rounds WHERE truth IS NOT NULL AND ended_at IS NOT NULL"):
            by_source: dict[str, list[tuple[float, dict[str, Any]]]] = {}
            for action in json.loads(r["truth"]):
                by_source.setdefault(action["source"], []).append((action["time"], action))
            for actions in by_source.values():
                actions.sort(key=lambda x: x[0])
            rounds.append({"id": r["id"], "from": r["started_at"], "to": r["ended_at"], "by_source": by_source})
        return rounds

    @staticmethod
    def _nearest(actions: list[tuple[float, dict[str, Any]]], moment: float) -> dict[str, Any] | None:
        at = bisect.bisect_left(actions, moment, key=lambda x: x[0])
        near = [a for a in actions[max(0, at - 1):at + 1] if abs(a[0] - moment) <= NEAR]
        return min(near, key=lambda a: abs(a[0] - moment))[1] if near else None

    def _has(self, table: str) -> bool:
        with self.store.lock:
            return bool(self.store.db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone())

    # --- Building a file ---

    def rows(self, minutes: int = 0):
        """Every event of the window with its labels, oldest first. A generator: the store is read in pieces."""
        if not (self._has("alerts") and self._has("verdicts")):
            raise Refused("Detection and the Verifier have not run on this database yet, so there are no labels.")
        by_event, spans = self._alerts(), self._campaigns()
        rounds = self._truth() if self._has("rounds") else []
        since, last, sent = (time.time() - 60 * minutes if minutes else 0), 0, 0
        while sent < MAX_EVENTS:
            found = state.rows(self.store, """SELECT id, time, component, kind, client_address, client_id, username, path, status, data FROM events
                                              WHERE id > ? AND received >= ? AND kind != 'heartbeat' ORDER BY id LIMIT 5000""", last, since)
            if not found:
                return
            for e in found:
                last, sent = e["id"], sent + 1
                try:
                    moment = state.seconds(e["time"])
                except (TypeError, ValueError):
                    continue
                alerts = by_event.get(e["id"], [])
                verdicts = {a["verdict"] for a in alerts}
                campaign = next((a["campaign"] for a in alerts if a["campaign"]), "")
                if "real" in verdicts:
                    label = "attack"
                else:  # not evidence of a real alert itself: was its sender in a real campaign at that moment?
                    senders = (e["client_address"] or "", f"client:{e['client_id']}" if e["client_id"] else "")
                    hit = next((c for name in senders for start, end, c in spans.get(name, []) if start <= moment <= end), None)
                    if hit:
                        label, campaign = "attacker_activity", campaign or hit
                    else:
                        label = next((v for v in ORDER if v in verdicts), "normal")
                row = {"id": e["id"], "time": e["time"], "source": e["component"], "kind": e["kind"], "client_address": e["client_address"] or "",
                       "client_id": e["client_id"] or "", "username": e["username"] or "", "path": e["path"] or "", "status": e["status"],
                       "label": label, "alerts": [a["id"] for a in alerts], "rules": sorted({a["rule"] for a in alerts}),
                       "techniques": sorted({a["technique"] for a in alerts if a["technique"]}),
                       "stages": sorted({a["stage"] for a in alerts if a["stage"]}), "verdicts": sorted(verdicts), "campaign": campaign,
                       "round": "", "truth_action": "", "truth_stage": "", "truth_technique": "", "truth_result": ""}
                for r in rounds:
                    if r["from"] <= moment <= r["to"]:
                        row["round"] = r["id"]
                        action = self._nearest(r["by_source"].get(e["client_address"] or "", []), moment)
                        if action:
                            row.update(truth_action=action["action"], truth_stage=action["stage"], truth_technique=action["technique"],
                                       truth_result=action["result"])
                        break
                try:
                    row["raw"] = json.loads(e["data"])
                except ValueError:
                    row["raw"] = {}
                yield row

    def build(self, minutes: int = 0, kind: str = "jsonl") -> dict[str, Any]:
        """Write the dataset of the last `minutes` (0: everything stored) to a file in the SOC's own folder."""
        if kind not in ("jsonl", "csv"):
            raise Refused("The format is jsonl or csv.")
        self.folder.mkdir(parents=True, exist_ok=True)
        name = f"dataset-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.{kind}"
        file = self.folder / name
        if file.exists():
            raise Refused("A dataset was written this very second. Try again.")
        labels, sources, count, truth, first, last = dict.fromkeys(LABELS, 0), {}, 0, 0, "", ""
        try:
            with file.open("w", encoding="utf-8", newline="") as out:
                table = csv.writer(out) if kind == "csv" else None
                if table:
                    table.writerow(FIELDS)
                for row in self.rows(minutes):
                    count += 1
                    labels[row["label"]] += 1
                    sources[row["source"]] = sources.get(row["source"], 0) + 1
                    truth += bool(row["truth_action"])
                    first, last = first or row["time"], row["time"]
                    if table:
                        table.writerow([";".join(v) if isinstance(v := row[f], list) else "" if v is None else safe(v) for f in FIELDS])
                    else:
                        out.write(json.dumps(row, separators=(",", ":")) + "\n")
        except Exception:
            file.unlink(missing_ok=True)
            raise
        if not count:
            file.unlink(missing_ok=True)
            raise Refused("No events are stored for that time, so there is nothing to write.")
        size = file.stat().st_size
        with self.store.lock, self.store.db:
            self.store.db.execute("""INSERT INTO datasets (name, created, format, minutes, events, labels, sources, first_time, last_time, bytes,
                                     truth_events) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                  (name, state.stamp(), kind, minutes, count, json.dumps(labels), json.dumps(sources), first, last, size, truth))
            old = [r["name"] for r in self.store.db.execute("SELECT name FROM datasets ORDER BY number DESC LIMIT -1 OFFSET ?", (KEEP,))]
            for gone in old:
                self.store.db.execute("DELETE FROM datasets WHERE name = ?", (gone,))
        for gone in old:
            (self.folder / gone).unlink(missing_ok=True)
        return {"name": name, "events": count, "labels": labels, "sources": sources, "bytes": size, "truth_events": truth,
                "first_time": first, "last_time": last, "complete": count < MAX_EVENTS}

    def file(self, name: str) -> Path:
        if not NAME.fullmatch(name) or not (self.folder / name).is_file():
            raise Refused("There is no such dataset file.")
        return self.folder / name

    def overview(self) -> dict[str, Any]:
        files = state.rows(self.store, "SELECT * FROM datasets ORDER BY number DESC LIMIT ?", KEEP)
        for f in files:
            f["labels"], f["sources"] = json.loads(f["labels"]), json.loads(f["sources"])
            f["exists"] = (self.folder / f["name"]).is_file()
        with self.store.lock:
            stored = self.store.db.execute("SELECT COUNT(*) FROM events WHERE kind != 'heartbeat'").fetchone()[0]
        return {"files": files, "labels": LABELS, "fields": list(FIELDS), "stored_events": stored, "most": MAX_EVENTS,
                "folder": str(self.folder)}


def safe(value: Any) -> Any:
    """A cell for a CSV file. Text that a spreadsheet would run as a formula is kept as text."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value
