"""The permanent record of every attack: what it was, how it was noticed, what was done and who approved it.

Each incident is saved in runs/incidents/ twice: as JSON for the application, and as a Markdown report for people.
A record is saved from the first moment and updated as the attack goes on, so it survives if the session is stopped.
"""

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

ID = re.compile(r"INC-\d{8}-\d{6}(-\d+)?")


def clock(at: float | None) -> str:
    return time.strftime("%H:%M:%S", time.localtime(at)) if at else ""


def _replace(part: Path, file: Path) -> None:
    """Windows refuses while another program, such as a virus scanner, has the file open. That passes quickly."""
    for wait in (0.02, 0.05, 0.1, 0.2, 0.4, None):
        try:
            return os.replace(part, file)
        except PermissionError:
            if wait is None:
                raise
            time.sleep(wait)


class Records:
    def __init__(self, folder: Path):
        self.folder, self._lock = folder, threading.Lock()

    def new_id(self) -> str:
        """Claims the name at once, so that two incidents can never share a file."""
        with self._lock:
            self.folder.mkdir(parents=True, exist_ok=True)
            base = time.strftime("INC-%Y%m%d-%H%M%S")
            id, number = base, 1
            while True:
                try:
                    (self.folder / f"{id}.json").touch(exist_ok=False)
                    return id
                except FileExistsError:
                    number += 1
                    id = f"{base}-{number}"

    def save(self, record: dict[str, Any]) -> None:
        with self._lock:
            for suffix, text in ((".json", json.dumps(record, indent=1)), (".md", report(record))):
                part = self.folder / f"{record['id']}{suffix}.part"
                part.write_text(text, encoding="utf-8")
                _replace(part, self.folder / f"{record['id']}{suffix}")  # never leaves half a record

    def get(self, id: str) -> dict[str, Any] | None:
        if not ID.fullmatch(id):
            return None
        try:
            with self._lock:  # an open file cannot be replaced on Windows
                text = (self.folder / f"{id}.json").read_text(encoding="utf-8")
            return json.loads(text)
        except (OSError, ValueError):
            return None

    def all(self) -> list[dict[str, Any]]:
        names = sorted((p.stem for p in self.folder.glob("INC-*.json")), reverse=True)[:200]
        found = [r for n in names if (r := self.get(n))]
        return [{"id": r["id"], "source": r["source"], "status": r["status"], "opened": r["opened"], "attacks": [s["attack"] for s in r["story"]],
                 "figures": r["figures"]} for r in found]


class Incident:
    """One attack in a run: everything the run reported from `start` on."""

    def __init__(self, run: Any, records: Records, source: str, start: int):
        self.run, self.records, self.source, self.start = run, records, source, start
        self.id, self.opened = records.new_id(), time.time()
        self.status, self.figures, self.end, self.closed = "In progress", {}, None, None
        self._lock, self.warned = threading.Lock(), False

    def save(self, status: str = "", **figures: Any) -> None:
        with self._lock:
            self.figures |= {k.replace("_", " ").capitalize(): str(v) for k, v in figures.items()}
            if status:
                self.status = status
                self.closed = time.time() if status != "In progress" else None
            try:
                self.records.save(self.content())
            except OSError:  # the defense matters more than its record
                if not self.warned:
                    self.warned = True
                    self.run.events.append({"type": "note", "text": "The incident record could not be saved just now. The defense continues."})

    def finish(self) -> None:
        """Nothing after this moment belongs to this incident."""
        self.end = len(self.run.events)

    def content(self) -> dict[str, Any]:
        everything = self.run.events[:self.end]
        mine = everything[self.start:]
        story = {e["id"]: {k: e[k] for k in ("id", "attack", "code", "what", "noticed", "did", "result", "tone")} for e in mine if e["type"] == "explain"}
        answers = {e["id"]: e for e in everything if e["type"] == "answer"}
        timeline = []
        for e in mine:
            if e["type"] == "step":
                timeline.append({"time": clock(e.get("at")), "who": f"{e['agent']}, {e['sub_agent']}", "text": e["text"], "ai": e.get("ai", "")})
            elif e["type"] == "created":
                timeline.append({"time": clock(e.get("at")), "who": "Factory", "text": f"{e['agent']} joined the team.", "ai": ""})
        return {
            "id": self.id, "source": self.source, "status": self.status, "live_ai": self.run.live,
            "opened": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.opened)), "closed": clock(self.closed),
            "figures": dict(self.figures), "story": list(story.values()), "timeline": timeline,
            "decisions": [{"time": clock(answers[e["id"]].get("at")), "question": e["title"], "answer": "Approved" if answers[e["id"]]["yes"] else "Denied"}
                          for e in everything if e["type"] == "approval" and e["id"] in answers],
            "created": [{"agent": e["agent"], "mission": e["mission"], "sub_agents": e["sub_agents"]} for e in mine if e["type"] == "created"],
            "alerts": [{"time": clock(e.get("at")), "title": e["title"], "severity": e["severity"]} for e in mine if e["type"] == "notify"],
            "file": f"runs/incidents/{self.id}.md"}


def report(r: dict[str, Any]) -> str:
    cell = lambda text: str(text).replace("|", "/").replace("\n", " ")  # noqa: E731
    table = lambda head, rows: ["| " + " | ".join(head) + " |", "|" + "---|" * len(head), *("| " + " | ".join(map(cell, row)) + " |" for row in rows), ""]  # noqa: E731
    lines = [f"# Incident {r['id']}", "", f"{r['source']}. Status: {r['status']}. Opened {r['opened']}" + (f", closed {r['closed']}." if r["closed"] else "."),
             "", "Demonstration record: the attack activity is synthetic and the systems are simulated.", "", *table(["Figure", "Value"], r["figures"].items()),
             "## What happened", ""]
    for s in r["story"]:
        lines += [f"### {s['attack']}" + (f" (MITRE ATT&CK {s['code']})" if s["code"] else ""), "", f"- What it is: {s['what']}", f"- How it was noticed: {s['noticed']}",
                  f"- What was done: {s['did']}", f"- Result: {s['result']}", ""]
    lines += ["## Decisions by people", "", *table(["Time", "Question", "Answer"], [d.values() for d in r["decisions"]])]
    if r["created"]:
        lines += ["## Agents created during the attack", "", *(f"- **{c['agent']}**: {c['mission']} Sub-agents: {', '.join(c['sub_agents'])}." for c in r["created"]), ""]
    lines += ["## Alerts sent", "", *table(["Time", "Alert", "Severity"], [a.values() for a in r["alerts"]]),
              "## Full timeline", "", *table(["Time", "Who", "What", "AI model"], [t.values() for t in r["timeline"]])]
    return "\n".join(lines)
