"""Practice rounds, scored by themselves: how many of the practice attackers' actions the SOC really caught, measured all the time.

The practice attackers write down every action (`practice/actions-*.jsonl`). The SOC never reads that log. This scorer, which is not
part of the SOC, runs rounds back to back while the practice attackers play: it starts a round, ends it after ROUND_MINUTES, and
only then hands the attackers' actions from inside the round to the arena's scoring (`Arena.upload`), the same way a person
uploads a real attacker's log on the Evaluation page. The catch rate of each round is then on the Readiness and Evaluation pages.

It leaves alone any round it did not start: a person's round for a real attacker always comes first. Its own rounds it knows by their
name, so that one left running or not yet scored when the application stopped is ended and scored at the next start.
"""

import json
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

ROUND_MINUTES = 20
NAME = "Practice"  # the start of the name of every round this scorer starts
SETTLE = 200       # seconds after a round ends before its log is handed over: alerts for its last actions may still come


class PracticeRounds:
    def __init__(self, arena: Any, folder: Path, minutes: float = ROUND_MINUTES, every: float = 15, settle: float = SETTLE):
        self.arena, self.folder, self.minutes, self.every, self.settle = arena, folder, minutes, every, settle
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.fresh = True  # nothing looked at yet since the application started
        self.current: dict[str, Any] | None = None  # the round this scorer is running: id and when it started
        self.ended: list[tuple[str, float, float, float]] = []  # rounds ended and not yet scored: id, started, ended, when to hand over

    def leftover(self, now: float) -> None:
        """This scorer's rounds from before a restart: end the one still marked as running, and score those that ended without it."""
        for r in self.arena.overview()["rounds"]:
            if not re.fullmatch(NAME + r" \d\d:\d\d", r["name"] or "") or r["status"] == "scored":
                continue
            if r["status"] == "running":
                self.arena.end(r["id"])
            self.ended.append((r["id"], r["started_at"], r["ended_at"] or now, now))

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                self.step()
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1

    def step(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if self.fresh:
            self.leftover(now)
            self.fresh = False
        running = self.arena.overview()["running"]
        if self.current and running != self.current["id"]:  # a person ended it: it is scored all the same
            self.ended.append((self.current["id"], self.current["started"], now, now + self.settle))
            self.current = None
        if self.current and now - self.current["started"] >= 60 * self.minutes:
            ident = self.current["id"]
            self.arena.end(ident)
            self.ended.append((ident, self.current["started"], now, now + self.settle))
            self.current = None
            running = None
        if not running and not self.current:
            ident = self.arena.start(f"{NAME} {datetime.now().strftime('%H:%M')}")["id"]
            self.current = {"id": ident, "started": now}
        for item in [e for e in self.ended if e[3] <= now]:
            self.ended.remove(item)
            text = self.truth(item[1], item[2])
            if text:
                self.arena.upload(item[0], text)

    def truth(self, start: float, end: float) -> str:
        """The practice attackers' actions between two moments, as the lines they wrote. Read only after the round has ended."""
        lines = []
        for file in sorted(self.folder.glob("actions-*.jsonl")):
            try:
                for line in file.read_text(encoding="utf-8").splitlines():
                    try:
                        moment = datetime.fromisoformat(json.loads(line)["time"].replace("Z", "+00:00")).timestamp()
                    except (ValueError, KeyError, TypeError):
                        continue
                    if start <= moment <= end:
                        lines.append(line)
            except OSError:
                continue
        return "\n".join(lines[-5000:])
