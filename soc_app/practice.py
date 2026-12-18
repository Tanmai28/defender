"""Practice data on a person's click: the 20 practice customers (infra/traffic.py) and the practice attackers (infra/intruders.py).

The SOC starts without them, so that what the page shows is only what really arrives. A person presses "Start practice data" on the
Data Pipeline page to start them, and "Stop" to end them. Each runs as its own process, tied to the SOC's: when the SOC stops, they stop.
Never with --real-only: that start keeps its data apart for real applications. The SOC still finds the practice attackers the way it finds
anyone (it never reads their own record, in runs/infra/practice/).
"""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

PARTS = ("traffic", "intruders")  # the customers, then the attackers


class Practice:
    def __init__(self, root: Path, state: Path, allowed: bool, on_start: Callable[[], None] | None = None,
                 popen: Callable[..., Any] = subprocess.Popen, parts: tuple[str, ...] = PARTS) -> None:
        self.root, self.state, self.allowed, self.on_start, self.popen, self.parts = root, state, allowed, on_start, popen, parts
        self.running: dict[str, Any] = {}
        self.since = 0.0
        self.lock = threading.Lock()
        self._started_once = False

    def status(self) -> dict[str, Any]:
        with self.lock:
            alive = {n: p for n, p in self.running.items() if p.poll() is None}
            return {"available": self.allowed, "running": bool(alive), "since": self.since if alive else 0.0, "parts": sorted(alive)}

    def start(self) -> dict[str, Any]:
        if not self.allowed:
            raise ValueError("Practice data is not for this start: with --real-only, or without the infrastructure, only real data comes in.")
        with self.lock:
            for name in self.parts:
                if name in self.running and self.running[name].poll() is None:
                    continue
                self.running[name] = self.popen([sys.executable, "-m", f"infra.{name}", "--state", str(self.state), "--with-parent"],
                                                cwd=self.root, stdin=subprocess.PIPE)
            self.since = self.since or time.time()
            first, self._started_once = not self._started_once, True
        if first and self.on_start:
            self.on_start()  # the practice rounds, scored by themselves outside the SOC; once
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self.lock:
            for process in self.running.values():
                if process.poll() is None:
                    process.terminate()
            for process in self.running.values():
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
            self.running, self.since = {}, 0.0
        return self.status()
