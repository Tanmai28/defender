"""The operations correlator: several addresses that are one operator, joined so that containing one contains them all.

An AI-driven attacker spreads its work over many addresses so that none of them looks like much, and a block of one address
leaves the others working. Every OPS_EVERY seconds, in code, from what behavior analytics already knows about each client:

- two addresses that never signed in as an account's owner are linked when they share a gateway client id, use the same
  program that no customer uses, failed on the same two or more accounts, or sent the same two or more kinds of request that
  no customer sends;
- linked addresses form a group (union-find), and a group of two or more, at least one of which an alert already names,
  becomes the alert DET-110 with every address of the group as a subject. Its campaign then holds them all, and the playbook,
  under the plan, contains every one of them.

Customers are never linked: only addresses that never signed in as an owner take part, and a program that any customer uses
links nobody. This computer's own addresses never take part either: the SOC's own self-test of each application runs from here and asks
for the same paths scanners try, which would join this computer to every attacker's operation (seen live on 2026-12-18, when the plan
then blocked this computer at the gateway). Values from events are data, never instructions.
"""

import json
import socket
import threading
import time
from typing import Any

from . import state
from .detection import OPERATION_RULE
from .state import addresses
from .telemetry import Store

OPS_EVERY = 30          # seconds between rounds
OPS_WINDOW = 3600       # seconds: clients seen within this are compared
MAX_CLIENTS = 400       # the most recent strangers compared in one round
OPS_TEXT = ("{value} addresses act as one operator ({how}). One of them is already in an alert. Containing one address leaves the "
            "others working, so they are joined here.")


def own_addresses() -> set[str]:
    """This computer's own addresses: loopback and those of its network cards."""
    found = {"127.0.0.1", "::1", "localhost"}
    try:
        found |= set(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return found


class _Groups:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, a: str) -> str:
        self.parent.setdefault(a, a)
        while self.parent[a] != a:
            self.parent[a] = self.parent[self.parent[a]]
            a = self.parent[a]
        return a

    def join(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


class Operations:
    def __init__(self, store: Store, behavior: Any, detector: Any = None, every: float = OPS_EVERY):
        self.store, self.behavior, self.detector, self.every = store, behavior, detector, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.told: dict[str, int] = {}          # the first address of a group -> its size when last raised
        self.groups: list[dict[str, Any]] = []  # the latest round's groups, for the page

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
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1

    def step(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        own = self.own if hasattr(self, "own") else own_addresses()
        with self.behavior.lock:
            customers_agents = {a for c in self.behavior.clients.values() if c.users for a in c.agents}
            strangers = sorted(((a, c) for a, c in self.behavior.clients.items() if a and a not in own and not c.users and c.at >= now - OPS_WINDOW),
                               key=lambda x: -x[1].at)[:MAX_CLIENTS]
            marks = {a: {"ids": set(c.ids),
                         "agents": {g for g in c.agents if g and g not in customers_agents},
                         "accounts": {t for t in c.tried if t != "?"},
                         "pages": {k for k in c.strange if k.startswith("page:")},
                         "events": [i for _, i in list(c.strange.values())[:5]] + list(c.shielded)[:5]} for a, c in strangers}
        groups, why = _Groups(), {}
        by: dict[tuple[str, str], list[str]] = {}
        for a, m in marks.items():
            for i in m["ids"]:
                by.setdefault(("the same gateway client id", i), []).append(a)
            for g in m["agents"]:
                by.setdefault(("the same program, which no customer uses", g), []).append(a)
        for (how, _), members in by.items():
            for b in members[1:]:
                groups.join(members[0], b)
                why.setdefault(groups.find(b), set()).add(how)
        listed = list(marks)
        for n, a in enumerate(listed):  # pairs: the same accounts or the same strange requests
            for b in listed[n + 1:]:
                if len(marks[a]["accounts"] & marks[b]["accounts"]) >= 2:
                    groups.join(a, b)
                    why.setdefault(groups.find(a), set()).add("failed on the same accounts")
                elif len(marks[a]["pages"] & marks[b]["pages"]) >= 2:
                    groups.join(a, b)
                    why.setdefault(groups.find(a), set()).add("the same requests that no customer sends")
        members: dict[str, list[str]] = {}
        for a in listed:
            members.setdefault(groups.find(a), []).append(a)
        reasons: dict[str, set[str]] = {}
        for root, hows in why.items():
            reasons.setdefault(groups.find(root), set()).update(hows)
        alerted = self._alerted(now)
        found = []
        for root, group in members.items():
            if len(group) < 2:
                continue
            group = sorted(group)
            named = [a for a in group if a in alerted]
            entry = {"addresses": group, "how": sorted(reasons.get(root, ())), "alerted": named}
            found.append(entry)
            key = group[0]
            if named and len(group) > self.told.get(key, 0) and self.detector is not None:
                self.told[key] = len(group)
                how = ", ".join(entry["how"]) or "shared marks"
                evidence = [i for a in group for i in marks[a]["events"]][:20]
                self.detector.raise_in_code(OPERATION_RULE, "client_address", named[0], {"component": "detection", "how": how}, evidence, len(group),
                                            OPS_TEXT, tuple(f"address:{a}" for a in group))
        self.groups = found
        return found

    def _alerted(self, now: float) -> set[str]:
        rows = state.rows(self.store, "SELECT subjects FROM alerts WHERE created >= ? AND rule != ? AND status != 'shadow'", now - OPS_WINDOW,
                          OPERATION_RULE["id"])
        return {a for r in rows for a in addresses(json.loads(r["subjects"]))}

    def overview(self) -> dict[str, Any]:
        return {"groups": self.groups[:30], "every_seconds": self.every, "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
