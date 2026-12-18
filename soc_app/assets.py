"""The asset inventory, discovered and kept up to date by the SOC itself.

It starts from what the company declared (soc_app/real.py, INVENTORY) and then finds, in code, every SWEEP_EVERY seconds:

- services: every port something listens on, on this computer. Read from the operating system's own list of listening sockets
  (netstat on Windows, /proc on Linux), so the sweep sends nothing to any port: it cannot touch a decoy or raise an alert itself.
- accounts: every account the Portal holds, read through its controls.
- sensors: every part of the infrastructure that sends logs to the collector.
- devices: what else is on this computer's network, from the operating system's own table of neighbours (arp). Nothing is scanned.

The first sweep is the baseline: what is there at the start is known. After that every change is recorded as it happens
(incremental updates): what appeared, what changed, what went away. A service listening on a new port (below the operating
system's short-lived range) is an alert, DET-102, and so is a new Portal account, DET-103: the Portal has no sign-up, so an
account nobody created through a release is a backdoor until a person says otherwise. A service meant for this computer only that
listens on a network address is DET-125, also at the first sweep; a device that appears on the network after the first hour is
DET-126: it sends this SOC no logs, so nobody watches it. Nothing here changes a system.
"""

import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import state
from .detection import DEVICE_RULE, EGRESS_RULE, EXPOSED_RULE, NEW_ACCOUNT_RULE, NEW_SERVICE_RULE
from .telemetry import SENSORS, Store

SWEEP_EVERY = 20       # seconds between sweeps
# Windows' own programs, by their full path: a program of the same name in the working folder or on PATH is never started instead.
SYSTEM32 = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"
EPHEMERAL = 49152      # from here up, ports are the operating system's short-lived ones: recorded, never an alert
LISTEN = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING", re.I | re.M)
SERVICE_TEXT = ("Something started listening on port {key} of this computer ({where}). It is not in the inventory and was not there "
                "when the SOC started watching.")
CONNECTION = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+ESTABLISHED\s+(\d+)", re.I | re.M)
EGRESS_TEXT = ("The company's service {service} has a connection out to {key}, a place outside this computer that it did not connect to "
               "when the SOC started watching. Data leaves a company this way.")
DEVICE_LEARN = 3600     # seconds from the first sweep in which devices are learned as known: the table of neighbours fills only as they speak
DEVICE_ALERTS = 3       # devices reported in one sweep at most; all are recorded
NEIGHBOUR = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2})\s+dynamic", re.I | re.M)
EXPOSED_TEXT = ("{service} of the company is meant for this computer only, and listens on {where}, port {port}: others on the network can reach it "
                "without passing the gateway.")
DEVICE_TEXT = "{key} appeared on this computer's network ({where}). It sends no logs to this SOC, so nobody watches what it does."
ACCOUNT_TEXT = ("The Portal now holds the account {key} ({role}). It was not there when the SOC started watching, and the Portal has no "
                "sign-up, so only a change to its accounts can have made it.")


def listening() -> dict[int, str]:
    """Every TCP port something listens on here, with the address it listens on. Asks the operating system; sends nothing."""
    return {port: places[0] for port, places in listeners().items()}


def listeners() -> dict[int, list[str]]:
    """Every TCP port something listens on here, with every address it listens on."""
    found: dict[int, list[str]] = {}
    if os.name == "nt":
        try:
            out = subprocess.run([str(SYSTEM32 / "netstat.exe"), "-an", "-p", "TCP"], capture_output=True, text=True, timeout=15,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
        except (OSError, subprocess.SubprocessError):
            return found
        for address, port in LISTEN.findall(out):
            found.setdefault(int(port), []).append(address)
        return found
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A":  # LISTEN
                address, port = parts[1].rsplit(":", 1)
                found.setdefault(int(port, 16), []).append("any" if set(address) == {"0"} else "local" if address.endswith(("7F", "01000000")) else address)
    return found


def reachable(places: list[str]) -> list[str]:
    """Those of the addresses something listens on that others on the network can reach."""
    return [p for p in places if not (p == "local" or p.strip("[]") == "::1" or p.strip("[]").startswith(("127.", "::ffff:127.")))]


def neighbours() -> dict[str, dict[str, Any]] | None:
    """The devices this computer lately spoke with on its own network, by hardware address. None when the system did not say."""
    if os.name == "nt":
        try:
            out = subprocess.run([str(SYSTEM32 / "arp.exe"), "-a"], capture_output=True, text=True, timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        pairs = NEIGHBOUR.findall(out)
    else:
        try:
            lines = [line.split() for line in Path("/proc/net/arp").read_text().splitlines()[1:]]
        except OSError:
            return None
        pairs = [(p[0], p[3]) for p in lines if len(p) >= 4 and p[2] != "0x0"]
    found = {}
    for address, hardware in pairs:
        hardware = hardware.lower().replace("-", ":")
        if hardware not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            found[f"device:{hardware}"] = {"address": address}
    return found


def _loopback(address: str) -> bool:
    address = address.strip("[]")
    return address.startswith("127.") or address in ("::1", "0.0.0.0", "::") or address.startswith("::ffff:127.")


def connections(service_ports: dict[str, int]) -> dict[str, dict[str, Any]] | None:
    """Connections the company's own services opened to places outside this computer: their process ids are those that listen on
    the services' ports. Asks the operating system; sends nothing. None when it could not be asked (only Windows is read)."""
    if os.name != "nt":
        return None
    try:
        out = subprocess.run([str(SYSTEM32 / "netstat.exe"), "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=15,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    owners: dict[str, str] = {}  # process id -> service
    listen = re.compile(r"^\s*TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s+(\d+)", re.I | re.M)
    by_port = {int(p): s for s, p in service_ports.items()}
    own_ports: dict[str, set[int]] = {}
    for port, pid in listen.findall(out):
        if int(port) in by_port:
            owners[pid] = by_port[int(port)]
        own_ports.setdefault(pid, set()).add(int(port))
    found: dict[str, dict[str, Any]] = {}
    for local, lport, remote, rport, pid in CONNECTION.findall(out):
        service = owners.get(pid)
        if not service or _loopback(remote) or int(lport) in own_ports.get(pid, set()):
            continue  # not ours, inside this computer, or a visitor connecting in
        found[f"egress:{service}->{remote}:{rport}"] = {"service": service, "remote": f"{remote}:{rport}", "pid": int(pid)}
    return found


class Inventory:
    def __init__(self, store: Store, controls: Any = None, detector: Any = None, decoy_ports: tuple[int, ...] = (), every: float = SWEEP_EVERY,
                 ports: Any = None, egress: Any = None, places: Any = None, devices: Any = None):
        self.store, self.controls, self.detector, self.every = store, controls, detector, every
        self.decoy_ports = set(decoy_ports)
        self.ports = ports or listening  # replaceable in tests
        self.egress = egress or (lambda: connections(dict(self.controls.ports)) if self.controls is not None else None)
        self.places = places or (listeners if ports is None else dict)
        self.devices = devices or (neighbours if ports is None else lambda: None)
        # The ports only this computer may reach. The gateway's own is the one door meant for others.
        self.doors: Callable[[], set[int]] = set  # ports of the applications a person gave the SOC, and of the guarded doors it opened for them
        self.internal = {p: n for n, p in (controls.ports.items() if controls is not None else []) if n != "gateway"}
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS assets (
                    name TEXT PRIMARY KEY, kind TEXT NOT NULL, declared INTEGER NOT NULL DEFAULT 0, first_seen TEXT, last_seen TEXT,
                    status TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE IF NOT EXISTS asset_changes (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, change TEXT NOT NULL, detail TEXT);
            """)
        self._declare()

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
                self.sweep()
            except Exception:  # noqa: BLE001  a part may be restarting; the next sweep tries again
                self.errors += 1
            self.stopped.wait(self.every)

    # --- What the company declared ---

    def _declare(self) -> None:
        from .real import INVENTORY  # the declared systems; imported here so the inventory loads without the agents' environment
        own = {**{n: dict(a) for n, a in INVENTORY.items()}}
        for name, port in (self.controls.ports.items() if self.controls is not None else []):
            own.setdefault(name, {"type": "service"})["port"] = port
        for port in self.decoy_ports:
            own[f"port:{port}"] = {"type": "decoy port", "criticality": "low", "purpose": "A decoy: no real service, any connection is reported."}
        now = state.stamp()
        with self.store.lock, self.store.db:
            for name, details in own.items():
                self.store.db.execute("""INSERT INTO assets (name, kind, declared, first_seen, last_seen, status, details) VALUES (?, ?, 1, ?, ?, 'known', ?)
                                         ON CONFLICT (name) DO UPDATE SET declared = 1, details = excluded.details""",
                                      (name, "service" if not name.startswith("port:") else "port", now, now, json.dumps(details)))
                if port := details.get("port"):
                    self.store.db.execute("""INSERT INTO assets (name, kind, declared, first_seen, last_seen, status, details) VALUES (?, 'port', 1, ?, ?, 'known', ?)
                                             ON CONFLICT (name) DO UPDATE SET declared = 1""", (f"port:{port}", now, now, json.dumps({"service": name})))

    # --- The sweep ---

    def baseline(self) -> dict[str, Any]:
        """When each kind of asset was first swept: what was there then is known, everything after is a change."""
        return state.get(self.store, "inventory_baseline", {})

    def sweep(self) -> dict[str, int]:
        """One pass over every source. Returns how many changes it recorded."""
        changes = {"appeared": 0, "changed": 0, "gone": 0}
        found = {"port": {f"port:{p}": {"listening_on": a} for p, a in self.ports().items()}}
        if self.controls is not None:
            try:  # the Portal may be starting or restarting: its accounts are swept next time, and only then baselined
                found["account"] = {n: {"role": r} for n, r in self.controls.call("portal", "status")["accounts"].items()}
            except Exception:  # noqa: BLE001
                pass
        out = self.egress()
        if out is not None:
            found["egress"] = out
        found["sensor"] = {f"sensor:{s['component']}": {"title": s["title"], "state": s["state"]} for s in self.store.sensors()
                           if s["state"] != "never seen"}
        if (near := self.devices()) is not None:
            found["device"] = near
        self._exposed()
        baseline = self.baseline()
        for kind, items in found.items():
            if kind == "port" and not items:
                continue  # the operating system did not answer: nothing can be said about ports this time
            learning = kind == "device" and kind in baseline and time.time() - state.seconds(baseline[kind]["time"]) < DEVICE_LEARN
            self._observe(kind, items, kind not in baseline or learning, changes, alert=kind != "sensor")
            if kind not in baseline:
                baseline[kind] = {"time": state.stamp(), "count": len(items)}
                state.put(self.store, "inventory_baseline", baseline)
        return changes

    def _exposed(self) -> None:
        """A service meant for this computer only that others can reach. Said once, and again only after it was closed in between."""
        seen = {f"{port}@{where}": (port, where) for port, places in self.places().items() if port in self.internal for where in reachable(places)}
        told = set(state.get(self.store, "exposed_told", []))
        for key, (port, where) in seen.items():
            if key not in told and self.detector is not None:
                self.detector.raise_in_code(EXPOSED_RULE, "service", f"{self.internal[port]}:{port}", {"component": "soc", "port": port, "where": f"address {where}"}, [], 1,
                                            EXPOSED_TEXT)
        if told != set(seen):
            state.put(self.store, "exposed_told", sorted(seen))

    def _observe(self, kind: str, found: dict[str, dict[str, Any]], first: bool, changes: dict[str, int], alert: bool = True) -> None:
        now = state.stamp()
        with self.store.lock:
            known = {r["name"]: dict(r) for r in self.store.db.execute("SELECT * FROM assets WHERE kind = ?", (kind,))}
        new, back, gone = [], [], []
        with self.store.lock, self.store.db:
            for name, details in found.items():
                old = known.get(name)
                if old is None:
                    self.store.db.execute("INSERT INTO assets (name, kind, declared, first_seen, last_seen, status, details) VALUES (?, ?, 0, ?, ?, ?, ?)",
                                          (name, kind, now, now, "known" if first else "new", json.dumps(details)))
                    self._change(name, kind, "baseline" if first else "appeared", details)
                    if not first:
                        new.append((name, details))
                else:
                    merged = {**json.loads(old["details"]), **details}
                    if old["status"] == "gone":
                        back.append(name)
                    self.store.db.execute("UPDATE assets SET last_seen = ?, status = CASE WHEN status = 'gone' THEN 'known' ELSE status END, "
                                          "details = ? WHERE name = ?", (now, json.dumps(merged), name))
            for name, old in known.items():
                if name not in found and old["status"] != "gone" and kind != "device":  # a quiet neighbour drops out of the table, not off the network
                    self.store.db.execute("UPDATE assets SET status = 'gone' WHERE name = ?", (name,))
                    gone.append(name)
            for name in back:
                self._change(name, kind, "back", {})
            for name in gone:
                self._change(name, kind, "gone", {})
        changes["appeared"] += len(new)
        changes["changed"] += len(back)
        changes["gone"] += len(gone)
        if alert and self.detector is not None:
            for name, details in new[:DEVICE_ALERTS] if kind == "device" else new:
                self._alert(kind, name, details)

    def _change(self, name: str, kind: str, change: str, detail: dict[str, Any]) -> None:
        """Inside the caller's lock and transaction."""
        self.store.db.execute("INSERT INTO asset_changes (time, name, kind, change, detail) VALUES (?, ?, ?, ?, ?)",
                              (state.stamp(), name, kind, change, json.dumps(detail)[:400]))

    def _alert(self, kind: str, name: str, details: dict[str, Any]) -> None:
        if kind == "port":
            port = int(name[5:])
            if port >= EPHEMERAL or port in self.decoy_ports or port in self.doors():
                return
            self.detector.raise_in_code(NEW_SERVICE_RULE, "port", str(port), {"component": "soc"}, [], 1,
                                        SERVICE_TEXT.replace("{where}", str(details.get("listening_on", "?"))[:60]))
        elif kind == "egress":
            self.detector.raise_in_code(EGRESS_RULE, "remote", str(details.get("remote", name))[:80], {"component": "soc"}, [], 1,
                                        EGRESS_TEXT.replace("{service}", str(details.get("service", "?"))[:20]))
        elif kind == "device":
            self.detector.raise_in_code(DEVICE_RULE, "device", name.removeprefix("device:"), {"component": "soc", "where": details.get("address", "?")}, [], 1, DEVICE_TEXT)
        elif kind == "account":
            self.detector.raise_in_code(NEW_ACCOUNT_RULE, "username", name, {"component": "portal"}, [], 1,
                                        ACCOUNT_TEXT.replace("{role}", str(details.get("role", "?"))[:20]))

    # --- Reading ---

    def get(self, name: str) -> dict[str, Any] | None:
        found = state.rows(self.store, "SELECT * FROM assets WHERE name = ?", name)
        if not found:
            return None
        found[0]["details"] = json.loads(found[0]["details"])
        return found[0]

    def overview(self) -> dict[str, Any]:
        assets = state.rows(self.store, "SELECT * FROM assets ORDER BY kind, declared DESC, name")
        for a in assets:
            a["details"] = json.loads(a["details"])
        counts: dict[str, dict[str, int]] = {}
        for a in assets:
            c = counts.setdefault(a["kind"], {"total": 0, "declared": 0, "discovered": 0, "new": 0, "gone": 0})
            c["total"] += 1
            c["declared" if a["declared"] else "discovered"] += 1
            c["new"] += a["status"] == "new"
            c["gone"] += a["status"] == "gone"
        return {"assets": assets, "counts": counts, "changes": state.rows(self.store, "SELECT * FROM asset_changes WHERE change != 'baseline' "
                                                                               "ORDER BY number DESC LIMIT 100"),
                "baseline": self.baseline(), "every_seconds": self.every, "sensors_expected": sorted(SENSORS),
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
