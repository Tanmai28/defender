"""Every source of data in one list, for the Observability page: the company's own sensors, the connected tools, the hosted applications and their log files.

A real SOC watches its data before it trusts its alerts: a source that stopped, runs late or sends what cannot be read is a blind spot. Everything here is
counted from what was stored, nothing is assumed. A figure that is not known is None and is shown as not known.
"""

import re
import statistics
import time
from collections import defaultdict
from typing import Any

from . import state
from .metrics import REFUSALS
from .telemetry import Store

WINDOW = 600      # seconds looked at for rate and delay
READ = 5000       # newest events of the window that are read for it
OUTSIDE = re.compile(r"(.+?), (?:low|medium|high|critical): ")
LATE = 600        # seconds of usual delay from which a source counts as late


def recent(store: Store, now: float) -> dict[str, dict[str, Any]]:
    """By source, in the last ten minutes: how many events, how late they came, and when the last one came."""
    rows = state.rows(store, """SELECT component, time, received, CASE WHEN component IN ('gateway', 'application', 'applog') THEN json_extract(data, '$.app') END AS app,
                                CASE WHEN component = 'connector' THEN json_extract(data, '$.tool') END AS tool FROM events WHERE received > ? AND kind != 'heartbeat'
                                ORDER BY id DESC LIMIT ?""", now - WINDOW, READ)
    late: dict[str, list[float]] = defaultdict(list)
    last: dict[str, float] = {}
    for r in rows:
        name = f"application: {r['app']}" if r["app"] else f"tool: {r['tool']}" if r["tool"] else r["component"]
        late[name].append(max(0.0, r["received"] - state.seconds(r["time"])))
        last.setdefault(name, r["received"])
    return {n: {"events": len(v), "delay": round(statistics.median(v), 1), "slowest": round(sorted(v)[int(0.95 * (len(v) - 1))], 1), "last": last[n]} for n, v in late.items()}


def overview(telemetry: Any, now: float | None = None) -> dict[str, Any]:
    now, store = time.time() if now is None else now, telemetry.store
    fresh = recent(store, now)
    intake = {s["source"]: s for s in store.intake.overview()["sources"]} if store.intake is not None else {}
    out = []

    def add(name: str, title: str, kind: str, how: str, status: str, why: str = "", last: float | None = None) -> None:
        f, i = fresh.get(name, {}), intake.get(name, {})
        if status == "working" and f.get("delay", 0) > LATE:
            status, why = "late", f"Half of its events come more than {round(f['delay'] / 60)} minutes after they happened."
        seen = f.get("last") or last
        out.append({"name": name, "title": title, "kind": kind, "how": how, "state": status, "why": why, "last_s": round(now - seen) if seen else None,
                    "events": f.get("events", 0), "delay": f.get("delay"), "slowest": f.get("slowest"), "day": i.get("received", 0), "kept": i.get("kept", 0),
                    "unreadable": i.get("invalid", 0), "quality": i.get("quality")})

    if telemetry.connectors is not None:
        for c in telemetry.connectors.overview()["connectors"]:
            if not {"alerts_in", "push_in"} & set(c["exchanges"]):
                continue  # nothing comes in from it
            done = c["done"].get("alerts_in") or {}
            add(f"tool: {c['name']}", c["name"], c["kind"], "MCP server" if c["how"] == "mcp" else "API", c["state"], "; ".join(c["errors"].values())[:200],
                state.seconds(done["last"]) if done.get("last") else None)
    if telemetry.applications is not None:
        for a in telemetry.applications.overview()["apps"]:
            how = " and ".join([*(["the gateway"] if a["guarded"] else []), *(["its log file"] if a["log"] else [])]) or "nothing yet"
            wrong = a["problem"] or (a["log"] or {}).get("error") or ""
            answers = (a["last_test"] or {}).get("answers")
            add(f"application: {a['id']}", a["title"], "Hosted application", how, "failing" if wrong or a["guarded"] and answers is False else "working" if a["open"] or a["log"] else "off",
                wrong or ("The application does not answer." if a["guarded"] and answers is False else ""))
    volumes = store.volumes(now)
    for s in store.sensors(now):
        stopped = (volumes.get(s["component"]) or {}).get("stopped")
        add(s["component"], s["title"], "Company service", "log shipper", "silent" if s["state"] == "silent" else "never seen" if s["state"] == "never seen" else "stopped" if stopped else "working",
            "Alive, but it sent nothing for ten minutes although it always does." if stopped else "", now - s["last_seen_s"] if s["last_seen_s"] is not None else None)
    if telemetry.wazuh is not None and (siem := telemetry.wazuh.overview())["exists"]:
        add("wazuh", "Wazuh", "Open-source SIEM", "its alert file", "working" if siem["running"] else "stopped", "" if siem["running"] else "The reader is not running.",
            state.seconds(siem["last"]) if siem["last"] else None)
    hours: dict[int, dict[str, int]] = {}
    first = int(now // 3600) - 23
    for r in state.rows(store, "SELECT hour, stage, SUM(n) AS n FROM intake WHERE hour >= ? AND stage IN ('kept', 'noise', 'repeated', 'invalid') GROUP BY hour, stage", first) if store.intake is not None else []:
        hours.setdefault(r["hour"], {})[r["stage"]] = r["n"]
    with store.lock:
        size = store.db.execute("PRAGMA page_count").fetchone()[0] * store.db.execute("PRAGMA page_size").fetchone()[0]
        oldest = store.db.execute("SELECT MIN(received) FROM events").fetchone()[0]
    sealer = getattr(telemetry, "sealer", None)
    return {"sources": out, "working": sum(s["state"] == "working" for s in out), "window_minutes": WINDOW // 60,
            "hours": [{"time": state.stamp(3600 * h)[11:16], **{k: hours.get(h, {}).get(k, 0) for k in ("kept", "noise", "repeated", "invalid")}} for h in range(first, first + 24)],
            "bytes": size, "days_stored": round((now - oldest) / 86400, 5) if oldest else None, "days_kept": getattr(sealer, "retain_days", None)}


def tool_of(rule: str, key: str) -> str:
    """Who raised an alert, for the figures by source: this SOC's rules, its model, its shield, or a connected tool by name."""
    if rule == "DET-127":
        named = OUTSIDE.match(key)  # connect.py writes the key: the tool's name, the severity, the alert's title
        return named[1][:60] if named else "Connected tool"
    if rule == "DET-119":
        return "List of known marks"
    if rule == "DET-128":
        return "Model at the gateway"
    if rule == "DET-109":
        return "Shield at the gateway"
    return "Wazuh" if "DET-024" <= rule <= "DET-031" else "Rules of this SOC"


def alerts_by_source(store: Store, minutes: int = 1440) -> list[dict[str, Any]]:
    """How good each source's alerts are: the verdicts, and, where a person gave an answer, how often the source was right."""
    found: dict[str, dict[str, Any]] = {}
    for r in state.rows(store, """SELECT a.rule, a.key, a.severity, a.created, a.first_time, v.verdict, o.said FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                  LEFT JOIN verdict_overrides o ON o.alert = a.id WHERE a.created >= ? AND a.status != 'shadow'""", time.time() - 60 * minutes):
        s = found.setdefault(tool_of(r["rule"], r["key"] or ""), {"alerts": 0, "real": 0, "unsure": 0, "false_alarm": 0, "serious": 0, "asked": 0, "right": 0, "wait": []})
        s["alerts"] += 1
        s[r["verdict"] or "unsure"] += 1
        s["serious"] += r["severity"] in ("high", "critical")
        s["asked"] += r["said"] is not None
        s["right"] += r["said"] == "real"
        s["wait"].append(max(0.0, r["created"] - state.seconds(r["first_time"])))
    return sorted(({"source": n, **{k: v for k, v in s.items() if k != "wait"}, "detect": round(statistics.median(s["wait"]), 1)} for n, s in found.items()), key=lambda s: -s["alerts"])


def services(telemetry: Any, minutes: int, attackers: set[str]) -> list[dict[str, Any]]:
    """Each service behind the gateway as its visitors had it: served, turned away, not available, and how fast. Attackers are not counted as visitors."""
    since, found = time.time() - 60 * minutes, defaultdict(lambda: {"asked": 0, "served": 0, "refused": 0, "unavailable": 0, "attack": 0, "ms": [], "down": set(), "up": set()})
    for r in state.rows(telemetry.store, """SELECT CAST(received / 60 AS INTEGER) AS minute, client_address AS address, json_extract(data, '$.service') AS service, json_extract(data, '$.outcome') AS outcome,
                                            status, COUNT(*) AS n, AVG(json_extract(data, '$.ms')) AS ms FROM events WHERE component = 'gateway' AND kind = 'request' AND received >= ? GROUP BY 1, 2, 3, 4, 5""", since):
        s = found[r["service"] or "portal"]
        if r["address"] in attackers:
            s["attack"] += r["n"]
            continue
        outcome = str(r["outcome"] or "")
        how = "refused" if outcome.startswith(REFUSALS) else "unavailable" if outcome != "forwarded" or (r["status"] or 0) >= 500 else "served"
        s["asked"] += r["n"]
        s[how] += r["n"]
        s["down" if how == "unavailable" else "up"].add(r["minute"])
        if how == "served" and r["ms"] is not None:
            s["ms"] += [r["ms"]] * min(r["n"], 50)
    apps = {a["id"]: a for a in telemetry.applications.overview()["apps"]} if telemetry.applications is not None else {}
    for name in apps:
        if apps[name]["guarded"]:
            found[name]  # noqa: B018  an application nobody visited is shown too
    try:
        closed = set(telemetry.responder.controls.call("gateway", "status")["isolated"])
    except Exception:  # noqa: BLE001  the gateway may be restarting
        closed = set()
    out = []
    for name, s in found.items():
        answers = (apps[name]["last_test"] or {}).get("answers") if name in apps else None
        out.append({"id": name, "title": apps[name]["title"] if name in apps else {"portal": "Customer Portal", "records": "Records/Payments API"}.get(name, name), "owner": apps[name]["owner"] if name in apps else "",
                    "now": "closed by the SOC" if name in closed else "does not answer" if answers is False else "open", **{k: s[k] for k in ("asked", "served", "refused", "unavailable", "attack")},
                    "available": round(100 * (s["asked"] - s["unavailable"]) / s["asked"], 2) if s["asked"] else None, "down_minutes": len(s["down"] - s["up"]),
                    "ms": round(statistics.median(s["ms"]), 1) if s["ms"] else None})
    return sorted(out, key=lambda s: -s["asked"])
