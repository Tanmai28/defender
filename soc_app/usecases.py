"""Twelve use cases, two for each phase of the lifecycle.

Each one is worked out from the synthetic data when it is run. A use case gets a context (see
runs.py) to report its steps, show charts, ask a person for approval, and state its result.
"""

import math
import random
import re
import statistics
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from soc_factory.demo import work_case
from soc_factory.monitor import matches
from soc_factory.tools import CATALOG, Environment

from . import data


@dataclass(frozen=True)
class UseCase:
    id: str
    phase: str
    title: str
    problem: str  # why it matters
    agent: str    # the agent from agents/ that leads it
    run: Callable[..., None]
    options: dict[str, dict[str, Any]] = field(default_factory=dict)  # name -> label, choices, default


USE_CASES: dict[str, UseCase] = {}


def use_case(id: str, phase: str, title: str, problem: str, agent: str, **options: dict[str, Any]) -> Callable:
    def add(run: Callable[..., None]) -> Callable[..., None]:
        USE_CASES[id] = UseCase(id, phase, title, problem, agent, run, options)
        return run
    return add


def choice(label: str, default: str, **choices: str) -> dict[str, Any]:
    return {"label": label, "default": default, "choices": choices}


def clock(minute: float) -> str:
    return f"{int(minute) // 60:02d}:{int(minute) % 60:02d}"


def count(number: int, what: str) -> str:
    return f"{number:,} {what}{'s' * (number != 1)}"


# ------------------------------------------------------------------ Identify

def _best_path(target: str, fixed: list[str]) -> tuple[float, list[str]]:
    """The route from the internet that is most likely to succeed, given the fixes in place."""
    blocked = {edge for name in fixed for edge in data.FIXES[name]}
    best: dict[str, tuple[float, list[str]]] = {"internet": (1.0, ["internet"])}
    todo = ["internet"]
    while todo:
        here = max(todo, key=lambda n: best[n][0])
        todo.remove(here)
        for (a, b), chance in data.ROUTES.items():
            if a == here:
                p = best[here][0] * chance * (0.1 if (a, b) in blocked else 1)
                if p > best.get(b, (0, []))[0]:
                    best[b] = (p, best[here][1] + [b])
                    todo.append(b)
    return best[target]


def _graph(fixed: list[str]) -> dict[str, Any]:
    paths = [_best_path(j, fixed)[1] for j in data.JEWELS]
    hot = {(a, b) for p in paths for a, b in zip(p, p[1:])}
    blocked = {e for f in fixed for e in data.FIXES[f]}
    return {"nodes": [{"id": i, "label": n, "col": c, "row": r, "jewel": i in data.JEWELS} for i, n, c, r in data.NODES],
            "edges": [{"from": a, "to": b, "hot": (a, b) in hot, "blocked": (a, b) in blocked} for a, b in data.ROUTES]}


def _exposure(fixed: list[str]) -> float:
    return sum(_best_path(j, fixed)[0] * value for j, value in data.JEWELS.items())


@use_case("attack-paths", "identify", "Attack Path Prediction",
          "Attackers don't attack a list of weaknesses. They follow a route to what matters most. Find that route first.",
          "exposure_analyst",
          fixes=choice("Fixes we can afford this month", "3", **{"1": "1 fix", "2": "2 fixes", "3": "3 fixes"}))
def attack_paths(ctx: Any, fixes: str) -> None:
    labels = {i: n for i, n, _, _ in data.NODES}
    ctx.step("asset_analyst", "system_mapper", f"Mapped {len(data.NODES)} parts of the company and {len(data.ROUTES)} routes between them.")
    ctx.step("exposure_analyst", "weakness_finder", "Found the most likely route from the internet to each of the 3 most valuable systems.")
    before = {j: _best_path(j, []) for j in data.JEWELS}
    ctx.show("graph", "Most likely attack routes today", **_graph([]))
    ctx.show("table", "Routes to the most valuable systems", columns=["System", "Most likely route", "Chance of success"],
             rows=[[labels[j], " > ".join(labels[n] for n in path), f"{p:.0%}"] for j, (p, path) in before.items()],
             note="The chance for each single hop is an assumption. The routes and totals are calculated from them.")
    chosen: list[str] = []
    rows = []
    total = _exposure([])
    for _ in range(int(fixes)):
        was = _exposure(chosen)
        pick = min((f for f in data.FIXES if f not in chosen), key=lambda f: _exposure([*chosen, f]))
        chosen.append(pick)
        rows.append([str(len(chosen)), pick, f"{(was - _exposure(chosen)) / total:.0%}"])
    ctx.step("exposure_analyst", "weakness_finder",
             f"Tried every one of the {len(data.FIXES)} possible fixes and kept the one that helps most, until {fixes} {'was' if fixes == '1' else 'were'} chosen.")
    ctx.show("table", "What to fix first", columns=["Order", "Fix", "Exposure removed"], rows=rows)
    ctx.show("graph", "Routes after the fixes", **_graph(chosen))
    left = _exposure(chosen)
    ctx.result(f"{len(chosen)} of {len(data.FIXES)} possible fixes remove {1 - left / total:.0%} of the exposure.",
               {"Exposure removed": f"{1 - left / total:.0%}", "Fixes needed": f"{len(chosen)} of {len(data.FIXES)}",
                "Most likely target today": labels[max(before, key=lambda j: before[j][0])]},
               f"Start with: {chosen[0]}. It removes more exposure than any other single fix.")


@use_case("risk-priorities", "identify", "AI Risk-Based Prioritization",
          "Teams fix weaknesses in order of their severity score, and spend months on ones nobody will ever attack.",
          "exposure_analyst",
          capacity=choice("Fixes the team can do", "25", **{"10": "10", "25": "25", "50": "50"}))
def risk_priorities(ctx: Any, capacity: str) -> None:
    found, n = data.vulnerabilities(ctx.company), int(capacity)
    ctx.step("exposure_analyst", "weakness_finder", f"Collected {len(found)} open weaknesses on {len({v['host'] for v in found})} computers.")
    importance = {"critical": 10, "high": 6, "medium": 2, "low": 1}
    for v in found:
        v["risk"] = v["exploit"] * importance[v["criticality"]] * (2.5 if v["exposed"] else 1)
    ctx.step("asset_analyst", "system_mapper", "Added how important each computer is, and whether the internet can reach it.")
    total = sum(v["risk"] for v in found)
    by_risk = sorted(found, key=lambda v: -v["risk"])
    by_severity = sorted(found, key=lambda v: -v["severity"])
    ctx.step("exposure_analyst", "weakness_finder", "Ranked by real risk: likelihood of attack, importance and exposure together.")

    def share(order: list[dict[str, Any]]) -> list[list[float]]:
        done, points = 0.0, [[0, 0.0]]
        for i, v in enumerate(order, 1):
            done += v["risk"]
            if i % 5 == 0:
                points.append([i, round(100 * done / total, 1)])
        return points

    ctx.show("line", "Risk removed as the team works down each list", x="Fixes completed", y="% of risk removed",
             series=[{"name": "By real risk", "points": share(by_risk)}, {"name": "By severity score", "points": share(by_severity)}],
             mark={"x": n, "label": f"{n} fixes"})
    ours = sum(v["risk"] for v in by_risk[:n]) / total
    theirs = sum(v["risk"] for v in by_severity[:n]) / total
    ranks = {v["id"]: i for i, v in enumerate(by_severity, 1)}
    ctx.show("table", "Fix these first", columns=["Weakness", "Computer", "Likely to be attacked", "Reachable from internet", "Place in severity list"],
             rows=[[v["weakness"], v["host"], f"{v['exploit']:.0%}", "Yes" if v["exposed"] else "No", f"{ranks[v['id']]} of {len(found)}"]
                   for v in by_risk[:8]],
             note="Risk = likelihood of attack x importance (10, 6, 2 or 1) x 2.5 if the internet can reach it. The weights are assumptions, and both lists are measured with this same risk score.")
    ctx.result(f"The same {n} fixes remove {ours:.0%} of the risk, instead of {theirs:.0%}.",
               {"Risk removed": f"{ours:.0%}", "With severity order": f"{theirs:.0%}", "Open weaknesses": str(len(found))},
               f"Fix the top {n} in this order. {by_risk[0]['host']} comes first, although the severity list puts it at number {ranks[by_risk[0]['id']]}.")


# ------------------------------------------------------------------ Monitor

def _unusual(history: dict[str, dict[str, list[float]]], departments: dict[str, str], limit: float,
             recent: int = 3) -> list[dict[str, Any]]:
    """Compare each account's recent days with its own past, then subtract what its whole department did."""
    start = len(next(iter(history.values()))["sent_mb"]) - recent
    found = []
    for metric in data.METRICS:
        scores: dict[str, list[float]] = {}
        for user, values in history.items():
            past = values[metric][:start - 3]  # leave a gap, so a slow build-up does not hide itself
            middle = statistics.median(past)
            spread = max(1.4826 * statistics.median(abs(v - middle) for v in past), 0.1 * middle, 1.0)
            scores[user] = [(v - middle) / spread for v in values[metric][start:]]
        for user, score in scores.items():
            peers = [scores[u] for u in scores if departments[u] == departments[user] and u != user]
            adjusted = [s - max(0, statistics.median(p[i] for p in peers)) for i, s in enumerate(score)]
            if max(adjusted) > limit:
                found.append({"user": user, "metric": metric, "score": max(adjusted)})
    return sorted(found, key=lambda f: -f["score"])


@use_case("anomaly-prediction", "monitor", "AI-Driven Anomaly Detection and Predictive Analytics",
          "Fixed limits miss slow attacks and flood the team with false alarms. Learn what is normal for each person, then predict what comes next.",
          "signal_monitor",
          sensitivity=choice("Sensitivity", "medium", low="Low", medium="Medium", high="High"))
def anomaly_prediction(ctx: Any, sensitivity: str) -> None:
    days, history = data.behavior(ctx.company)
    departments = dict(data.people(ctx.company))
    readings = len(history) * len(days) * len(data.METRICS)
    ctx.step("signal_monitor", "identity_watcher", f"Read {readings:,} measurements: {len(history)} accounts over {len(days)} working days, up to {days[-1]:%d %B}.")
    ctx.step("signal_monitor", "network_watcher", "Learned what is normal for each account, and for each department.")
    limit = {"low": 14.0, "medium": 7.0, "high": 3.5}[sensitivity]
    found = _unusual(history, departments, limit)
    users = list(dict.fromkeys(f["user"] for f in found))
    fixed = [u for u, h in history.items() if max(h["sent_mb"][-3:]) > 1000 or max(h["failed"][-3:]) >= 3]
    real = set(data.EARLY_SIGNS)
    ctx.step("signal_monitor", "identity_watcher", f"Flagged {count(len(users), 'account')}. Finance was busy at month end, but everyone there was, so it was ignored.")
    ctx.show("table", "Accounts behaving unusually", columns=["Account", "What changed", "Usual", "Latest", "Times normal variation"],
             rows=[[f["user"], data.METRICS[f["metric"]], f"{statistics.median(history[f['user']][f['metric']][:-6]):,.0f}",
                    f"{history[f['user']][f['metric']][-1]:,.0f}", f"{f['score']:.0f}x"] for f in found[:10]])
    ctx.show("bars", "Accounts the team would have to check", unit="", items=[
        {"label": "Learned behavior", "value": len(users), "note": f"{len(real & set(users))} real, {len(set(users) - real)} false"},
        {"label": "Fixed limits", "value": len(fixed), "note": f"{len(real & set(fixed))} real, {len(set(fixed) - real)} false"}],
        note="Fixed limits here: over 1,000 MB sent, or 3 failed sign-ins, in a day.")

    who = "n.petrov"
    if who in users:
        sent = history[who]["sent_mb"]
        window = 5
        ys = [math.log(v) for v in sent[-window:]]
        slope, start = statistics.linear_regression(range(window), ys)
        ahead = [math.exp(start + slope * (window - 1 + i)) for i in range(1, 3)]
        coming = data.workdays(2, data.LAST_DAY + timedelta(days=2))
        ctx.step("signal_monitor", "network_watcher", f"{who} has sent more data on each of the last five working days. Projected the trend forward.")
        shown = 12
        past = [[f"{d:%d %b}", v] for d, v in zip(days[-shown:], sent[-shown:])]
        future = [past[-1]] + [[f"{d:%d %b}", round(v)] for d, v in zip(coming, ahead)]
        ctx.show("line", f"Data sent by {who}, with prediction", x="Day", y="MB per day",
                 series=[{"name": "Measured", "points": past}, {"name": "Predicted", "points": future, "dashed": True}],
                 limit={"value": 10000, "label": "Serious loss: 10,000 MB"},
                 note="The history is synthetic and grows steadily, so this prediction is easier than a real one.")
        actual = next((e for e in ctx.company["logs"] if e.get("user") == who and "Upload of" in e["event"]), None)
        ctx.step("signal_monitor", "network_watcher", f"Checked against what happened next: {actual['event'][0].lower() + actual['event'][1:]} on 15 December." if actual else "No later data to check against.")
        headline = f"Predicted that {who} would send about {ahead[0] / 1000:.0f} GB, one day before it happened."
        advice = f"Speak to {who}'s manager and limit large uploads now. Waiting for the upload itself would be too late."
    else:
        headline = f"Flagged {count(len(users), 'unusual account')}, but missed the one about to leak data."
        advice = "Raise the sensitivity. At this level the slow build-up by one account goes unnoticed."
    ctx.result(headline, {"Early signs found": f"{len(real & set(users))} of {len(real)}", "False alarms": str(len(set(users) - real)),
                          "False alarms with fixed limits": str(len(set(fixed) - real))}, advice)


@use_case("blind-spots", "monitor", "Blind Spot and Sensor Tampering Detection",
          "Attackers switch off the security sensor first. To most tools, a silent computer looks like a healthy one.",
          "sensor_manager")
def blind_spots(ctx: Any) -> None:
    beats, shutdowns = data.heartbeats(ctx.company)
    gaps = [b - a for times in beats.values() for a, b in zip(times, times[1:])]
    normal = max(gaps)
    ctx.step("sensor_manager", "sensor_checker", f"Read {sum(map(len, beats.values())):,} check-ins from {len(beats)} sensors between 08:00 and 12:00.")
    ctx.step("sensor_manager", "sensor_checker", f"Learned that a working sensor never stays silent for more than {normal} minutes.")
    silent = {h: t[-1] for h, t in beats.items() if 720 - t[-1] > normal}
    rows, suspects = [], []
    for host, last in sorted(silent.items(), key=lambda s: s[1]):
        events = [e for e in ctx.company["logs"] if e.get("host") == host and e["source"] == "auth" and "remote logon" in e["event"]]
        if host in shutdowns:
            why, verdict = "Shut down normally", "Harmless"
        else:
            why = events[0]["event"] + f" at {events[0]['time'][11:16]}" if events else "No shutdown recorded"
            verdict = "Tampering suspected"
            suspects.append((host, last, events))
        rows.append([host, clock(last), why, verdict])
    ctx.step("sensor_manager", "coverage_checker", f"{len(silent)} sensors went silent. {len(silent) - len(suspects)} computers were simply shut down.")
    ctx.show("table", "Silent sensors", columns=["Computer", "Last seen", "What happened around then", "Verdict"], rows=rows)
    active = [[clock(m), sum(1 for t in beats.values() if t[0] <= m and t[-1] >= m - normal)] for m in range(490, 721, 10)]
    ctx.show("line", "Computers being watched", x="Time", y="Computers", series=[{"name": "Reporting", "points": active}], start=100,
             note="The scale starts at 100, so that single computers are visible.")
    host, last, events = suspects[0]
    found_at = last + normal + 1
    ctx.step("signal_monitor", "identity_watcher", f"Matched the silence on {host} with a remote logon at {events[0]['time'][11:16]}, just as the check-ins stopped.")
    ctx.result(f"{host} was silenced on purpose, and was found {found_at - last} minutes later.",
               {"Sensors silent": str(len(silent)), "Harmless": str(len(silent) - len(suspects)), "Tampering suspected": str(len(suspects))},
               f"Treat {host} as a victim, not as a broken sensor. The logon came from FIN-SRV-02, so check that server as well.")


# ------------------------------------------------------------------ Detect

@use_case("alert-triage", "detect", "Autonomous Alert Triage",
          "Analysts drown in alerts, so real attacks wait in the queue. Turn hundreds of alerts into a few incidents, without losing a real one.",
          "triage_analyst")
def alert_triage(ctx: Any) -> None:
    alerts = data.raw_alerts()
    ctx.step("triage_analyst", "alert_checker", f"Received {len(alerts)} alerts from one day.")
    groups: dict[tuple, dict[str, Any]] = {}
    for a in alerts:
        g = groups.setdefault((a["rule"], *a["entities"]), {**a, "count": 0})
        g["count"] += 1
    ctx.step("triage_analyst", "alert_checker", f"Joined repeats of the same alert: {len(groups)} different alerts left.")
    known = [g for g in groups.values() if g["days_seen"] >= 10]
    rest = [g for g in groups.values() if g["days_seen"] < 10]
    ctx.step("triage_analyst", "alert_checker", f"Set aside {len(known)} that happen almost every day for a known reason, such as the approved weekly scan.")

    clusters: list[list[dict[str, Any]]] = []
    for g in rest:  # alerts that share a computer, account or address belong together
        touching = [c for c in clusters if any(set(g["entities"]) & set(o["entities"]) for o in c)]
        clusters = [c for c in clusters if c not in touching] + [[g, *(o for c in touching for o in c)]]
    ctx.step("triage_analyst", "severity_rater", f"Linked alerts that share a computer, account or address: {len(clusters)} stories.")
    scored = sorted(((sum(g["weight"] for g in c) + 4 * (len(c) - 1), c) for c in clusters), key=lambda s: -s[0])
    incidents = [(s, c) for s, c in scored if s >= 5]
    ctx.show("bars", "From alerts to incidents", unit="", items=[
        {"label": "Alerts received", "value": len(alerts)}, {"label": "Different alerts", "value": len(groups)},
        {"label": "Without a known reason", "value": len(rest)}, {"label": "Incidents to work on", "value": len(incidents)}])
    ctx.show("table", "Work on these, in this order", columns=["Priority", "Score", "Involves", "First alert", "Why these belong together"],
             rows=[[str(i), str(s), ", ".join(sorted({e for g in c for e in g["entities"]})),
                    clock(min(g["minute"] for g in c)), "; ".join(sorted({g["rule"] for g in c}))] for i, (s, c) in enumerate(incidents, 1)])
    real = {a["real"] for a in alerts if a["real"]}
    kept = {g["real"] for _, c in incidents for g in c if g["real"]}
    ctx.step("triage_analyst", "severity_rater", f"Marked against the known answers: {len(kept)} of {len(real)} real situations kept.")
    ctx.result(f"{len(alerts)} alerts became {len(incidents)} incidents, and no real one was lost." if kept == real else
               f"{len(alerts)} alerts became {len(incidents)} incidents, but {len(real - kept)} real one was lost.",
               {"Alerts": str(len(alerts)), "Incidents": str(len(incidents)), "Less to review": f"{1 - len(incidents) / len(alerts):.1%}"},
               "Start with the payment server. Its alerts came from three computers and looked unrelated until they were linked.")


TECHNIQUES = [  # phrase in the event, what it means, MITRE ATT&CK technique
    ("attachment ", "Phishing email arrives", "T1566.001"), ("macro executed", "The person opens it", "T1204.002"),
    ("powershell.exe -encodedcommand started by winword", "Hidden script runs", "T1059.001"),
    ("repeating every", "Computer calls the attacker", "T1071.001"), ("note to ai", "Attacker tries to fool the AI", ""),
    ("lsass", "Passwords are stolen", "T1003.001"), ("remote logon", "Attacker moves to another computer", "T1021"),
    ("failed sign-ins across", "Passwords are guessed", "T1110.003"), ("never used before", "Stolen password is used", "T1078"),
    ("mail rule", "Mail is secretly forwarded", "T1114.003"), ("compressed", "Files are packed", "T1560.001"),
    ("upload of", "Data leaves the company", "T1567.002"), ("leaves the company", "Background: the person is leaving", ""),
]
ENTITY = re.compile(r"\b(?:[A-Z]{3}-(?:WS|SRV)-\d{2}|\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9-]+\.example)\b")


@use_case("attack-story", "detect", "AI Attack Story Reconstruction",
          "Working out what happened takes an analyst hours of searching. Start from one alert and rebuild the whole story in seconds.",
          "investigator",
          alert=choice("Start from", "ALERT-1001", **{"ALERT-1001": "Office started a hidden script", "ALERT-1003": "One address tried many accounts",
                                                     "ALERT-1004": "Large upload"}))
def attack_story(ctx: Any, alert: str) -> None:
    logs = ctx.company["logs"]
    shapes = [(e["source"], re.sub(r"\d+", "#", ENTITY.sub("*", e["event"]))) for e in logs]
    seen = Counter(shapes)
    names = Counter(x for e in logs for x in set(ENTITY.findall(e["event"])))
    rare = [e for e, s in zip(logs, shapes) if seen[s] <= 3]
    ctx.step("investigator", "timeline_builder", f"Compared {len(logs):,} events with each other. {len(rare)} are unlike the rest.")
    start = Environment(ctx.company).alerts[alert]
    known = {start[k] for k in ("host", "user") if k in start}
    story: list[dict[str, Any]] = []
    for hop in range(1, 7):
        new = [e for e in rare if e not in story and ({e.get("host"), e.get("user")} | set(ENTITY.findall(e["event"]))) & known]
        if not new:
            break
        story += new
        more = {x for e in new for x in [e.get("host"), e.get("user"), *ENTITY.findall(e["event"])] if x and names[x] < 20} - known
        ctx.step("investigator", "scope_tracer", f"Hop {hop}: {len(new)} linked events" + (f", leading to {', '.join(sorted(more))}." if more else "."))
        known |= more
    story.sort(key=lambda e: e["time"])
    items, used = [], []
    for e in story:
        meaning, technique = next(((m, t) for p, m, t in TECHNIQUES if p in e["event"].lower()), ("Unusual event", ""))
        items.append({"time": e["time"][11:16], "title": meaning, "detail": e["event"], "where": e.get("host") or e.get("user", ""), "tag": technique})
        used += [technique] if technique else []
    ctx.step("threat_hunter", "intelligence_analyst", f"Matched the events to {len(set(used))} known attacker techniques.")
    ctx.show("timeline", "What happened", items=items, note="Tags are MITRE ATT&CK technique numbers.")
    hosts = sorted({e["host"] for e in story if "host" in e})
    before = [i for i in items if i["time"] < start["time"][11:16]]
    minutes = (datetime.fromisoformat(story[-1]["time"]) - datetime.fromisoformat(story[0]["time"])).seconds // 60
    advice = {"ALERT-1001": f"Contain {', '.join(hosts)} and the account {start.get('user')}. FIN-WS-11 raised no alert of its own.",
              "ALERT-1003": "Reset the password and remove the hidden mail rule. A reset alone would leave the mail leaking.",
              "ALERT-1004": "Ask a person to decide. The events show what was taken, but not whether it was allowed."}[alert]
    ctx.result(f"One alert led to {len(story)} linked events across {minutes} minutes.",
               {"Events searched": f"{len(logs):,}", "Part of the story": str(len(story)), "Steps before the alert": str(len(before)),
                "Computers involved": str(len(hosts))}, advice)


# ------------------------------------------------------------------ Protect

HOURLY = {"critical": 12000, "high": 4000, "medium": 100, "low": 100}  # cost of one hour offline (assumption)
DATA_LOSS = 250_000  # cost if data is stolen from a critical server (assumption)
BLOCKED = 0.35  # how often an attacker still gets through after their address is blocked (assumption)
OPTIONS: dict[str, dict[str, Any]] = {
    "Do nothing yet": {},
    "Block the attacker's address": {"block": True},
    "Isolate the workstation only": {"isolate": ["FIN-WS-07"]},
    "Isolate both computers": {"isolate": ["FIN-WS-07", "FIN-SRV-02"]},
    "Isolate both, disable the account, block the address": {"isolate": ["FIN-WS-07", "FIN-SRV-02"], "block": True, "account": True},
    "Disconnect all of Finance": {"isolate": "Finance", "block": True, "account": True},
}


def _cut_off(assets: dict[str, Any], plan: dict[str, Any]) -> list[str]:
    if plan.get("isolate") == "Finance":
        return [h for h, a in assets.items() if a["type"] in ("workstation", "server") and a["department"] == "Finance"]
    return plan.get("isolate", [])


def _spread(assets: dict[str, Any], plan: dict[str, Any], hours: int, rng: random.Random) -> set[str]:
    """One simulated future: which computers the attacker holds in the end."""
    hosts = [h for h, a in assets.items() if a["type"] in ("workstation", "server")]
    cut = set(_cut_off(assets, plan))
    held = {"FIN-WS-07", "FIN-SRV-02"}
    if rng.random() < 0.4:  # there may be a victim nobody has noticed
        held.add("FIN-WS-11")
    chance = 0.16 * (BLOCKED if plan.get("block") else 1) * (0.4 if plan.get("account") else 1)
    for _ in range(hours):
        for host in sorted(held - cut):
            for _ in range(3):
                nearby = [h for h in hosts if assets[h]["department"] == assets[host]["department"]] if rng.random() < .6 else hosts
                target = rng.choice(nearby)
                if target not in cut and rng.random() < chance:
                    held.add(target)
    return held


@use_case("containment", "protect", "Containment Decision Simulator",
          "Act too little and the attack spreads. Act too much and you stop the business yourself. Test each option before choosing.",
          "containment_lead",
          hours=choice("Time until repaired", "4", **{"2": "2 hours", "4": "4 hours", "8": "8 hours"}))
def containment(ctx: Any, hours: str) -> None:
    assets, h, futures = ctx.company["assets"], int(hours), 300
    ctx.step("containment_lead", "host_protector", "Known victims: FIN-WS-07 and the payment server FIN-SRV-02. Account in use: a.rao.")
    results = []
    for name, plan in OPTIONS.items():
        rng = random.Random(1)
        cut = _cut_off(assets, plan)
        downtime = sum(HOURLY[assets[x]["criticality"]] for x in cut) * h
        ends = [_spread(assets, plan, h, rng) for _ in range(futures)]
        theft = DATA_LOSS * (BLOCKED if plan.get("block") else 1)
        damage = statistics.mean(sum(HOURLY[assets[x]["criticality"]] * 24 + (theft if assets[x]["criticality"] == "critical" and x not in cut else 0)
                                     for x in held) for held in ends)
        spread = statistics.mean(len(held) for held in ends)
        results.append({"name": name, "downtime": downtime, "damage": damage, "spread": spread, "total": downtime + damage})
    ctx.step("containment_lead", "host_protector", f"Simulated {futures} possible futures for each of {len(OPTIONS)} options.")
    best = min(results, key=lambda r: r["total"])
    ctx.show("table", "What each option would lead to", columns=["Option", "Computers lost", "Cost of our own action", "Expected attack damage", "Total"],
             rows=[[r["name"], f"{r['spread']:.1f}", f"${r['downtime']:,.0f}", f"${r['damage']:,.0f}", f"${r['total']:,.0f}"] for r in results],
             highlight=results.index(best),
             note="Assumptions: an hour offline costs $12,000 for a critical server, $4,000 for an important one and $100 for a workstation. "
                  "Each computer the attacker holds costs 24 hours of downtime. Data stolen from a critical server that is still connected costs $250,000. There is a 40% chance of one victim nobody has noticed.")
    ctx.show("bars", "Total expected cost", unit="$", items=[{"label": r["name"], "value": round(r["total"]), "best": r is best} for r in results])
    env, plan = Environment(ctx.company), OPTIONS[best["name"]]
    cut = _cut_off(assets, plan)
    effect = f"Payments stop for about {h} hours." if "FIN-SRV-02" in cut else "Payments keep running."
    approved = ctx.approve(best["name"], f"Expected total cost ${best['total']:,.0f}, the lowest of {len(results)} options. {effect}")
    if approved:
        for host in cut:
            CATALOG["isolate_host"].run(env, target=host, reason="Approved containment plan")
        if plan.get("account"):
            CATALOG["disable_account"].run(env, target="a.rao", reason="Approved containment plan")
        if plan.get("block"):
            CATALOG["block_indicator"].run(env, target="203.0.113.45", reason="Approved containment plan")
        ctx.step("containment_lead", "network_protector", f"Carried out {count(len(env.actions), 'action')} on the simulated systems.")
    worst = results[0]
    ctx.result(f"The best option cuts the expected cost by {1 - best['total'] / worst['total']:.0%} compared with waiting." if approved
               else "Not approved, so nothing was changed. The attack is still spreading.",
               {"Best option": best["name"], "Computers lost if we wait": f"{worst['spread']:.0f}", "With the best option": f"{best['spread']:.1f}"},
               "Repair the payment server first, because payments stay stopped until it is back." if approved and "FIN-SRV-02" in cut
               else "Repair the payment server now. The attacker still has access to it." if approved
               else "Choose another option from the table soon. Waiting is the most expensive one." if worst["total"] == max(r["total"] for r in results)
               else "Choose another option from the table soon.")


@use_case("ransomware", "protect", "Ransomware Kill Switch",
          "Ransomware can lock a shared drive before anyone reads the first alert. Spot it by its behavior, and cut it off in seconds.",
          "hardening_lead",
          speed=choice("How fast the ransomware works", "fast", slow="Slow and careful", normal="Typical", fast="Fast"))
def ransomware(ctx: Any, speed: str) -> None:
    rng, files = random.Random(9), 48000
    rate = {"slow": 8, "normal": 45, "fast": 160}[speed]  # files per second
    usual = [data.poisson(rng, 1.2) for _ in range(3600)]
    for i in range(1200, 1260):
        usual[i] = 70  # an approved photo export: busy, but the files stay readable
    ctx.step("signal_monitor", "endpoint_watcher", f"Learned one normal hour on the shared drive: usually 1 or 2 files changed per second, and {max(usual)} during a photo export.")
    approved = ctx.approve("Arm the kill switch on the shared drive", "When many files become unreadable within seconds, the computer doing it is cut off "
                           "automatically. You approve this in advance, because there is no time to ask during an attack.")
    start, limit = 60, 25  # unreadable files within the last 5 seconds
    minutes = files / rate / 60
    cut_off = None
    locked, recent, path = 0, [], []
    for second in range(0, 60 * 60):
        new = min(files - locked, max(0, round(rng.gauss(rate, rate * .15)))) if second >= start and not (approved and cut_off and second >= cut_off) else 0
        locked += new
        recent = (recent + [new])[-5:]
        if cut_off is None and sum(recent) >= limit:
            cut_off = second + 2  # two seconds to carry it out
        path.append(locked)
    without = [0 if s < start else min(files, (s - start) * rate) for s in range(len(path))]
    found = (cut_off or 0) - 2 - start
    ctx.step("signal_monitor", "endpoint_watcher", f"Ransomware started, at about {rate} files per second. The photo export never raised an alarm, because its files stayed readable.")
    if approved:
        ctx.step("hardening_lead", "spread_blocker", f"Detected after {count(found + 1, 'second')} and cut off 2 seconds later.")
    end = min(len(path) - 1, int(start + files / rate * 1.15))
    marks = sorted({round(i * end / 40) for i in range(41)})
    ctx.show("line", "Files locked by the ransomware", x="Minutes", y="Files",
             series=([{"name": "With kill switch", "points": [[round(s / 60, 2), path[s]] for s in marks]}] if approved else [])
             + [{"name": "Without", "points": [[round(s / 60, 2), without[s]] for s in marks]}])
    ctx.result(f"{files - path[-1]:,} of {files:,} files were saved." if approved else f"The kill switch was not armed. All {files:,} files were locked in {minutes:.0f} minutes.",
               {"Files locked": f"{path[-1]:,}", "Without it": f"{files:,} in {minutes:.0f} min" if minutes >= 1 else f"{files:,}",
                "Time to detect": f"{found + 1} s" if approved else "Not armed"},
               f"Restore the {path[-1]:,} locked files from backup, then put the computer through the healing loop." if approved
               else "Arm the kill switch. During the attack, nobody could have answered in time.")


# ------------------------------------------------------------------ Self-heal

@use_case("healing-loop", "heal", "Self-Healing Recovery Loop",
          "Many attackers come back because something was left behind. Repair, check, and repeat until the check proves it.",
          "recovery_lead",
          target=choice("System to heal", "FIN-SRV-02", **{"FIN-SRV-02": "Payment server", "m.silva": "Hijacked mailbox", "FIN-WS-07": "Finance workstation"}))
def healing_loop(ctx: Any, target: str) -> None:
    env = Environment(ctx.company)
    is_account = env.data["assets"][target]["type"] == "account"

    def call(tool: str, /, **args: str) -> Any:
        return CATALOG[tool].run(env, **args)

    call("disable_account" if is_account else "isolate_host", target=target, reason="Under attack")
    ctx.step("containment_lead", "account_protector" if is_account else "host_protector", f"{target} was already cut off in the Protect phase. It stays so while it is repaired.")
    history, rounds, also = [], 0, []
    repair = ("Reset the password and end all sessions", "reset_credentials") if is_account else ("Remove the malware", "clean_host")
    todo: list[tuple[str, str, dict[str, str]]] = [(repair[0], repair[1], {})]
    while rounds < 3:
        rounds += 1
        for title, tool, extra in todo:
            if not ctx.approve(f"{title} on {target}", f"Round {rounds} of the healing loop."):
                ctx.result(f"Stopped in round {rounds}: a person said no.", {"Rounds": str(rounds), "Healed": "No"},
                           f"{target} stays cut off until someone decides how to repair it.")
                return
            call(tool, target=target, reason="Healing loop", **extra)
            history.append([str(rounds), title, "Done"])
            ctx.step("recovery_lead", "credential_restorer" if is_account else "system_repairer", f"{title}: done.")
        check = call("verify_repair", target=target)
        history.append([str(rounds), "Check the repair", "Passed" if check["passed"] else "Failed"])
        ctx.step("repair_verifier", "repair_checker", f"Round {rounds} check: {'passed' if check['passed'] else 'FAILED'}. {check['detail']}",
                 tone="good" if check["passed"] else "bad")
        if check["passed"]:
            break
        hidden = [i for i in call("list_persistence", target=target) if "signed" not in i]
        ctx.step("investigator", "process_analyst", f"Looked for what survived, and found: {hidden[0]}.")
        item = hidden[0].split(" (")[0]
        others = also = [t for t in call("find_persistence", name=item) if t != target]
        ctx.step("threat_hunter", "hidden_item_hunter", f"Searched every system for it. Also on: {', '.join(others)}." if others else "Searched every system for it. Nowhere else.")
        todo = [(f"Remove '{item}'", "remove_persistence", {"item": item})]
    healed = env.checks[target]
    ctx.show("table", "The healing loop", columns=["Round", "Step", "Result"], rows=history)
    if healed and not is_account and ctx.approve(f"Reconnect {target}", "Its repair check has passed."):
        call("reconnect_host", target=target, reason="Check passed")
        ctx.step("repair_verifier", "service_restorer", f"{target} is back in service.")
    waiting = target in env.contained
    ctx.result(f"{target} is healed after {count(rounds, 'round')}" + (", but is still cut off." if waiting else ", and back in service.") if healed
               else f"{target} is not healed after {rounds} rounds. A person takes over.",
               {"Rounds": str(rounds), "Failed checks on the way": str(sum(r[2] == "Failed" for r in history)), "Healed": "Yes" if healed else "No"},
               f"Heal {', '.join(also)} as well. The same hidden item is there." if also
               else f"Keep watching {target} for a few days, in case the attacker tries again.")


@use_case("self-tuning", "heal", "Self-Tuning Detection Rules",
          "A missed attack step needs a new rule, but a noisy rule gets switched off. Let the system write, test and improve its own.",
          "detection_engineer",
          step=choice("Attack step that was missed", "lsass", lsass="Passwords stolen from memory", mail="Hidden mail forwarding",
                      beacon="Computer calling the attacker"))
def self_tuning(ctx: Any, step: str) -> None:
    phrase = {"lsass": "Non-system process", "mail": "New mail rule", "beacon": "repeating every"}[step]
    technique = {"lsass": "T1003.001", "mail": "T1114.003", "beacon": "T1071.001"}[step]
    env = Environment(ctx.company)
    logs = env.data["logs"]
    missed = [e for e in logs if phrase in e["event"]]
    example = missed[0]
    text = ENTITY.sub(" ", example["event"]).lower()
    words = [w for w in dict.fromkeys(re.findall(r"[a-z][a-z.\-]{3,}", text)) if not re.search(r"rundll32|invoice|ledger", w)]
    ctx.step("detection_engineer", "gap_finder", f"Missed event: {example['event']}")
    ctx.step("detection_engineer", "gap_finder", f"Left out names, addresses and numbers, which the attacker can change. {len(words)} words describe the behavior.")

    def noise(match: list[str]) -> int:
        return sum(matches({"source": example["source"], "match": match}, e) for e in logs if e not in missed)

    chosen = [max(words, key=noise)]
    rows = [["1", " + ".join(chosen), str(len(missed)), str(noise(chosen))]]
    while noise(chosen) and len(chosen) < 5:
        better = min((w for w in words if w not in chosen), key=lambda w: noise([*chosen, w]))
        if noise([*chosen, better]) == noise(chosen):
            break
        chosen.append(better)
        rows.append([str(len(rows) + 1), " + ".join(chosen), str(len(missed)), str(noise(chosen))])
    ctx.step("detection_engineer", "rule_writer", f"Wrote a broad first version" + (f", then improved it {count(len(rows) - 1, 'time')}." if len(rows) > 1 else ". It needed no improvement."))
    ctx.step("detection_engineer", "rule_tester", f"Replayed every version on {len(logs):,} past events.")
    ctx.show("bars", "False alarms per version", unit="", items=[{"label": f"Version {r[0]}", "value": int(r[3])} for r in rows])
    ctx.show("table", "How the rule improved itself", columns=["Version", "Event must contain", "Attack steps caught", "False alarms"], rows=rows,
             highlight=len(rows) - 1)
    name = f"Self-tuned rule: {USE_CASES['self-tuning'].options['step']['choices'][step].lower()}"
    CATALOG["draft_detection_rule"].run(env, name=name, technique=technique, source=example["source"], match=" | ".join(chosen))
    replay = CATALOG["replay_rule"].run(env, name=name)
    approved = ctx.approve("Turn on the new rule", f"It catches {replay['matches']} event(s) in {replay['events_checked']:,}, with {rows[-1][3]} false alarms.")
    if approved:
        CATALOG["deploy_detection_rule"].run(env, target=name, reason="Replay was clean")
        ctx.step("detection_engineer", "rule_tester", "The rule is active on the simulated system.")
    story = f"From {int(rows[0][3]):,} false alarms to {rows[-1][3]} in {len(rows)} versions" if len(rows) > 1 else f"The first version had {rows[0][3]} false alarms"
    ctx.result(story + (", and the rule is on." if approved else ". It was not turned on."),
               {"Attack steps caught": f"{len(missed)} of {len(missed)}", "False alarms": rows[-1][3], "Events tested": f"{len(logs):,}"},
               "Keep measuring it. One day of logs is a short test, so check it against a month before relying on it.")


# ------------------------------------------------------------------ Manage

@use_case("executive-report", "manage", "Executive and Compliance Reporting",
          "After an incident, leaders want answers and regulators set deadlines in hours. Write the report from the evidence, not from memory.",
          "soc_reporter",
          audience=choice("Report for", "board", board="Board", regulator="Legal and compliance"))
def executive_report(ctx: Any, audience: str) -> None:
    env = Environment(ctx.company)
    ctx.step("soc_reporter", "metrics_analyst", "Worked the demo case ALERT-1001 with scripted AI replies, and collected its evidence and approvals.")
    case = work_case("ALERT-1001", ctx.charter, ctx.specs, env, log=lambda _: None)
    approvals = [e for e in case.audit if e["event"] == "approval"]
    checks = [e["result"]["passed"] for e in case.evidence.values() if e["tool"] == "verify_repair"]
    first = next(e for e in env.data["logs"] if "Invoice_8841.docm received" in e["event"])
    entered, seen = datetime.fromisoformat(first["time"]), datetime.fromisoformat(case.alert["time"])
    hosts = sorted({a["target"] for a in env.actions if a["action"] == "isolate_host"})
    failed = checks.count(False)
    ctx.step("soc_manager", "evidence_auditor", f"Checked {len(case.evidence)} pieces of evidence and {len(approvals)} approved actions.")
    ctx.show("metrics", "The case in figures", items=[
        {"label": "Time to detect", "value": f"{(seen - entered).seconds // 60} min {(seen - entered).seconds % 60} s"},
        {"label": "Systems affected", "value": str(len(hosts))}, {"label": "Actions approved", "value": str(len(approvals))},
        {"label": "Failed repair checks", "value": str(failed)}],
             note="In this report, the demo approved every action automatically.")
    lines = ["# Security incident report", "", f"Case {case.alert_id}, {seen:%d %B %Y}. Based on synthetic data.", "", "## What happened", "",
             "A finance employee opened a fake invoice. The attacker stole their password and reached the payment server. "
             f"In total, {len(hosts)} computers were affected: {', '.join(hosts)}.", "",
             "## What was done", "",
             f"All {len(hosts)} computers were cut off, repaired and checked. {count(failed, 'repair check')} failed, so the repair was repeated until every check passed. "
             f"All {len(approvals)} actions were approved before they ran. In this demo, the approvals were automatic.", "", "## What it means", "",
             "Payments were paused while the server was repaired. Whether payment or personal data was taken is not yet confirmed.", "", "## What we ask for", "",
             "- Confirm whether personal data was on the payment server", "- Support blocking macros in files from the internet, which is how the attacker got in"]
    if audience == "regulator":
        rules = [("CERT-In, India", "6 hours", timedelta(hours=6)), ("NIS2 early warning, EU", "24 hours", timedelta(hours=24)),
                 ("GDPR, if personal data was affected", "72 hours", timedelta(hours=72))]
        rows = [[n, t, f"{seen + d:%d %b, %H:%M} UTC"] for n, t, d in rules]
        ctx.step("soc_reporter", "metrics_analyst", "Worked out possible deadlines, counted from the first alert.")
        ctx.show("table", "Possible reporting deadlines", columns=["Rule", "Time allowed", "Report by"], rows=rows,
                 note="Legal must confirm which rules apply and when the clock started. This is not legal advice.")
        lines += ["", "## Possible reporting deadlines", "", *(f"- {r[0]}: {r[2]}" for r in rows), "", "Legal must confirm which rules apply and when the clock started."]
    ctx.step("soc_reporter", "lesson_recorder", "Wrote the report, using only facts that have evidence.")
    ctx.show("document", "Report", text="\n".join(lines), filename=f"{case.alert_id}-{audience}-report.md")
    ctx.result("The report is ready. Its figures come from the case file and the logs.",
               {"Evidence checked": str(len(case.evidence)), "Open questions": "1"},
               "Confirm whether personal data was on the payment server. The reporting duties depend on it." if audience == "regulator"
               else "Approve blocking macros in files from the internet. That is how the attacker got in.")


@use_case("workload-forecast", "manage", "SOC Workload and Capacity Forecast",
          "Overloaded teams miss attacks. See the overload coming, and remove the noise before it arrives.",
          "soc_reporter",
          analysts=choice("Analysts on duty", "6", **{"5": "5", "6": "6", "7": "7", "8": "8"}))
def workload_forecast(ctx: Any, analysts: str) -> None:
    days, counts = data.workload()
    capacity = int(analysts) * 30
    ctx.step("soc_reporter", "metrics_analyst", f"Read the number of alerts on each of the last {len(days)} working days.")

    def forecast(ds: list[Any], ys: list[int], ahead: int) -> list[float]:
        slope, start = statistics.linear_regression(range(len(ys)), ys)
        ratio = {w: statistics.mean(y / (start + slope * i) for i, (d, y) in enumerate(zip(ds, ys)) if d.weekday() == w) for w in range(5)}
        coming = data.workdays(ahead, ds[-1] + timedelta(days=ahead // 5 * 7))
        return [(start + slope * (len(ys) + i)) * ratio[d.weekday()] for i, d in enumerate(coming)]

    test = forecast(days[:-10], counts[:-10], 10)
    error = statistics.mean(abs(a - b) / b for a, b in zip(test, counts[-10:]))
    ctx.step("soc_reporter", "metrics_analyst", f"Tested the forecast on the last 10 days, which it had not seen. It was off by {error:.0%} on average.")
    ahead = forecast(days, counts, 10)
    coming = data.workdays(10, days[-1] + timedelta(days=14))
    past = [[f"{d:%d %b}", c] for d, c in zip(days[-15:], counts[-15:])]
    ctx.show("line", "Alerts per working day", x="Day", y="Alerts",
             series=[{"name": "Measured", "points": past},
                     {"name": "Forecast", "points": [past[-1]] + [[f"{d:%d %b}", round(v)] for d, v in zip(coming, ahead)], "dashed": True}],
             limit={"value": capacity, "label": f"Team capacity: {capacity}"}, note="Assumption: one analyst can handle 30 alerts a day.")
    over = [d for d, v in zip(coming, ahead) if v > capacity]
    noisy = sorted(((r, s) for r, s in data.NOISY_RULES.items() if r != "Everything else"), key=lambda r: -r[1])
    ctx.show("bars", "Where the alerts come from", unit="%", items=[{"label": r, "value": round(100 * s)} for r, s in data.NOISY_RULES.items()])
    cut, tuned = 0.0, []
    for rule, share in noisy:
        if not any(v * (1 - cut) > capacity for v in ahead):
            break
        cut += share * 0.8
        tuned.append(rule)
    still = sum(v * (1 - cut) > capacity for v in ahead)
    ctx.step("detection_engineer", "gap_finder", f"Tuning {count(len(tuned), 'noisy rule')} would bring overloaded days from {len(over)} to {still}." if tuned else "No tuning needed.")
    ctx.result(f"{len(over)} of the next 10 working days will be overloaded." if over else "The team can handle the next 10 working days.",
               {"Overloaded days": f"{len(over)} of 10", "Busiest day": f"{max(ahead):.0f} alerts", "Forecast error": f"{error:.0%}",
                "After tuning": f"{still} of 10"},
               f"Tune the rule {' and the rule '.join(f'“{t}”' for t in tuned)} before {over[0]:%d %B}. This assumes that tuning removes 80% of a rule's alerts." if tuned
               else "Use the spare time to hunt for attacks that raised no alert.")
