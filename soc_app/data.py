"""Extra synthetic data for the use cases, about the same made-up company as data/environment.json.

Everything is seeded, so a demo gives the same result each time. Values marked as assumptions are
shown as such in the application.
"""

import math
import random
from datetime import date, timedelta
from typing import Any

Company = dict[str, Any]
LAST_DAY = date(2026, 12, 14)  # the day before the attacks in environment.json


def workdays(count: int, last: date = LAST_DAY) -> list[date]:
    days, day = [], last
    while len(days) < count:
        if day.weekday() < 5:
            days.append(day)
        day -= timedelta(days=1)
    return days[::-1]


def people(company: Company) -> list[tuple[str, str]]:
    """Accounts of people, with their department."""
    return [(n, a["department"]) for n, a in company["assets"].items() if a["type"] == "account"]


# --- Monitor: how each account behaved on the last 30 working days ---

METRICS = {"sent_mb": "Data sent (MB)", "failed": "Failed sign-ins", "night_min": "Minutes active at night"}
EARLY_SIGNS = {"n.petrov": "sent_mb", "m.silva": "failed"}  # what was planted, to mark the result against


def behavior(company: Company, seed: int = 7) -> tuple[list[date], dict[str, dict[str, list[float]]]]:
    rng, days = random.Random(seed), workdays(30)
    history: dict[str, dict[str, list[float]]] = {}
    for user, department in people(company):
        usual = rng.choice([60, 120, 200, 350]) if rng.random() < 0.9 else 1500  # some people always send a lot
        sent, failed, night = [], [], []
        for i in range(len(days)):
            month_end = 4 if department == "Finance" and i >= 28 else 1  # busy for all of Finance, and harmless
            sent.append(round(usual * month_end * rng.lognormvariate(0, 0.18)))
            failed.append(sum(rng.random() < 0.12 for _ in range(4)))
            night.append(rng.randrange(0, 12))
        history[user] = {"sent_mb": sent, "failed": failed, "night_min": night}
    history["n.petrov"]["sent_mb"][-6:] = [290, 610, 1150, 2450, 4600, 8900]
    history["m.silva"]["failed"][-3:] = [7, 12, 21]
    return days, history


# --- Monitor: sensor check-ins every five minutes, 08:00 to 12:00 ---

def heartbeats(company: Company, seed: int = 11) -> tuple[dict[str, list[int]], dict[str, int]]:
    """Check-in minutes for each computer, and when computers were shut down normally."""
    rng = random.Random(seed)
    hosts = [n for n, a in company["assets"].items() if a["type"] in ("workstation", "server")]
    shutdowns = {h: rng.randrange(560, 680) for h in rng.sample([h for h in hosts if "-WS-" in h and h[:3] != "FIN"], 5)}
    beats = {}
    for host in hosts:
        end = 591 if host == "FIN-WS-11" else shutdowns.get(host, 720)
        beats[host] = [m for m in range(480 + rng.randrange(5), end, 5) if rng.random() > 0.03]
    return beats, shutdowns


# --- Identify: routes an attacker could take ---

NODES = [  # id, label, column, row
    ("internet", "Internet", 0, 2), ("email", "Email", 1, 1), ("vpn", "Remote access", 1, 3),
    ("fin", "Finance computers", 2, 0), ("sal", "Sales computers", 2, 1), ("hr", "HR computers", 2, 2),
    ("eng", "Engineering computers", 2, 3), ("ops", "Operations computers", 2, 4),
    ("FIN-SRV-01", "Accounting", 3, 0), ("SAL-SRV-01", "Customer records", 3, 1), ("HR-SRV-01", "Employee records", 3, 2),
    ("ENG-SRV-02", "Build server", 3, 3),
    ("FIN-SRV-02", "Payments", 4, 0), ("OPS-SRV-01", "Sign-in and directory", 4, 2), ("ENG-SRV-01", "Source code", 4, 3),
]
JEWELS = {"FIN-SRV-02": 100, "OPS-SRV-01": 100, "ENG-SRV-01": 60}  # how much it would hurt, out of 100
ROUTES = {  # chance that an attacker at the first place reaches the second (assumption)
    ("internet", "email"): .90, ("internet", "vpn"): .40,
    ("email", "fin"): .55, ("email", "sal"): .50, ("email", "hr"): .45, ("email", "eng"): .30, ("email", "ops"): .20,
    ("vpn", "sal"): .70, ("vpn", "eng"): .60, ("vpn", "ops"): .35,
    ("fin", "FIN-SRV-01"): .50, ("fin", "FIN-SRV-02"): .60, ("sal", "FIN-SRV-01"): .25, ("sal", "SAL-SRV-01"): .65,
    ("hr", "HR-SRV-01"): .70, ("eng", "ENG-SRV-02"): .60, ("eng", "ENG-SRV-01"): .45, ("ops", "OPS-SRV-01"): .50,
    ("FIN-SRV-01", "FIN-SRV-02"): .40, ("FIN-SRV-02", "OPS-SRV-01"): .45, ("HR-SRV-01", "OPS-SRV-01"): .30,
    ("SAL-SRV-01", "OPS-SRV-01"): .25, ("ENG-SRV-02", "ENG-SRV-01"): .70, ("ENG-SRV-02", "OPS-SRV-01"): .35,
}
FIXES = {  # what each fix blocks; nine in ten attempts on those routes then fail (assumption)
    "Block macros in files from the internet": [("email", w) for w in ("fin", "sal", "hr", "eng", "ops")],
    "Require a second sign-in step for remote access": [("internet", "vpn")],
    "Stop workstations logging on to finance servers": [("fin", "FIN-SRV-01"), ("fin", "FIN-SRV-02"), ("sal", "FIN-SRV-01")],
    "Keep administrator passwords off ordinary servers": [(s, "OPS-SRV-01") for s in
                                                          ("FIN-SRV-02", "HR-SRV-01", "SAL-SRV-01", "ENG-SRV-02")],
    "Limit bulk copying of source code": [("eng", "ENG-SRV-01"), ("ENG-SRV-02", "ENG-SRV-01")],
    "Install late security updates on employee records": [("hr", "HR-SRV-01")],
}


def vulnerabilities(company: Company, seed: int = 5) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    kinds = ["Outdated browser", "Missing operating system update", "Weak service password", "Old office suite",
             "Unsafe default setting", "Unpatched web component", "Outdated remote access client"]
    hosts = [(n, a) for n, a in company["assets"].items() if "criticality" in a]
    found = []
    for i in range(240):
        host, asset = rng.choices(hosts, [6 if a["type"] == "server" else 1 for _, a in hosts])[0]
        found.append({
            "id": f"V-{i + 1:03d}", "host": host, "weakness": rng.choice(kinds), "criticality": asset["criticality"],
            "severity": round(min(10, max(2, rng.gauss(6.8, 1.7))), 1),
            "exploit": round(min(.97, rng.betavariate(0.5, 6)), 3),  # few weaknesses are ever attacked
            "exposed": rng.random() < (0.3 if asset["type"] == "server" else 0.12),
        })
    return found


# --- Detect: one day of raw alerts from every security tool ---

def raw_alerts(seed: int = 3) -> list[dict[str, Any]]:
    """`real` marks alerts that belong to an attack. It is used only to mark the result."""
    rng, alerts = random.Random(seed), []

    def add(count: int, rule: str, entities: list[str], start: int, end: int, days_seen: int, weight: int,
            real: str = "") -> None:
        for _ in range(count):
            alerts.append({"minute": rng.randrange(start, end), "rule": rule, "entities": entities,
                           "days_seen": days_seen, "weight": weight, "real": real})

    add(212, "Port scan from internal host", ["SEC-SCAN-01"], 600, 660, 26, 3)
    add(64, "Backup job retried", ["OPS-SRV-03"], 60, 1380, 30, 1)
    for i in range(1, 15):
        add(rng.randrange(3, 9), "Wrong password", [f"HR-WS-{i:02d}"], 480, 1080, 24, 1)
    for i in range(1, 8):
        add(4, "Encoded PowerShell", [f"OPS-WS-{i:02d}"], 540, 1000, 28, 3)
    add(9, "Certificate about to expire", ["SAL-SRV-01"], 0, 1430, 14, 1)
    # Attack 1: each alert looks separate, but they share computers and an account
    add(6, "Office application started encoded PowerShell", ["FIN-WS-07", "a.rao"], 554, 558, 0, 6, "Payment server attack")
    add(11, "Regular connection to a new address", ["FIN-WS-07", "203.0.113.45"], 555, 590, 0, 5, "Payment server attack")
    add(8, "Regular connection to a new address", ["FIN-SRV-02", "203.0.113.45"], 576, 600, 0, 8, "Payment server attack")
    add(2, "First-ever remote logon", ["FIN-SRV-02", "a.rao"], 573, 576, 0, 7, "Payment server attack")
    add(1, "First-ever remote logon", ["FIN-WS-11", "a.rao"], 589, 590, 0, 4, "Payment server attack")
    # Attack 2 and the case only a person can decide
    add(5, "One address tried many accounts", ["198.51.100.77", "m.silva"], 815, 819, 0, 6, "Mailbox takeover")
    add(1, "New mail forwarding rule", ["m.silva", "mail-drop.example"], 826, 827, 0, 5, "Mailbox takeover")
    add(2, "Large upload to a file-sharing site", ["ENG-WS-12", "n.petrov"], 1045, 1050, 0, 6, "Source code upload")
    # Unusual, but harmless
    add(1, "New USB device", ["SAL-WS-09"], 700, 701, 0, 2)
    add(2, "New program installed", ["ENG-WS-05"], 640, 660, 1, 2)
    return sorted(alerts, key=lambda a: a["minute"])


# --- Manage: alerts per working day ---

def workload(days: int = 70, seed: int = 21) -> tuple[list[date], list[int]]:
    rng, dates = random.Random(seed), workdays(days)
    shape = [1.22, 1.05, 0.98, 0.94, 0.81]  # Monday is the busiest day
    return dates, [round((118 + 0.85 * i) * shape[d.weekday()] * rng.gauss(1, 0.06)) for i, d in enumerate(dates)]


NOISY_RULES = {"Wrong password": .31, "Port scan from internal host": .19, "Encoded PowerShell": .14,
               "Backup job retried": .09, "Everything else": .27}  # share of all alerts


def poisson(rng: random.Random, mean: float) -> int:
    limit, count, product = math.exp(-mean), 0, rng.random()
    while product > limit:
        count, product = count + 1, product * rng.random()
    return count
