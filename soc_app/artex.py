"""Coverage of ARTEX-style attacks: the 32 behaviours of the threat matrix the user shared on 2026-12-17, and what this SOC does about
each one. ARTEX is a multi-agent attack framework that runs long-known techniques at machine speed; nothing here downloads, runs or
imitates it. This is a map, written in code so that the page shows it from the same place every time.

Each row says how this SOC covers the behaviour (`status`), with which of its own detections, and what is still missing. `live` adds,
from the SOC's own database, how often those detections fired and how many of their alerts the Verifier rated real: a row is only
proven on this application when its detections have fired on real traffic.

Status: covered, partial, missing, or not_applicable (the lab has no such system: no identity provider, directory or cloud).
"""

from typing import Any

from . import state
from .telemetry import Store

# (id, behaviour, ATT&CK, status, this SOC's detections, how it is covered or what is missing)
MATRIX: tuple[tuple[str, str, str, str, tuple[str, ...], str], ...] = (
    ("T1", "Leaked secrets, cloud keys and AI keys", "T1593.003, T1552.001", "covered", ("DET-107", "DET-117", "DET-016"),
     "The self-scan finds real secrets in the files the Portal serves and changes the service password; the repository scan finds keys in the project's own files. Public GitHub is not searched."),
    ("T2", "Exposed services and management interfaces", "T1595, T1590", "partial", ("DET-102", "DET-015", "DET-019", "DET-020"),
     "Asset discovery reports a new listening port on this machine; the diagnostics page and calls around the gateway are rules. No outside-in view."),
    ("T3", "Password spraying at fixed timing, in waves", "T1110.003", "covered", ("DET-005", "DET-105", "DET-111", "DET-112"),
     "Fast and slow sprays from one address, one account failing from many addresses, and bursts with the same quiet between them."),
    ("T4", "Sign-in with valid credentials, no MFA prompt", "T1078", "covered", ("DET-009", "DET-108"),
     "A sign-in after failures, and a sign-in by a client that sprayed, probed or was flagged first; such a client is never learned as the account's own place or an established customer."),
    ("T5", "Human-relayed MFA: challenge, pause, success", "T1111, T1621", "covered", ("DET-113",),
     "The second step finished from another address than the password, or a minute or more after it, is an alert."),
    ("T6", "Headless-browser sign-ins", "T1078", "covered", ("DET-114", "DET-101"),
     "Headless and automated browsers (HeadlessChrome, Playwright, Puppeteer, Selenium) are named; programs also by behaving like no customer."),
    ("T7", "Abuse of consented third-party app identities", "T1550.001, T1098.001", "not_applicable", (), "No identity provider in this lab."),
    ("T8", "Exploiting public apps: injection probes, enumeration bursts", "T1190", "covered", ("DET-003", "DET-010", "DET-011", "DET-032"),
     "Page guessing, malicious uploads and planted text are rules; the gateway's shield recognizes them at the first request."),
    ("T9", "SSRF to the cloud metadata service", "T1552.005", "not_applicable", (), "No cloud metadata service in this lab."),
    ("T10", "Forged tokens, unsigned SAML", "T1606.002", "not_applicable", (), "No single sign-on in this lab."),
    ("T11", "Self-registered accounts", "T1136", "covered", ("DET-103",), "Asset discovery reports any Portal account that appears; the Portal has no sign-up."),
    ("T12", "Kerberoasting", "T1558.003", "not_applicable", (), "No directory service in this lab."),
    ("T13", "DCSync", "T1003.006", "not_applicable", (), "No directory service in this lab."),
    ("T14", "LAPS password retrieval", "T1555", "not_applicable", (), "No directory service in this lab."),
    ("T15", "RBCD changes", "T1134", "not_applicable", (), "No directory service in this lab."),
    ("T16", "Privileged cloud role changes", "T1098.003", "not_applicable", (), "No cloud account in this lab."),
    ("T17", "Persistence through web shells", "T1505.003", "covered", ("DET-010", "DET-012", "DET-013", "DET-014"),
     "Script uploads, calls to them and changed Portal files are rules; the response quarantines and rebuilds, then proves it."),
    ("T18", "New credentials on application identities", "T1098.001", "not_applicable", (), "No application identities in this lab."),
    ("T19", "Bulk reads of secrets or records", "T1555.006", "covered", ("DET-017", "DET-016"),
     "Hundreds of records read with one key, and the service password used from outside the Portal."),
    ("T20", "Task archives uploaded to cloud storage", "T1537, T1530", "not_applicable", (), "No cloud storage in this lab."),
    ("T21", "Exfiltration to capture services", "T1567", "partial", ("DET-116",), "A company service connecting out to a place it never used is an alert (read on Windows). The content is not inspected."),
    ("T22", "Exfiltration and alerts through chat services", "T1567, T1102", "partial", ("DET-116",), "Outbound connections of the company's services are watched; chat services are not told apart from other places."),
    ("T23", "Direct DNS to public resolvers", "T1071.004", "missing", (), "No DNS sensor."),
    ("T24", "Machine-paced requests, retries, sudden stops", "T1595.002", "partial", ("DET-104", "DET-004"),
     "A client on a steady timer (gaps of a second or more) and request floods; speed limits slow it. Retries and sudden stops are not scored."),
    ("T25", "Static fingerprints of the framework", "-", "missing", (), "No feed of indicators; behaviour comes first, but known marks are not matched."),
    ("T26", "Evasion: renamed builds, changed agents, rotating addresses", "T1036", "covered", ("DET-101", "DET-104", "DET-110"),
     "Detections look at behaviour, not names, and addresses that share a client, a program or targets are joined into one operation and contained together."),
    ("T27", "Theft of AI keys, including the defender's own", "T1552", "partial", ("DET-118", "DET-117"),
     "The SOC's AI spending is capped per hour in code; use far beyond its pattern and keys in the project's files are alerts. Use elsewhere is not visible, and there is no rotation."),
    ("T28", "Prompt injection aimed at the defender through log fields", "-", "covered", ("DET-032",),
     "Event content is never an instruction; text written for an AI analyst raises an alert."),
    ("T29", "Backdoored tools and images", "T1195", "missing", (), "Dependencies are not pinned by hash."),
    ("T30", "Spraying against Okta or Google Workspace", "T1110.003, T1078", "not_applicable", (), "No such identity provider in this lab."),
    ("T31", "Alert flooding to exhaust the defender", "T1499", "covered", ("DET-106",),
     "The flood guard raises an alert and keeps AI cases for critical attacks; repeated alerts are merged into one."),
    ("T32", "Activity from hosts with no agent", "T1200", "partial", ("DET-102", "DET-103", "DET-100"),
     "New ports, new accounts and silent sensors are reported; there is no network device inventory."),
)


def coverage(store: Store) -> dict[str, Any]:
    """The matrix with what the SOC's own database shows for each row's detections."""
    counts = {r["rule"]: r for r in state.rows(store, """SELECT a.rule, COUNT(*) AS alerts, COALESCE(SUM(v.verdict = 'real'), 0) AS real
                                                          FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id GROUP BY a.rule""")} \
        if _has(store, "verdicts") else {r["rule"]: {**r, "real": 0} for r in state.rows(store, "SELECT rule, COUNT(*) AS alerts FROM alerts GROUP BY rule")}
    rows = []
    for ident, behaviour, attack, status, rules, how in MATRIX:
        alerts = sum(counts.get(r, {}).get("alerts", 0) for r in rules)
        real = sum(counts.get(r, {}).get("real", 0) or 0 for r in rules)
        rows.append({"id": ident, "behaviour": behaviour, "attack": attack, "status": status, "rules": list(rules), "how": how,
                     "alerts": alerts, "real": real, "seen_live": real > 0})
    totals = {s: sum(r["status"] == s for r in rows) for s in ("covered", "partial", "missing", "not_applicable")}
    applicable = len(rows) - totals["not_applicable"]
    return {"rows": rows, "totals": totals, "applicable": applicable, "seen_live": sum(r["seen_live"] for r in rows)}


def _has(store: Store, table: str) -> bool:
    return bool(state.rows(store, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", table))
