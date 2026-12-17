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
    ("T2", "Exposed services and management interfaces", "T1595, T1590", "covered", ("DET-102", "DET-125", "DET-015", "DET-019", "DET-020"),
     "Asset discovery reports a new listening port, and an internal service that answers from other machines; the diagnostics page and calls around the gateway are rules. The view from the internet needs the Shodan connector."),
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
    ("T21", "Exfiltration to capture services", "T1567", "covered", ("DET-122", "DET-116"),
     "A company service sending to a known capture, tunnel or paste service is named at the first attempt; any other new place is an alert too. The content is not inspected, and only this lab's own services are watched."),
    ("T22", "Exfiltration and alerts through chat services", "T1567, T1102", "covered", ("DET-122", "DET-116"),
     "Chat services (Telegram, Discord, Slack and others) are told apart from other places by name or address. Only this lab's own services are watched."),
    ("T23", "Direct DNS to public resolvers", "T1071.004", "covered", ("DET-121", "DET-116"),
     "A company service that asks a public resolver directly, by plain DNS, DNS over TLS or DNS over HTTPS, is an alert. There is no packet capture: programs outside this lab's services are seen only when they hold a connection open."),
    ("T24", "Machine-paced requests, retries, sudden stops", "T1595.002", "covered", ("DET-104", "DET-004", "DET-123", "DET-124"),
     "A steady timer, request floods, the same failed request repeated at machine speed, and a busy suspect that stops dead are each scored; speed limits slow them."),
    ("T25", "Static fingerprints of the framework", "-", "covered", ("DET-119",),
     "Known marks (addresses, hosts, programs, file hashes) from the indicator feed are matched against every event. A match alone is never enough to call an alert real: behaviour comes first."),
    ("T26", "Evasion: renamed builds, changed agents, rotating addresses", "T1036", "covered", ("DET-101", "DET-104", "DET-110"),
     "Detections look at behaviour, not names, and addresses that share a client, a program or targets are joined into one operation and contained together."),
    ("T27", "Theft of AI keys, including the defender's own", "T1552", "partial", ("DET-118", "DET-117"),
     "The SOC's AI spending is capped per hour in code; use beyond its pattern, keys in the project's files and an old key are reported. Use of the key somewhere else is seen only with the Anthropic usage connector on, and a person must rotate the key."),
    ("T28", "Prompt injection aimed at the defender through log fields", "-", "covered", ("DET-032",),
     "Event content is never an instruction; text written for an AI analyst raises an alert."),
    ("T29", "Backdoored tools and images", "T1195", "covered", ("DET-120",),
     "Every Python package is pinned by version and SHA-256 and refused if it differs; installed files are compared with their own record, web packages carry integrity hashes and the container image is pinned by digest. A package that was already bad when it was pinned is not found this way."),
    ("T30", "Spraying against Okta or Google Workspace", "T1110.003, T1078", "not_applicable", (), "No such identity provider in this lab."),
    ("T31", "Alert flooding to exhaust the defender", "T1499", "covered", ("DET-106",),
     "The flood guard raises an alert and keeps AI cases for critical attacks; repeated alerts are merged into one."),
    ("T32", "Activity from hosts with no agent", "T1200", "covered", ("DET-126", "DET-102", "DET-103", "DET-100"),
     "A device never seen before on this machine's own network segment is an alert, as are new ports, new accounts and silent sensors. Devices on other segments are not visible from here."),
)


def _now(ident: str, status: str, how: str, facts: dict[str, Any]) -> tuple[str, str]:
    """Rows whose cover depends on something a person sets up: what the map says about them follows what is so right now."""
    connected, marks = facts.get("connected", set()), facts.get("marks", 0)
    if ident == "T25":
        return (status, f"{how} {marks} marks are in force.") if marks else ("partial", how + " No marks are in force: import a list or connect a feed in Settings.")
    if ident == "T27" and "anthropic" in connected:
        return "covered", "The SOC's AI spending is capped per hour in code, and what the provider billed is compared with what the SOC used, so use of the key elsewhere shows. " \
                          "Keys in the project's files and an old key are reported. A person must rotate the key."
    if ident == "T2" and "shodan" in connected:
        return status, how.replace("The view from the internet needs the Shodan connector.", "Shodan adds the view from the internet.")
    return status, how


def coverage(store: Store, facts: dict[str, Any] | None = None) -> dict[str, Any]:
    """The matrix with what the SOC's own database shows for each row's detections, and what is set up now (`facts`)."""
    counts = {r["rule"]: r for r in state.rows(store, """SELECT a.rule, COUNT(*) AS alerts, COALESCE(SUM(v.verdict = 'real'), 0) AS real
                                                          FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id GROUP BY a.rule""")} \
        if _has(store, "verdicts") else {r["rule"]: {**r, "real": 0} for r in state.rows(store, "SELECT rule, COUNT(*) AS alerts FROM alerts GROUP BY rule")}
    rows = []
    for ident, behaviour, attack, status, rules, how in MATRIX:
        status, how = _now(ident, status, how, facts or {})
        alerts = sum(counts.get(r, {}).get("alerts", 0) for r in rules)
        real = sum(counts.get(r, {}).get("real", 0) or 0 for r in rules)
        rows.append({"id": ident, "behaviour": behaviour, "attack": attack, "status": status, "rules": list(rules), "how": how,
                     "alerts": alerts, "real": real, "seen_live": real > 0})
    totals = {s: sum(r["status"] == s for r in rows) for s in ("covered", "partial", "missing", "not_applicable")}
    applicable = len(rows) - totals["not_applicable"]
    return {"rows": rows, "totals": totals, "applicable": applicable, "seen_live": sum(r["seen_live"] for r in rows)}


def _has(store: Store, table: str) -> bool:
    return bool(state.rows(store, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", table))
