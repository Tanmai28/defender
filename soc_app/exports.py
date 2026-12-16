"""What the SOC hands to others, written in code from its own record: the detection rules as Sigma, a campaign's indicators as
STIX 2.1, and the draft of an incident report. No AI writes any of it, so every line can be traced to a stored event, alert or
action.

Alerts and events hold values the attacker chose (paths, file names, account names). Here they are quoted as data: in a STIX
pattern they are escaped, and in the report they are code, never markup.
"""

import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import yaml

from . import state
from .detection import STAGES, Rule
from .response import Refused
from .telemetry import Store
from .verify import FIDELITY

SPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://defender-soc.local")
TACTIC = {"reconnaissance": "reconnaissance", "credential_access": "credential-access", "initial_access": "initial-access",
          "persistence": "persistence", "lateral_movement": "lateral-movement", "collection": "collection", "defense_evasion": "defense-evasion"}
NOTIFY_WITHIN = 72  # hours, GDPR Article 33: from becoming aware of a personal-data breach


# --- Sigma ---

def _describe(rule: Rule) -> str:
    """A rule's explanation with the names of the fields it fills in, such as <client_address>."""
    return re.sub(r"\{(\w+)\}", lambda m: f"<{m[1]}>", rule.explain)


def _tags(rule: Rule) -> list[str]:
    """Sigma tags. Only ATT&CK has a tag namespace, so a technique from MITRE ATLAS is named in the description instead."""
    attack = re.fullmatch(r"T\d{4}(\.\d{3})?", rule.technique)
    return [f"attack.{TACTIC.get(rule.stage, rule.stage)}", *([f"attack.{rule.technique.lower()}"] if attack else [])]


def _reference(technique: str) -> dict[str, str]:
    """Where a technique is described: MITRE ATLAS for attacks on AI systems (AML.T...), MITRE ATT&CK for the rest."""
    if technique.startswith("AML."):
        return {"source_name": "mitre-atlas", "external_id": technique, "url": f"https://atlas.mitre.org/techniques/{technique}"}
    return {"source_name": "mitre-attack", "external_id": technique, "url": f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"}


def _selection(where: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """A rule's `where` as a Sigma log source and selection."""
    component = where.get("component")
    source = {"product": "defender_soc", **({"service": component} if isinstance(component, str) else {})}
    return source, {k: v for k, v in where.items() if k != "component" or not isinstance(component, str)}


def _base(rule: Rule, name: str, title: str, where: dict[str, Any], today: str, words: list[str] | None = None,
          phrases: list[str] | None = None) -> dict[str, Any]:
    source, selection = _selection(where)
    fidelity = FIDELITY.get(rule.id)
    detection: dict[str, Any] = {"selection": selection or {"kind|exists": True}}
    parts, note = ["selection"], ""
    if words:
        detection["keywords"] = {"|all": list(words)}
        parts.append("keywords")
    if phrases:  # a list of plain texts is a keyword search in Sigma: any one of them
        detection["phrases"] = list(phrases)
        parts.append("phrases")
        note = (" The SOC looks for the phrases as whole words in the path, query, browser name, user name and file name, with URL encoding"
                " undone; a keyword search is the nearest that Sigma has.")
    if not _tags(rule)[1:]:
        note += f" Technique: {rule.technique}" + (" (MITRE ATLAS)." if rule.technique.startswith("AML.") else ".")
    detection["condition"] = " and ".join(parts)
    return {"title": title, "id": str(uuid.uuid5(SPACE, f"sigma/{name}")), "name": name,
            "status": "stable" if rule.status == "active" else "experimental",
            "description": _describe(rule) + (f" Reliability of a match by itself: {fidelity[0]} of 100. {fidelity[1]}" if fidelity else "") + note,
            "author": "Defender SOC, from soc_app/detections.yaml", "date": today,
            "tags": _tags(rule), "logsource": source, "detection": detection, "level": rule.severity}


def sigma_rule(rule: Rule, today: str | None = None) -> list[dict[str, Any]]:
    """One of the SOC's rules as Sigma documents: a rule, and a correlation where the rule counts or orders events."""
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    name = rule.id.lower().replace("-", "_")
    if rule.kind == "match":
        return [_base(rule, name, rule.name, rule.where, today, rule.words, rule.any_words)]
    common = {"status": "stable" if rule.status == "active" else "experimental", "author": "Defender SOC, from soc_app/detections.yaml", "date": today,
              "tags": _tags(rule)}
    if rule.kind == "threshold":
        events = _base(rule, f"{name}_events", f"{rule.name}: the events counted", rule.where, today, rule.words)
        kind = "value_count" if rule.distinct else "value_sum" if rule.sum else "event_count"
        condition = {"gte": rule.at_least, **({"field": rule.distinct or rule.sum} if rule.distinct or rule.sum else {})}
        return [events, {"title": rule.name, "id": str(uuid.uuid5(SPACE, f"sigma/{name}")), "name": name, **common, "description": _describe(rule),
                         "correlation": {"type": kind, "rules": [events["name"]], "group-by": [rule.key], "timespan": f"{rule.within}s",
                                         "condition": condition}, "level": rule.severity}]
    first, within, most = rule.first.get("where", {}), int(rule.first.get("within", rule.within) or 0), int(rule.first.get("at_least", 1))
    before = _base(rule, f"{name}_first", f"{rule.name}: what comes first", first, today)
    after = _base(rule, f"{name}_then", f"{rule.name}: what follows", rule.then, today)
    docs, earlier = [before, after], before["name"]
    if most > 1:
        earlier = f"{name}_first_count"
        docs.append({"title": f"{rule.name}: enough of what comes first", "id": str(uuid.uuid5(SPACE, f"sigma/{earlier}")), "name": earlier, **common,
                     "correlation": {"type": "event_count", "rules": [before["name"]], "group-by": [rule.key], "timespan": f"{within}s",
                                     "condition": {"gte": most}}, "level": rule.severity})
    docs.append({"title": rule.name, "id": str(uuid.uuid5(SPACE, f"sigma/{name}")), "name": name, **common, "description": _describe(rule),
                 "correlation": {"type": "temporal_ordered", "rules": [earlier, after["name"]], "group-by": [rule.key], "timespan": f"{within}s"},
                 "level": rule.severity})
    return docs


def sigma(rules: list[Rule]) -> str:
    """Every rule as one Sigma file with several documents. Draft rules are marked experimental."""
    docs = [d for r in rules for d in sigma_rule(r)]
    head = ("# Sigma rules written from the Defender SOC's own detection rules (soc_app/detections.yaml and rules deployed since).\n"
            "# Log source: the SOC's events, one JSON object each; `service` is the component that sent the event.\n"
            "# Rules that count or order events use Sigma correlations (specification 2.0).\n")
    return head + yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True, width=140, explicit_start=True)


# --- STIX 2.1 ---

def _when(text: str | None = None) -> str:
    moment = datetime.fromisoformat(text) if text else datetime.now(timezone.utc)
    moment = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stix_id(kind: str, name: str) -> str:
    return f"{kind}--{uuid.uuid5(SPACE, f'{kind}/{name}')}"


def stix(store: Store, detector: Any, campaign: str) -> dict[str, Any]:
    """A campaign's indicators as a STIX 2.1 bundle: the addresses and planted files, the techniques, and how they relate.
    Only for a campaign with an alert rated real: an address is not called malicious on a guess."""
    found = detector.campaign(campaign)
    if found is None:
        raise Refused(f"There is no campaign {campaign}.")
    alerts = state.rows(store, """SELECT a.id, a.rule, a.name, a.technique, a.stage, a.subjects, v.verdict, v.confidence FROM alerts a
                                  LEFT JOIN verdicts v ON v.alert = a.id WHERE a.campaign = ? ORDER BY a.number""", campaign)
    real = [a for a in alerts if a["verdict"] == "real"]
    if not real:
        raise Refused("No alert of this campaign is rated real, so there is nothing to share as an indicator.")
    now, first, last = _when(), _when(found["first_time"]), _when(found["last_time"] or found["first_time"])
    confidence = max(a["confidence"] or 0 for a in real)
    common = {"spec_version": "2.1", "created": now, "modified": now}
    me = {"type": "identity", "id": _stix_id("identity", "defender-soc"), **common, "name": "Defender SOC", "identity_class": "system"}
    group = {"type": "campaign", "id": _stix_id("campaign", campaign), **common, "created_by_ref": me["id"], "name": campaign,
             "description": f"{len(real)} alert(s) rated real. Stages reached: {', '.join(STAGES.get(s, s) for s in found['stages'])}.",
             "first_seen": first, "last_seen": last}
    objects: list[dict[str, Any]] = [me, group]
    subjects = {s for a in real for s in json.loads(a["subjects"])}
    for subject in sorted(subjects):
        kind, _, value = subject.partition(":")
        if kind == "address":
            try:
                family = "ipv6-addr" if ipaddress.ip_address(value).version == 6 else "ipv4-addr"
            except ValueError:
                continue
            pattern, name = f"[{family}:value = '{_literal(value)}']", f"Address in {campaign}"
        elif kind == "file":
            pattern, name = f"[file:name = '{_literal(value.rsplit('/', 1)[-1])}']", f"File planted in {campaign}"
        else:
            continue  # accounts are the victims, and a client id means nothing outside this gateway
        indicator = {"type": "indicator", "id": _stix_id("indicator", f"{campaign}/{subject}"), **common, "created_by_ref": me["id"], "name": name,
                     "indicator_types": ["malicious-activity"], "pattern": pattern, "pattern_type": "stix", "valid_from": first,
                     "confidence": confidence}
        objects += [indicator, {"type": "relationship", "id": _stix_id("relationship", f"{indicator['id']}/indicates"), **common,
                                "relationship_type": "indicates", "source_ref": indicator["id"], "target_ref": group["id"]}]
    for technique in sorted({a["technique"] for a in real if a["technique"]}):
        names = sorted({a["name"] for a in real if a["technique"] == technique})
        pattern = {"type": "attack-pattern", "id": _stix_id("attack-pattern", technique), **common, "name": f"{technique}: {'; '.join(names)}"[:200],
                   "external_references": [_reference(technique)]}
        objects += [pattern, {"type": "relationship", "id": _stix_id("relationship", f"{campaign}/uses/{technique}"), **common,
                              "relationship_type": "uses", "source_ref": group["id"], "target_ref": pattern["id"]}]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(SPACE, f'bundle/{campaign}/{now}')}", "objects": objects}


# --- The incident report ---

def code(text: Any) -> str:
    """Text the attacker may have chosen, as inline code: it cannot become a heading, a link or a picture."""
    clean = " ".join(str(text if text is not None else "").replace("`", "'").split())
    return f"`{clean[:300]}`" if clean else ""


def _clock(text: str | None) -> str:
    return _when(text)[:19].replace("T", " ") + " UTC" if text else "not recorded"


def _span(seconds_: float | None) -> str | None:
    if seconds_ is None:
        return None
    return f"{seconds_:.1f} seconds" if seconds_ < 120 else f"{seconds_ / 60:.1f} minutes" if seconds_ < 7200 else f"{seconds_ / 3600:.1f} hours"


def _target(row: dict[str, Any]) -> str:
    """What an action or a request is about: its target, and the weak point where it closes one."""
    try:
        weakness = json.loads(row.get("args") or "{}").get("weakness_id", "")
    except ValueError:
        weakness = ""
    return code(f"{row['target']} {weakness}".strip())


def report(store: Store, detector: Any, campaign: str, responder: Any = None, attackers: set[str] | None = None) -> str:
    """The draft of an incident report for one campaign, as Markdown. Facts from the record only; what a person must add or
    decide is said so."""
    found = detector.campaign(campaign)
    if found is None:
        raise Refused(f"There is no campaign {campaign}.")
    alerts = state.rows(store, """SELECT a.*, v.verdict, v.confidence, v.time AS judged FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                  WHERE a.campaign = ? ORDER BY a.number""", campaign)
    actions = state.rows(store, "SELECT * FROM actions WHERE campaign = ? ORDER BY number", campaign)
    requests = state.rows(store, "SELECT * FROM requests WHERE campaign = ? ORDER BY number", campaign)
    has = lambda table: bool(state.rows(store, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", table))  # noqa: E731
    predictions = state.rows(store, "SELECT * FROM predictions WHERE campaign = ? AND rank = 1 ORDER BY number", campaign) if has("predictions") else []
    checks = state.rows(store, "SELECT * FROM checks WHERE campaign = ? ORDER BY number", campaign) if has("checks") else []
    real = [a for a in alerts if a["verdict"] == "real"]
    first_event = min((a["first_time"] for a in alerts if a["first_time"]), default=found["first_time"])
    detected = min((a["created"] for a in alerts), default=None)
    aware = min((state.seconds(a["judged"]) for a in real if a["judged"]), default=None)
    contained = min((state.seconds(a["time"]) for a in actions if a["outcome"] == "done" and
                     a["action"] in ("block_indicator", "disable_account", "isolate_host", "block_behavior", "force_recheck")), default=None)
    proven = [a for a in actions if a["action"] == "verify_repair" and a["outcome"] == "done" and '"passed": true' in (a["result"] or "")]
    start = state.seconds(first_event) if first_event else None
    subjects = found["subjects"]
    addresses = state.addresses(subjects)

    took = lambda value, after, never: f"{_span(value)} {after}" if value is not None else never  # noqa: E731

    out = [f"# Incident report: {campaign}", "",
           f"_Draft written by the SOC from its own record on {_clock(state.stamp())}. Every figure comes from a stored event, alert or action. "
           "A person completes the parts marked so, and decides what is sent to whom._", "",
           "## Summary", "",
           f"- **Severity:** {found['severity']}",
           f"- **Status:** {found['status']}",
           f"- **First sign:** {_clock(first_event)}",
           f"- **Last activity:** {_clock(found['last_time'])}",
           f"- **How far it got:** {STAGES.get(found['furthest'], found['furthest']) if found.get('furthest') else 'not known'} "
           f"(stages seen: {', '.join(STAGES.get(s, s) for s in found['stages'])})",
           f"- **Alerts:** {len(alerts)}; {len(real)} rated real, {sum(a['verdict'] == 'unsure' for a in alerts)} not clear, "
           f"{sum(a['verdict'] == 'false_alarm' for a in alerts)} false alarms",
           f"- **Came from:** {', '.join(code(a) for a in addresses) or 'no address recorded'}",
           f"- **Accounts named:** {', '.join(code(u) for u in state.users(subjects)) or 'none'}",
           f"- **Time to detect:** {took(detected - start if detected and start else None, 'after the first event', 'not detected')}",
           f"- **Time to contain:** {took(contained - detected if contained and detected else None, 'after the first alert', 'not contained yet')}",
           f"- **Repairs proven by a check:** {len(proven)}", ""]

    out += ["## What the attacker did", "", "| Time (UTC) | Stage | Rule | Technique | Verdict | What was seen |", "|---|---|---|---|---|---|"]
    for a in alerts:
        verdict = f"{(a['verdict'] or 'not judged').replace('_', ' ')}" + (f" ({a['confidence']})" if a["confidence"] is not None else "")
        times = f" ×{a['hits']}" if a["hits"] > 1 else ""
        out.append(f"| {_clock(a['first_time'])[:19]} | {STAGES.get(a['stage'], a['stage'])} | {a['rule']} {a['name']} | {a['technique'] or ''} | {verdict} | "
                   f"{code(a['explanation'])}{times} |")
    out.append("")

    out += ["## What the SOC did", ""]
    if actions:
        out += ["| Time (UTC) | Who | Action | Target | Approved by | Outcome |", "|---|---|---|---|---|---|"]
        out += [f"| {_clock(a['time'])[:19]} | {a['actor']} | {a['action'].replace('_', ' ')} | {_target(a)} | {a['approved_by']} | {a['outcome']} |"
                for a in actions]
    else:
        out.append("Nothing was changed for this campaign.")
    out.append("")

    if predictions:
        out += ["## What was predicted", "", "| Time (UTC) | After | Most likely next | Likelihood | What came | Closed in advance |", "|---|---|---|---|---|---|"]
        from .predict import BY_ID
        for p in predictions:
            closed = "; ".join(f"{h.get('what', '')}: {h.get('outcome', '')}" for h in json.loads(p["hardening"] or "[]") if h.get("what")) or "nothing"
            out.append(f"| {_clock(p['time'])[:19]} | {BY_ID[p['after_step']].title if p['after_step'] in BY_ID else p['after_step']} | "
                       f"{BY_ID[p['step']].title} | {round(100 * p['probability'])}% | {p['status'].replace('_', ' ')} | {closed} |")
        out.append("")

    asked = [r for r in requests if r["status"] in ("waiting", "approved", "denied")]
    if asked or checks:
        out += ["## What people were asked", ""]
        for r in asked:
            decided = f" at {_clock(r['decided'])[:19]}" if r["decided"] else ""
            out.append(f"- {_clock(r['created'])[:19]}: {r['actor']} asked to {r['action'].replace('_', ' ')} {_target(r)}. {r['why']} "
                       f"**{r['status'].capitalize()}**{decided}.")
        out += [f"- {_clock(c['created'])[:19]}: the application's owner was asked: {code(c['question'])} "
                f"**{(c['answer'] or c['status']).capitalize()}**. {c['outcome'] or ''}" for c in checks]
        out.append("")

    out += ["## Effect on customers", ""]
    if start is not None:
        end = state.seconds(found["last_time"] or first_event) + 60
        hostile = set(addresses) | (attackers or set())
        served = refused = down = 0
        for r in state.rows(store, """SELECT client_address AS address, json_extract(data, '$.outcome') AS outcome, status, COUNT(*) AS n FROM events
                                      WHERE component = 'gateway' AND kind = 'request' AND time >= ? AND time <= ? GROUP BY 1, 2, 3""",
                            state.stamp(start), state.stamp(end)):
            if r["address"] in hostile:
                continue
            outcome = str(r["outcome"] or "")
            if outcome.startswith(("blocked", "rate limited", "virtual patch")):
                refused += r["n"]
            elif outcome != "forwarded" or (r["status"] or 0) >= 500:
                down += r["n"]
            else:
                served += r["n"]
        total = served + refused + down
        out.append(f"While the attack ran, other addresses sent {total} requests: {served} were served, {refused} were refused by a block or limit, "
                   f"and {down} found a service unavailable." if total else "No request from any other address was recorded while the attack ran.")
    records = [a for a in alerts if a["rule"] in ("DET-016", "DET-017", "DET-018")]
    out.append("")
    out.append("Customer records: " + ("; ".join(f"{a['rule']} {a['name']}: {code(a['explanation'])}" for a in records) if records else
                                       "no alert shows that the Records API was reached or that records were read in bulk."))
    out.append("")

    out += ["## Still open", ""]
    waiting = [r for r in requests if r["status"] == "waiting"]
    open_ = [f"{r['action'].replace('_', ' ')} {_target(r)} waits for a person since {_clock(r['created'])[:19]}." for r in waiting]
    if responder is not None:
        try:
            open_ += responder.unresolved()
        except Exception:  # noqa: BLE001  the infrastructure may not answer; the report says so
            open_.append("The infrastructure did not answer when its state was asked for.")
    out += [f"- {line}" for line in open_] or ["Nothing: no request waits, and nothing is still isolated, locked or unproven."]
    out.append("")

    out += ["## For a notification to an authority (draft)", "",
            "_A person decides whether this is a personal-data breach and whether a notification is due. The facts the form asks for:_", "",
            f"- **Nature of the incident:** {', '.join(sorted({a['name'] for a in real})) or 'no alert was rated real'}",
            f"- **When it began:** {_clock(first_event)}",
            f"- **When the SOC became aware (first alert rated real):** {_clock(state.stamp(aware)) if aware else 'no alert was rated real'}",
            f"- **Personal data concerned:** {'see Customer records above' if records else 'none shown by the record'}",
            f"- **Measures taken:** {len([a for a in actions if a['outcome'] == 'done' and a['actor'] != 'person'])} actions by the SOC, "
            f"{len([a for a in actions if a['outcome'] == 'done' and a['approved_by'] == 'person'])} approved by a person; {len(proven)} repairs proven"]
    if aware:
        due = datetime.fromtimestamp(aware, timezone.utc) + timedelta(hours=NOTIFY_WITHIN)
        out.append(f"- **If GDPR Article 33 applies, the authority is to be told by:** {due.strftime('%Y-%m-%d %H:%M:%S')} UTC "
                   f"({NOTIFY_WITHIN} hours after becoming aware)")
    out += ["- **Likely consequences, and the contact person:** _to be written by a person_", ""]
    return "\n".join(out)
