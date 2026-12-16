"""Continuous monitoring: every log event is checked against every active detection rule.

This is plain code, not AI, so it can keep up with all events at no model cost. It raises
the alerts that agents then work on, and it tests new rules against past events.
"""

from typing import Any

Event = dict[str, Any]
Rule = dict[str, Any]


def matches(rule: Rule, event: Event) -> bool:
    text = event["event"].lower()
    return event["source"] == rule["source"] and all(phrase.lower() in text for phrase in rule["match"])


def watch(events: list[Event], rules: list[Rule]) -> dict[str, dict[str, Any]]:
    """Alerts in time order. Repeats of one rule on one host and user join the first alert."""
    active = [r for r in rules if r["status"] == "active"]
    alerts: dict[str, dict[str, Any]] = {}
    seen: set[tuple[Any, ...]] = set()
    for event in sorted(events, key=lambda e: e["time"]):
        for rule in active:
            key = (rule["name"], event.get("host"), event.get("user"))
            if key in seen or not matches(rule, event):
                continue
            seen.add(key)
            alerts[f"ALERT-{1001 + len(alerts)}"] = {
                "source": event["source"], "time": event["time"], "title": rule["name"],
                **{k: event[k] for k in ("host", "user") if k in event}}
    return alerts
