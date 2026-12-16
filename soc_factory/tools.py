"""The tool catalog. Connectors are simulated from data/environment.json.

To go live, replace the function bodies with SIEM/EDR/identity calls. Whether a tool
needs approval is set here, in code, so no generated agent can switch it off.
"""

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .monitor import matches, watch

MAX_HITS = 25  # log events returned by one search


class Refused(Exception):
    """A tool will not act, because a safety condition is not met."""


class Environment:
    """The simulated company. Actions change it, so a repair can really fail its check."""

    def __init__(self, data: dict[str, Any]):
        self.data = data
        self.alerts = watch(data["logs"], data["detections"])
        self.actions: list[dict[str, str]] = []
        self.draft_rules: list[dict[str, Any]] = []
        self.lessons: list[dict[str, str]] = []
        self.evidence: dict[str, Any] = {}  # the current case's evidence, set by the runtime
        self.contained: set[str] = set()    # hosts cut off and accounts disabled
        self.checks: dict[str, bool] = {}   # did the latest check pass, for everything changed
        self._hidden = copy.deepcopy(data["implants"])  # what the attacker really left behind
        self._persistence = copy.deepcopy(data["persistence"])
        self._weaknesses = copy.deepcopy(data["weaknesses"])

    @classmethod
    def load(cls, path: Path) -> "Environment":
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def unresolved(self) -> list[str]:
        """Why an incident is not finished, whatever the agents say."""
        return [*(f"{t} has not passed a repair check" for t, ok in sorted(self.checks.items()) if not ok),
                *(f"{t} is still isolated or disabled" for t in sorted(self.contained))]

    def run_tool(self, name: str, args: dict[str, str]) -> Any:
        """Run one tool on this environment. The real infrastructure's environment replaces this, never the rules around it."""
        return CATALOG[name].run(self, **args)

    def act(self, action: str, target: str, reason: str, *, change: bool = False) -> str:
        self.actions.append({"action": action, "target": target, "reason": reason})
        if change:
            self.checks[target] = False
        return f"SIMULATED: {action} on {target} completed."


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    params: dict[str, str]  # every parameter is a required string
    run: Callable[..., Any]
    needs_approval: bool = False

    def schema(self) -> dict[str, Any]:
        return function_schema(self.name, self.description, self.params)

    def check_args(self, args: Any) -> None:
        if not isinstance(args, dict) or set(args) != set(self.params):
            raise ValueError(f"{self.name} takes exactly: {', '.join(self.params) or 'no arguments'}")
        for key, value in args.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{key} must be a non-empty string")


def function_schema(name: str, description: str, params: dict[str, str]) -> dict[str, Any]:
    return {"type": "function", "function": {
        "name": name,
        "description": description,
        "parameters": {
            "type": "object",
            "properties": {k: {"type": "string", "description": v} for k, v in params.items()},
            "required": list(params),
            "additionalProperties": False,
        },
    }}


# --- Identify ---

def _get_asset(env: Environment, name: str) -> Any:
    return env.data["assets"].get(name, "Not in inventory.")


def _list_assets(env: Environment, department: str) -> Any:
    found = {n: f"{a['type']}, {a['criticality']}" for n, a in env.data["assets"].items()
             if a["department"].lower() == department.lower() and "criticality" in a}
    return found or "No such department."


def _list_weaknesses(env: Environment, target: str) -> Any:
    return [w for w in env._weaknesses if w["target"] == target] or "No known weakness."


def _get_lessons(env: Environment) -> Any:
    return env.lessons or "No lessons recorded yet."


# --- Monitor ---

def _check_sensors(env: Environment) -> Any:
    return env.data["sensors"]


def _get_baseline(env: Environment, name: str) -> Any:
    asset = env.data["assets"].get(name)
    if not asset:
        return "Not in inventory."
    return env.data["baselines"].get(name) or env.data["baselines"][asset["type"]]


def _search_logs(env: Environment, query: str) -> Any:
    words = query.lower().split()
    hits = [e for e in env.data["logs"] if all(w in " ".join(e.values()).lower() for w in words)]
    if len(hits) > MAX_HITS:
        return {"total": len(hits), "note": f"First {MAX_HITS} only. Add words to narrow the search.",
                "events": hits[:MAX_HITS]}
    return hits or "No matching log events."


# --- Detect ---

def _get_process_tree(env: Environment, host: str) -> Any:
    return env.data["process_trees"].get(host, "Nothing unusual recorded on this host.")


def _lookup_indicator(env: Environment, value: str) -> Any:
    return env.data["indicators"].get(value, "Unknown indicator. Unknown does not mean safe.")


def _list_persistence(env: Environment, target: str) -> Any:
    return env._persistence.get(target) or "Nothing found."


def _find_persistence(env: Environment, name: str) -> Any:
    found = [t for t, items in env._persistence.items() if any(name.lower() in i.lower() for i in items)]
    return found or "Not found anywhere."


# --- Protect ---

def _isolate_host(env: Environment, target: str, reason: str) -> Any:
    env.contained.add(target)
    return env.act("isolate_host", target, reason, change=True)


def _disable_account(env: Environment, target: str, reason: str) -> Any:
    env.contained.add(target)
    return env.act("disable_account", target, reason, change=True)


def _block_indicator(env: Environment, target: str, reason: str) -> Any:
    return env.act("block_indicator", target, reason)


def _block_behavior(env: Environment, target: str, behavior: str, reason: str) -> Any:
    return env.act(f"block_behavior ({behavior})", target, reason)


def _close_weakness(env: Environment, target: str, weakness_id: str, reason: str) -> Any:
    left = [w for w in env._weaknesses if not (w["target"] == target and w["id"] == weakness_id)]
    if len(left) == len(env._weaknesses):
        return f"{target} has no weakness {weakness_id}. Nothing was changed."
    env._weaknesses = left
    return env.act(f"close_weakness {weakness_id}", target, reason)


# --- Self-heal ---

def _clean_host(env: Environment, target: str, reason: str) -> Any:
    if "malware" in env._hidden.get(target, []):
        env._hidden[target].remove("malware")
    return env.act("clean_host", target, reason, change=True)


def _reset_credentials(env: Environment, target: str, reason: str) -> Any:
    if "stolen password" in env._hidden.get(target, []):
        env._hidden[target].remove("stolen password")
    env.contained.discard(target)
    return env.act("reset_credentials", target, reason, change=True) + " The account is enabled again."


def _remove_persistence(env: Environment, target: str, item: str, reason: str) -> Any:
    items = env._persistence.get(target, [])
    gone = [i for i in items if item.lower() in i.lower()]
    if len(gone) != 1:
        return f"'{item}' must name exactly one item on {target}; it names {len(gone)}. Nothing was changed."
    items.remove(gone[0])
    env._hidden[target] = [h for h in env._hidden.get(target, []) if h.lower() not in gone[0].lower()]
    return env.act(f"remove_persistence ({gone[0].split(' (')[0]})", target, reason, change=True)


def _verify_repair(env: Environment, target: str) -> Any:
    if target not in env.data["assets"]:
        raise Refused(f"{target} is not in the inventory.")
    env.checks[target] = not env._hidden.get(target)
    if env.checks[target]:
        return {"passed": True, "detail": "No sign of the attacker since the repair."}
    return {"passed": False, "detail": "Attacker activity was seen again after the repair. Cause unknown."}


def _reconnect_host(env: Environment, target: str, reason: str) -> Any:
    if not env.checks.get(target):
        raise Refused(f"{target} cannot be reconnected until verify_repair passes.")
    env.contained.discard(target)
    return env.act("reconnect_host", target, reason)


def _list_detections(env: Environment, technique: str) -> Any:
    hits = [d for d in env.data["detections"] if d["technique"] == technique]
    return hits or f"No detection covers {technique}."


def _draft_rule(env: Environment, name: str, technique: str, source: str, match: str) -> Any:
    phrases = [p.strip() for p in match.split("|") if p.strip()]
    if not phrases:
        raise Refused("match needs at least one phrase.")
    env.draft_rules = [r for r in env.draft_rules if r["name"] != name]
    env.draft_rules.append({"name": name, "technique": technique, "source": source, "match": phrases,
                            "status": "draft", "replayed": False})
    return "Draft saved. It is not deployed."


def _draft(env: Environment, name: str) -> dict[str, Any]:
    for rule in env.draft_rules:
        if rule["name"] == name:
            return rule
    raise Refused(f"There is no draft rule named '{name}'.")


def _replay_rule(env: Environment, name: str) -> Any:
    rule = _draft(env, name)
    hits = [e for e in env.data["logs"] if matches(rule, e)]
    rule["replayed"] = bool(hits)
    return {"events_checked": len(env.data["logs"]), "matches": len(hits), "events": hits[:MAX_HITS]}


def _deploy_rule(env: Environment, target: str, reason: str) -> Any:
    rule = _draft(env, target)
    if not rule["replayed"]:
        raise Refused("Replay the rule first. It must match the attack before it can be deployed.")
    rule["status"] = "active"
    return env.act("deploy_detection_rule", target, reason)


# --- Manage ---

def _get_soc_metrics(env: Environment) -> Any:
    return {
        "events_monitored": len(env.data["logs"]),
        "alerts_raised": len(env.alerts),
        "active_detection_rules": sum(r["status"] == "active" for r in env.data["detections"] + env.draft_rules),
        "actions_taken_this_case": len(env.actions),
        "repair_checks_passing": sum(env.checks.values()),
        "unresolved": env.unresolved(),
    }


def _read_evidence(env: Environment, evidence_id: str) -> Any:
    return env.evidence.get(evidence_id, "No such evidence in this case.")


def _record_lesson(env: Environment, target: str, lesson: str, reason: str) -> Any:
    env.lessons.append({"for": target, "lesson": lesson})
    return "Lesson recorded. Identify will see it in the next case."


_ACT = {"target": "Exact host, account or indicator", "reason": "Why, for the human approver"}

CATALOG: dict[str, Tool] = {t.name: t for t in [
    Tool("get_asset", "Get the owner, purpose and criticality of a host or account.",
         {"name": "Exact host or account name"}, _get_asset),
    Tool("list_assets", "List a department's hosts with their criticality.",
         {"department": "Such as Finance"}, _list_assets),
    Tool("list_weaknesses", "List known, open weak points on a host or account.",
         {"target": "Exact host or account name"}, _list_weaknesses),
    Tool("get_lessons", "Get lessons that people approved after earlier cases.", {}, _get_lessons),

    Tool("check_sensors", "Show what is monitored and which sensors are offline.", {}, _check_sensors),
    Tool("get_baseline", "Get the normal behavior of a host or account.",
         {"name": "Exact host or account name"}, _get_baseline),
    Tool("search_logs", "Search log events. Returns events containing every word in the query.",
         {"query": "Space-separated words, such as a host, user, IP address or process name"}, _search_logs),

    Tool("get_process_tree", "Get process ancestry recorded on a host by EDR.",
         {"host": "Exact host name"}, _get_process_tree),
    Tool("lookup_indicator", "Get threat intelligence on one IP address, domain or file hash.",
         {"value": "The indicator"}, _lookup_indicator),
    Tool("list_persistence", "List what starts by itself on a host, or the mail rules on an account. "
         "Attackers hide here to survive a cleanup.", {"target": "Exact host or account name"}, _list_persistence),
    Tool("find_persistence", "Find every host or account that has a given startup item or mail rule.",
         {"name": "Item name or part of it"}, _find_persistence),

    Tool("isolate_host", "Cut a host off the network. Disruptive. A human must approve it.",
         _ACT, _isolate_host, needs_approval=True),
    Tool("disable_account", "Disable a user or service account. Disruptive. A human must approve it.",
         _ACT, _disable_account, needs_approval=True),
    Tool("block_indicator", "Block an IP address or domain at the perimeter. A human must approve it.",
         _ACT, _block_indicator, needs_approval=True),
    Tool("block_behavior", "Stop a kind of activity on a group of computers. A human must approve it.",
         {"target": "Which computers, such as All Finance workstations", "behavior": "The activity to block",
          "reason": _ACT["reason"]}, _block_behavior, needs_approval=True),
    Tool("close_weakness", "Fix a known weak point. A human must approve it.",
         {"target": _ACT["target"], "weakness_id": "ID from list_weaknesses", "reason": _ACT["reason"]},
         _close_weakness, needs_approval=True),

    Tool("clean_host", "Remove known malware from a host. Does not remove startup items. A human must approve it.",
         _ACT, _clean_host, needs_approval=True),
    Tool("remove_persistence", "Remove one startup item or mail rule. A human must approve it.",
         {"target": _ACT["target"], "item": "Item name from list_persistence", "reason": _ACT["reason"]},
         _remove_persistence, needs_approval=True),
    Tool("reset_credentials", "Reset an account's password, end its sessions and enable it again. "
         "A human must approve it.", _ACT, _reset_credentials, needs_approval=True),
    Tool("verify_repair", "Check whether a repaired host or account still shows attacker activity.",
         {"target": "Exact host or account name"}, _verify_repair),
    Tool("reconnect_host", "Put an isolated host back on the network. Refused until its check passes. "
         "A human must approve it.", _ACT, _reconnect_host, needs_approval=True),

    Tool("list_detections", "List existing detection rules for an ATT&CK technique.",
         {"technique": "Technique ID, such as T1059.001"}, _list_detections),
    Tool("draft_detection_rule", "Save a draft detection rule. Does not deploy it.",
         {"name": "Rule name", "technique": "ATT&CK technique ID", "source": "Log source, such as edr or auth",
          "match": "Phrases that must all appear in an event, separated by |"}, _draft_rule),
    Tool("replay_rule", "Test a draft rule against past events, to see what it catches and how noisy it is.",
         {"name": "Draft rule name"}, _replay_rule),
    Tool("deploy_detection_rule", "Turn on a draft rule. Refused until a replay shows it catches the attack. "
         "A human must approve it.", {"target": "Draft rule name", "reason": _ACT["reason"]},
         _deploy_rule, needs_approval=True),

    Tool("get_soc_metrics", "Get figures on monitoring, actions and repair checks.", {}, _get_soc_metrics),
    Tool("read_evidence", "Read one piece of evidence from this case in full.",
         {"evidence_id": "Such as E12"}, _read_evidence),
    Tool("record_lesson", "Save a lesson that Identify will see in future cases. A human must approve it.",
         {"target": "Who should act on it", "lesson": "One or two sentences", "reason": _ACT["reason"]},
         _record_lesson, needs_approval=True),
]}
