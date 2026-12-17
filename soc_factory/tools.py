"""The tool catalog: every tool an agent can be given, what it takes, and whether it changes a system.

The catalog only describes the tools. They run on the real infrastructure: `soc_app/real.py` answers the tools
that read, and `soc_app/response.py` runs the ones that change something, under the response plan. Whether a tool
needs approval is set here, in code, so no generated agent can switch it off.
"""

from dataclasses import dataclass
from typing import Any, Protocol


class Refused(Exception):
    """A tool will not act, because a safety condition is not met."""


class Environment(Protocol):
    """What the runtime (soc.py) needs from the systems a case works on. `soc_app.real.RealEnvironment` is the one there is."""

    alerts: dict[str, dict[str, Any]]
    evidence: dict[str, Any]
    checks: dict[str, bool]

    def unresolved(self) -> list[str]: ...

    def run_tool(self, name: str, args: dict[str, str]) -> Any: ...


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    params: dict[str, str]  # every parameter is a required string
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


_ACT = {"target": "Exact system, account, address or client id", "reason": "Why, for the record and the approver"}

CATALOG: dict[str, Tool] = {t.name: t for t in [
    # Identify
    Tool("get_asset", "Get the owner, purpose and criticality of a system (gateway, portal, records) or a Portal account, or what the asset "
         "register knows of a web address of the company: who it opens for, what it leads to and what is wrong with it.",
         {"name": "Exact system or account name, or a path such as /login"}),
    Tool("list_assets", "List a department's systems and accounts with their criticality.", {"department": "Such as Payments"}),
    Tool("list_weaknesses", "List known, open weak points of a system.", {"target": "Exact system name, such as portal"}),
    Tool("get_lessons", "Get lessons that people approved after earlier cases.", {}),
    Tool("get_attack_paths", "Get the routes an attacker could take to the most valuable systems right now, worked out from the "
         "weak points that are open.", {}),

    # Monitor
    Tool("check_sensors", "Show every log source and sensor, and which are silent.", {}),
    Tool("get_baseline", "Get the normal behavior of a service or an account, from the stored events.",
         {"name": "A service (gateway, portal, records) or a Portal account"}),
    Tool("search_logs", "Search the stored events from every source. Returns events containing every word in the query.",
         {"query": "Space-separated words, such as an address, account, path or event kind"}),
    Tool("get_entity_risk", "Get what the SOC knows about one address, client fingerprint or account: its risk score, its usual "
         "behavior and what was unusual.", {"name": "An address, a fingerprint (fp:...) or an account"}),

    # Detect
    Tool("lookup_indicator", "Get what is known about one address or client id.", {"value": "The address or client id"}),
    Tool("list_persistence", "List what an attacker could have left on a system or account to come back: planted files, open sessions.",
         {"target": "Exact system or account name"}),
    Tool("find_persistence", "Find every place that has a given planted file.", {"name": "File name or part of it"}),
    Tool("get_verdicts", "Get the Verifier's verdict on each alert of this campaign: real, likely a false alarm or unsure, with its reasons.", {}),

    # Protect
    Tool("isolate_host", "Cut a service off: the gateway stops serving it. Disruptive. Needs approval.", _ACT, needs_approval=True),
    Tool("disable_account", "Lock a Portal account and end its sessions. Disruptive. Needs approval.", _ACT, needs_approval=True),
    Tool("block_indicator", "Block an address, client id or fingerprint at the gateway. Needs approval.", _ACT, needs_approval=True),
    Tool("block_behavior", "Limit how fast one address or client may send requests at the gateway. Needs approval.",
         {"target": "The address or client id", "behavior": "The activity to slow", "reason": _ACT["reason"]}, needs_approval=True),
    Tool("force_recheck", "Make an account prove who it is again: end its sessions and require the second sign-in step from it. "
         "Needs approval.", _ACT, needs_approval=True),
    Tool("close_weakness", "Fix a known weak point. Needs approval.",
         {"target": _ACT["target"], "weakness_id": "ID from list_weaknesses", "reason": _ACT["reason"]}, needs_approval=True),
    Tool("virtual_patch", "Have the gateway refuse, for everyone, whatever would use a known weak point, until the real fix is in. "
         "Needs approval.", {"target": _ACT["target"], "weakness_id": "ID from list_weaknesses", "reason": _ACT["reason"]}, needs_approval=True),
    Tool("plant_decoy", "Make the Portal answer one more path as a decoy: any visit to it is reported. For paths an attacker's wordlist holds. "
         "Needs approval.", {"target": _ACT["target"], "path": "The path, such as /backup-2.zip", "reason": _ACT["reason"]}, needs_approval=True),

    # Self-heal
    Tool("clean_host", "Put a system's served files back as the approved copy has them. Extra files are quarantined. Needs approval.",
         _ACT, needs_approval=True),
    Tool("remove_persistence", "Move one planted file into quarantine, kept as evidence. Needs approval.",
         {"target": _ACT["target"], "item": "Item from list_persistence", "reason": _ACT["reason"]}, needs_approval=True),
    Tool("reset_credentials", "Give an account or the service account a new password and end its sessions. Needs approval.",
         _ACT, needs_approval=True),
    Tool("verify_repair", "Check on the system itself whether a repair holds, and whether the attacker has been back since.",
         {"target": "Exact system or account name"}),
    Tool("reconnect_host", "Put an isolated service back. Refused until its repair check passes. Needs approval.", _ACT, needs_approval=True),

    Tool("list_detections", "List existing detection rules for an ATT&CK technique.", {"technique": "Technique ID, such as T1110.003"}),
    Tool("draft_detection_rule", "Save a draft detection rule. Does not deploy it.",
         {"name": "Rule name", "technique": "ATT&CK technique ID", "source": "Log source, such as gateway, portal or records",
          "match": "Phrases that must all appear in an event, separated by |"}),
    Tool("replay_rule", "Test a draft rule against the stored events, to see what it catches and how noisy it is.", {"name": "Draft rule name"}),
    Tool("deploy_detection_rule", "Turn on a draft rule. Refused until a replay shows it catches the attack. Needs approval.",
         {"target": "Draft rule name", "reason": _ACT["reason"]}, needs_approval=True),

    # Manage
    Tool("get_soc_metrics", "Get figures on monitoring, actions and repair checks.", {}),
    Tool("read_evidence", "Read one piece of evidence from this case in full.", {"evidence_id": "Such as E12"}),
    Tool("record_lesson", "Save a lesson that Identify will see in future cases. Needs approval.",
         {"target": "Who should act on it", "lesson": "One or two sentences", "reason": _ACT["reason"]}, needs_approval=True),
]}
