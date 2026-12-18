"""Defense by attack type, in code: no AI decides here.

Each alert is given an attack type from the rule that raised it (or, for a rule this file does not know, such as one the
agents deployed, from its attack stage). Each type has its own defense: the steps that stop that kind of attack, repair
what it changed, and close the weak point it used. The Responder runs the steps as soon as the alert is stored, each one
checked against the response plan, and then runs the real repair checks.

Blocking the attacker's address and locking a taken-over account are done before this, by the playbook itself.
"""

from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

SCRIPT_SUFFIXES = {".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".py", ".sh", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".js", ".vbs",
                   ".pl", ".cgi"}
SERVICE_ACCOUNT = "records-service"
# Weak points the gateway can stand in for with a virtual patch (infra/gateway.py, PATCHABLE), while the real fix waits or runs.
PATCHABLE = frozenset({"W-DEBUG-PAGE", "W-UPLOAD-TYPE", "W-UPLOAD-NAME", "W-NO-LOCKOUT"})


@dataclass(frozen=True)
class AttackType:
    id: str
    title: str
    rules: frozenset[str]
    stages: frozenset[str]
    defense: str  # for people: what the SOC does about it


TYPES = [
    AttackType("reconnaissance", "Reconnaissance", frozenset({"DET-001", "DET-002", "DET-003", "DET-004"}),
               frozenset({"reconnaissance", "discovery"}),
               "Block the source at the gateway, so it cannot go on looking for a way in."),
    AttackType("credential_attack", "Password attack", frozenset({"DET-005", "DET-006", "DET-007", "DET-009"}),
               frozenset({"credential_access", "initial_access"}),
               "Block the source, turn on sign-in lockout and, if an account was taken over, lock it, give it a new password and prove "
               "the attacker can no longer use it."),
    AttackType("web_attack", "Attack in a web request", frozenset({"DET-109", "DET-128"}), frozenset(),
               "Block the source, and cover the kind of request it used at the gateway, for everyone, until the application itself is repaired."),
    AttackType("web_shell", "Web shell / malicious upload", frozenset({"DET-010", "DET-011", "DET-012", "DET-013", "DET-014"}),
               frozenset({"persistence", "execution"}),
               "Block the source, lock and reset the account that uploaded, quarantine every script, rebuild the Portal's files from "
               "the approved copy, close the upload weak points, and prove the Portal is clean."),
    AttackType("inventory_drift", "Something nobody declared", frozenset({"DET-102", "DET-103"}), frozenset(),
               "A person decides: a service or an account that appeared outside any release may be a backdoor, or a change nobody "
               "recorded. The SOC shows what appeared and when, and changes nothing by itself."),
    AttackType("secret_exposure", "Exposed secret", frozenset({"DET-008", "DET-015", "DET-107"}), frozenset(),
               "Close the page that exposed the secret and change the service password, then prove the old one no longer works."),
    AttackType("data_theft", "Data theft", frozenset({"DET-016", "DET-017", "DET-018"}),
               frozenset({"lateral_movement", "collection", "exfiltration"}),
               "Block the source, change the stolen service password, close the page it came from, and prove nobody uses it since."),
    AttackType("tampering", "Tampering with defenses", frozenset({"DET-019", "DET-020"}), frozenset({"defense_evasion"}),
               "Block the source. The services already refuse requests that go around the gateway or lack the SOC's token."),
]
BY_ID = {t.id: t for t in TYPES}


def attack_type(alert: dict[str, Any]) -> AttackType | None:
    """The attack type of an alert, or None (for example a silent sensor, which is not an attack)."""
    for t in TYPES:
        if alert.get("rule") in t.rules:
            return t
    for t in TYPES:
        if alert.get("stage") in t.stages:
            return t
    return None


@dataclass
class Step:
    action: str
    args: dict[str, str]
    key: str  # done once per campaign: the same step for the same thing is not repeated


@dataclass
class Defense:
    type: AttackType | None
    steps: list[Step] = field(default_factory=list)
    prove: list[str] = field(default_factory=list)  # systems or accounts that verify_repair must prove afterwards


def _subjects(alert: dict[str, Any], kind: str) -> list[str]:
    return [s.split(":", 1)[1] for s in alert.get("subjects", []) if s.startswith(f"{kind}:")]


def plan_for(alert: dict[str, Any], portal: dict[str, Any], patched: set[str] | None = None) -> Defense:
    """The defense for one alert, given the Portal's current status. Pure: nothing runs here.

    `patched`: when given, the weak points already covered at the gateway; an open weak point the gateway can cover and does not yet is
    covered there first (a virtual patch, effective at the next request), then closed on the Portal itself."""
    found = attack_type(alert)
    if found is None:
        return Defense(None)
    reason = f"{found.title}: {alert.get('id')} {alert.get('rule')} {alert.get('name')} ({alert.get('severity')})"
    open_weak = {w["id"] for w in portal.get("weaknesses", []) if w.get("open")}
    accounts = set(portal.get("accounts") or [])
    users = [u for u in _subjects(alert, "user") if u in accounts]
    out = Defense(found)

    def close(weakness: str) -> None:
        if weakness in open_weak:
            if patched is not None and weakness in PATCHABLE and weakness not in patched:
                out.steps.append(Step("virtual_patch", {"target": "portal", "weakness_id": weakness, "reason": reason}, f"patch:{weakness}"))
            out.steps.append(Step("close_weakness", {"target": "portal", "weakness_id": weakness, "reason": reason}, f"close:{weakness}"))

    def reset_accounts() -> None:
        for user in users:  # the attacker knows the password: a new one, sessions ended (the lock is lifted with it)
            out.steps.append(Step("reset_credentials", {"target": user, "reason": reason}, f"reset:{user}"))
            out.prove.append(user)

    if found.id == "credential_attack":
        close("W-NO-LOCKOUT")
        if alert.get("rule") == "DET-009":  # a sign-in worked after many failures: the account is taken over
            close("W-WEAK-PASSWORD")
            reset_accounts()
    elif found.id == "web_shell":
        close("W-UPLOAD-TYPE")
        close("W-UPLOAD-NAME")
        for name in sorted(portal.get("uploads") or []):
            if PurePosixPath(name).suffix.lower() in SCRIPT_SUFFIXES:
                out.steps.append(Step("remove_persistence", {"target": "portal", "item": f"uploads/{name}", "reason": reason},
                                      f"quarantine:uploads/{name}"))
        site = portal.get("site") or {}
        if any(site.get(k) for k in ("added", "changed", "missing")):
            out.steps.append(Step("clean_host", {"target": "portal", "reason": reason}, f"rebuild:{alert.get('id')}"))
        out.prove.append("portal")
        reset_accounts()
    elif found.id in ("secret_exposure", "data_theft"):
        close("W-DEBUG-PAGE")
        if alert.get("rule") not in ("DET-008", "DET-018"):  # a bait key is fake, and whoever still guesses the password does not have it
            out.steps.append(Step("reset_credentials", {"target": SERVICE_ACCOUNT, "reason": reason}, f"reset:{SERVICE_ACCOUNT}"))
            out.prove.append(SERVICE_ACCOUNT)
    return out


def repair_again(target: str, portal: dict[str, Any], reason: str) -> list[Step]:
    """When a repair check fails: the repair to try once more before checking again. The Responder's limit of three failed
    checks still applies, after which a person must look."""
    if target == "portal":
        again = [Step("clean_host", {"target": "portal", "reason": reason}, "")]
        again += [Step("remove_persistence", {"target": "portal", "item": f"uploads/{n}", "reason": reason}, "")
                  for n in sorted(portal.get("uploads") or []) if PurePosixPath(n).suffix.lower() in SCRIPT_SUFFIXES]
        return again
    return [Step("reset_credentials", {"target": target, "reason": reason}, "")]
