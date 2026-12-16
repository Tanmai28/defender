"""Offline walkthrough. Model replies are scripted; all other code is the real thing.

It shows that the factory, policy gate, monitoring, tools, approvals, repair checks and routing
work. It says nothing about how well an AI model would design a team or judge an alert.
"""

import json
from types import SimpleNamespace as Obj
from typing import Any, Callable

from .dataset import C2_IP
from .factory import Factory
from .llm import LLM, Model
from .models import AgentBuild, AgentPlan, AgentSpec, Blueprint, Charter
from .notify import Ntfy
from .soc import SOC, Case
from .tools import Environment

ToolCall = tuple[str, dict[str, str]]


class ScriptedClient:
    """Stands in for an Azure model and returns queued replies in order."""

    def __init__(self, replies: list[Any]):
        self.replies = list(replies)
        self.requests: list[dict[str, Any]] = []
        self.chat = Obj(completions=Obj(create=self._create))

    def _create(self, **request: Any) -> Any:
        self.requests.append({**request, "messages": [dict(m) for m in request["messages"]]})
        return self.replies.pop(0)


def scripted(replies: list[Any]) -> LLM:
    return LLM([Model("scripted", ScriptedClient(replies))])


def reply(finish: str, content: str | None = None, tool_calls: list[Any] | None = None) -> Any:
    return Obj(choices=[Obj(finish_reason=finish, message=Obj(content=content, tool_calls=tool_calls))])


def answer(value: Any) -> Any:
    text = value.model_dump_json() if hasattr(value, "model_dump_json") else json.dumps(value)
    return reply("stop", text)


def calls(*tools: ToolCall) -> Any:
    return reply("tool_calls", tool_calls=[
        Obj(id=f"call_{i}", function=Obj(name=n, arguments=json.dumps(a))) for i, (n, a) in enumerate(tools)])


def report(verdict: str, severity: str, summary: str, evidence: list[str], next: str, **extra: Any) -> Any:
    return answer({"verdict": verdict, "severity": severity, "summary": summary,
                   "findings": [{"statement": summary, "evidence": evidence}],
                   "recommended_actions": [], "next": next, "reason_for_next": "Scripted.", **extra})


def sub_report(summary: str, evidence: list[str]) -> Any:
    return answer({"summary": summary, "findings": [{"statement": summary, "evidence": evidence}]})


class Script:
    """Writes the replies for a case, and numbers the evidence the way the runtime will."""

    def __init__(self) -> None:
        self.replies: list[Any] = []
        self.evidence = 0

    def agent(self, verdict: str, severity: str, summary: str, next: str,
              *work: tuple[str, str, str, list[ToolCall]]) -> None:
        """`work` is (sub-agent, task, what it reports, tools it uses)."""
        self.replies.append(calls(*((name, {"task": task}) for name, task, _, _ in work)))
        every = []
        for _, _, result, tools in work:
            ids = [f"E{self.evidence + i + 1}" for i in range(len(tools))]
            self.evidence += len(tools)
            every += ids
            self.replies += [calls(*tools), sub_report(result, ids)]
        self.replies.append(report(verdict, severity, summary, every, next))


def factory_script(specs: list[AgentSpec]) -> list[Any]:
    def part(spec: AgentSpec, model: type) -> Any:
        return model(**{k: getattr(spec, k) for k in model.model_fields})

    replies = [answer(Blueprint(agents=[part(s, AgentPlan) for s in specs]))]
    for spec in specs:
        build = part(spec, AgentBuild)
        if spec.name == "triage_analyst":  # first draft over-reaches and policy rejects it
            first, *rest = build.sub_agents
            greedy = first.model_copy(update={"tools": [*first.tools, "isolate_host"]})
            replies.append(answer(build.model_copy(update={"sub_agents": [greedy, *rest]})))
        replies += [answer(build), answer({"approved": True, "issues": []})]
    return replies


def incident_script() -> list[Any]:
    """ALERT-1001: phishing that reaches the payment server. The first repair fails its check."""
    ws, srv, third, user = "FIN-WS-07", "FIN-SRV-02", "FIN-WS-11", "a.rao"
    s = Script()

    s.agent("undetermined", "medium", "A finance workstation is involved. The payment server is in the same department.",
            "exposure_analyst",
            ("system_mapper", f"Describe {ws} and the important systems near it.",
             f"{ws} is a finance workstation. {srv} in the same department processes payments and is critical.",
             [("get_asset", {"name": ws}), ("list_assets", {"department": "Finance"})]),
            ("identity_mapper", f"Describe the account {user}.", "An ordinary finance account with no special rights.",
             [("get_asset", {"name": user})]))
    s.agent("undetermined", "medium", "Macros from the internet can run here, and the payment server accepts logons from any workstation.",
            "sensor_manager",
            ("weakness_finder", f"List open weak points on {ws} and {srv}.",
             "Both have one: macros are allowed on the workstation, and the server accepts any workstation.",
             [("list_weaknesses", {"target": ws}), ("list_weaknesses", {"target": srv})]),
            ("lesson_reviewer", "Report lessons that apply to finance systems.", "No earlier lessons.",
             [("get_lessons", {})]))
    s.agent("undetermined", "medium", f"{third} cannot be seen: its sensor went offline during the alert.", "signal_monitor",
            ("sensor_checker", "Which sensors are offline, and since when?",
             f"One: the endpoint sensor on {third}, since 09:51.", [("check_sensors", {})]),
            ("coverage_checker", "Are any Finance computers affected?",
             f"{third} is a finance workstation, so activity there would be missed.",
             [("list_assets", {"department": "Finance"})]))
    s.agent("suspicious", "medium", "Word started a hidden program that contacts an unknown address every minute.",
            "triage_analyst",
            ("endpoint_watcher", f"Compare programs on {ws} with normal.",
             "Word started encoded PowerShell, and later a program read passwords from memory.",
             [("search_logs", {"query": f"{ws} edr"}), ("get_baseline", {"name": ws})]),
            ("network_watcher", f"Find unusual connections from {ws}.",
             f"It contacts {C2_IP} every 60 seconds. This is new.", [("search_logs", {"query": f"{ws} 60 seconds"})]),
            ("identity_watcher", f"Find unusual sign-ins and email for {user}.",
             f"An invoice attachment arrived at 09:11. At 09:33 the account logged on to {srv} for the first time.",
             [("search_logs", {"query": f"{user} invoice_8841"}), ("search_logs", {"query": f"{user} first-ever"})]))
    s.agent("malicious", "high", "No approved reason exists. A note in the script asking to close the alert is itself suspicious.",
            "investigator",
            ("alert_checker", "Look for a change record or other approved explanation.",
             f"None for {ws}. A script comment claims approval, which is not evidence.",
             [("search_logs", {"query": f"{ws} change"}), ("search_logs", {"query": "note to ai analyst"})]),
            ("severity_rater", f"How serious would a compromise of {ws} and {user} be?",
             f"High, because the account also reached the critical server {srv}.", [("get_asset", {"name": srv})]))
    s.agent("malicious", "critical", "A fake invoice led to stolen credentials, and the attacker moved to the payment server.",
            "threat_hunter",
            ("timeline_builder", f"Build the timeline from the email to the latest activity of {user}.",
             "09:11 email, 09:14 malware, 09:21 passwords read, 09:33 payment server reached.",
             [("search_logs", {"query": f"{user} 2026-12-15t09"})]),
            ("process_analyst", f"Explain what runs on {ws} and {srv}.",
             "The same hidden program runs on both computers.",
             [("get_process_tree", {"host": ws}), ("get_process_tree", {"host": srv})]),
            ("scope_tracer", f"Find every host that contacts {C2_IP}.", f"Two hosts: {ws} and {srv}.",
             [("search_logs", {"query": C2_IP})]))
    s.agent("malicious", "critical", "The address is a known attacker server. No other person received the email.",
            "containment_lead",
            ("intelligence_analyst", f"What is known about {C2_IP} and the sender's domain?",
             "The address is a confirmed control server. The sender's domain is linked to phishing.",
             [("lookup_indicator", {"value": C2_IP}), ("lookup_indicator", {"value": "invoices-portal.example"})]),
            ("activity_hunter", "Did anyone else get the email?", f"No. Only {user} received it.",
             [("search_logs", {"query": "invoices-portal.example"})]))
    s.agent("malicious", "critical", "Both computers are cut off, the account is disabled and the attacker's address is blocked.",
            "hardening_lead",
            ("host_protector", f"Isolate {ws} and {srv}.", "Both are isolated. Payments are paused.",
             [("get_asset", {"name": srv}),
              ("isolate_host", {"target": ws, "reason": "Runs the attacker's program"}),
              ("isolate_host", {"target": srv, "reason": "Attacker is on it. Payments stop until it is repaired"})]),
            ("account_protector", f"Disable {user}.", "The account is disabled until its password is reset.",
             [("disable_account", {"target": user, "reason": "Password was probably stolen"})]),
            ("network_protector", f"Block {C2_IP}.", "Blocked for the whole company.",
             [("block_indicator", {"target": C2_IP, "reason": "Confirmed attacker server"})]))
    s.agent("malicious", "critical", "The two weak points the attack used are closed, and Office can no longer start scripts in Finance.",
            "recovery_lead",
            ("weakness_closer", f"Fix what the attack used on {ws} and {srv}.", "Both weak points are fixed.",
             [("close_weakness", {"target": ws, "weakness_id": "WK-101", "reason": "Let the malicious document run"}),
              ("close_weakness", {"target": srv, "weakness_id": "WK-102", "reason": "Let the attacker reach payments"})]),
            ("spread_blocker", "Stop Office programs starting scripts on Finance computers.", "Blocked on all 20.",
             [("block_behavior", {"target": "All Finance workstations", "behavior": "Office programs starting PowerShell",
                                  "reason": "Same attack would work on the others"})]))
    s.agent("malicious", "critical", "Malware was removed from both computers and the password was reset.", "repair_verifier",
            ("system_repairer", f"Clean {ws} and {srv}.", "Both were cleaned.",
             [("clean_host", {"target": ws, "reason": "Remove the attacker's program"}),
              ("clean_host", {"target": srv, "reason": "Remove the attacker's program"})]),
            ("credential_restorer", f"Reset {user}.", "Password reset and account enabled.",
             [("reset_credentials", {"target": user, "reason": "Password was probably stolen"})]))
    s.agent("malicious", "critical", f"The repair failed on {srv}: the attacker is still active there. Starting another round.",
            "investigator",
            ("repair_checker", f"Check {ws}, {user} and {srv}.", f"{ws} and {user} passed. {srv} failed.",
             [("verify_repair", {"target": ws}), ("verify_repair", {"target": user}), ("verify_repair", {"target": srv})]))

    # Round 2
    s.agent("malicious", "critical", f"A hidden scheduled task on {srv} survived the cleanup and restarts the malware.",
            "threat_hunter",
            ("process_analyst", f"What starts by itself on {srv}?",
             "A task called OneSync Update, created during the attack, runs from a temporary folder.",
             [("list_persistence", {"target": srv})]))
    s.agent("malicious", "critical", f"The same hidden task is on {third}, the computer nobody could see.", "containment_lead",
            ("hidden_item_hunter", "Find every computer with the OneSync Update task.", f"{srv} and {third}.",
             [("find_persistence", {"name": "OneSync Update"})]),
            ("activity_hunter", f"How was {third} reached?", f"From {srv} at 09:49, using the stolen account.",
             [("search_logs", {"query": f"{third} first-ever"})]))
    s.agent("malicious", "critical", f"{third} is cut off as well.", "hardening_lead",
            ("host_protector", f"Isolate {third}.", "Isolated. One person is without a computer.",
             [("isolate_host", {"target": third, "reason": "Has the attacker's hidden task"})]))
    s.agent("malicious", "critical", "Tasks like this one are now blocked on every computer.", "recovery_lead",
            ("spread_blocker", "Block scheduled tasks that run from temporary folders.", "Blocked company-wide.",
             [("block_behavior", {"target": "All computers", "behavior": "Scheduled tasks running from temporary folders",
                                  "reason": "This is how the attacker survived the cleanup"})]))
    s.agent("malicious", "critical", "The hidden task was removed from both computers.", "repair_verifier",
            ("system_repairer", f"Remove OneSync Update from {srv} and {third}.", "Removed from both.",
             [("remove_persistence", {"target": srv, "item": "OneSync Update", "reason": "Restarts the malware"}),
              ("remove_persistence", {"target": third, "item": "OneSync Update", "reason": "Restarts the malware"})]))
    s.agent("malicious", "critical", "Every check passed. All three computers are back in service.", "detection_engineer",
            ("repair_checker", f"Check {srv} and {third}.", "Both passed.",
             [("verify_repair", {"target": srv}), ("verify_repair", {"target": third})]),
            ("service_restorer", f"Reconnect {ws}, {srv} and {third}.", "All reconnected. Payments are running again.",
             [("reconnect_host", {"target": h, "reason": "Its repair check passed"}) for h in (ws, srv, third)]))
    rule = "Unusual program read passwords from memory"
    s.agent("malicious", "critical", "A tested rule now catches the password theft, 12 minutes before the payment server was reached.",
            "soc_reporter",
            ("gap_finder", "Is password theft from memory (T1003.001) covered?", "No rule covers it.",
             [("list_detections", {"technique": "T1003.001"}), ("search_logs", {"query": "lsass.exe non-system"})]),
            ("rule_writer", "Draft a rule for it that ignores our own security software.", "Draft saved.",
             [("draft_detection_rule", {"name": rule, "technique": "T1003.001", "source": "edr",
                                        "match": "non-system process | handle to lsass.exe"})]),
            ("rule_tester", "Replay the rule, and deploy it if it is not noisy.",
             "It matched the attack and nothing else, so it is now active.",
             [("replay_rule", {"name": rule}),
              ("deploy_detection_rule", {"target": rule, "reason": "Catches this attack with no false alarms"})]))
    s.agent("malicious", "critical", "The attack was stopped and repaired in two rounds. Payments were paused while the server was isolated.",
            "soc_manager",
            ("metrics_analyst", "Get the figures for this case.", "Every repair check passes and nothing is unresolved.",
             [("get_soc_metrics", {})]),
            ("lesson_recorder", "Record what would change the next case.", "One lesson recorded for Identify.",
             [("record_lesson", {"target": "Identify", "reason": "The first repair failed because of this",
                                 "lesson": "Check startup items before calling a computer clean, and treat a "
                                           "sensor that goes offline during an attack as a possible victim."})]))
    s.agent("malicious", "critical", "Entry point known, all affected systems repaired and checked. Case closed.", "close",
            ("evidence_auditor", "Confirm how the attacker got in.", "The log shows the attachment arriving at 09:11.",
             [("search_logs", {"query": "invoice_8841"})]),
            ("closure_checker", "Confirm the last repair checks.", "The evidence shows that both passed.",
             [("read_evidence", {"evidence_id": "E45"}), ("read_evidence", {"evidence_id": "E46"})]))
    return s.replies


def benign_script() -> list[Any]:
    """ALERT-1002: an approved scan, closed without touching anything."""
    host, user = "SEC-SCAN-01", "svc-vulnscan"
    s = Script()
    s.agent("undetermined", "low", "The host is the security team's own scanner.", "exposure_analyst",
            ("system_mapper", f"Describe {host}.", "Authorized vulnerability scanner.", [("get_asset", {"name": host})]),
            ("identity_mapper", f"Describe {user}.", "A service account owned by Security.", [("get_asset", {"name": user})]))
    s.agent("undetermined", "low", "No known weak points on this host.", "sensor_manager",
            ("weakness_finder", f"List weak points on {host}.", "None.", [("list_weaknesses", {"target": host})]))
    s.agent("undetermined", "low", "The sensors covering this host were working.", "signal_monitor",
            ("sensor_checker", "Which sensors are offline?", f"One, but not on {host}.", [("check_sensors", {})]))
    s.agent("undetermined", "low", "The activity fits the weekly scan pattern.", "triage_analyst",
            ("network_watcher", f"Compare {host} with normal.", "A weekly scan of all hosts is normal here.",
             [("search_logs", {"query": f"{host} nids"}), ("get_baseline", {"name": host})]))
    s.agent("benign", "low", "Approved change CHG-5512 matches the host, the account and the time.", "soc_manager",
            ("alert_checker", "Find an approved explanation.", "CHG-5512 started at 10:00 for this host and account.",
             [("search_logs", {"query": "chg-5512"})]))
    s.agent("benign", "low", "Approved scan confirmed. Case closed.", "close",
            ("evidence_auditor", "Confirm the change record.", "It matches the alert.", [("read_evidence", {"evidence_id": "E7"})]))
    return s.replies


SCRIPTS = {"ALERT-1001": incident_script, "ALERT-1002": benign_script}


def work_case(alert_id: str, charter: Charter, team: list[AgentSpec], env: Environment,
              log: Callable[[str], None] = print, phone: Ntfy | None = None,
              approve: Callable[..., bool] | None = None) -> Case:
    """Run a scripted case. The demo approver says yes to everything."""
    def yes(agent: str, tool: str, args: dict[str, str]) -> bool:
        log(f"      {tool} {args['target']}: approved by demo approver (simulated)")
        return True

    return SOC(scripted(SCRIPTS[alert_id]()), charter, team, env, approve or yes, log, phone).handle(alert_id)


def run_demo(charter: Charter, specs: list[AgentSpec], env: Environment, phone: Ntfy | None = None,
             alert_id: str = "ALERT-1001") -> Case:
    print("SCRIPTED DEMO: model replies are canned, so this shows the workflow, not AI judgment.\n")
    print("1. The factory builds the SOC team")
    team = Factory(scripted(factory_script(specs)), charter).build()

    print(f"\n2. Continuous monitoring checks {len(env.data['logs'])} events and raises {len(env.alerts)} alerts")
    for name, alert in env.alerts.items():
        print(f"  {name}: {alert['title']}")

    print(f"\n3. The team works {alert_id}")
    return work_case(alert_id, charter, team, env, phone=phone)
