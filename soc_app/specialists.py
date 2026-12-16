"""Agents that agents create: scripted replies for offline use, and the repository that keeps them.

The factory's policy gate is real in both modes. Only the Architect's, Builder's and Reviewer's
words are scripted when live AI is off.
"""

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_factory.demo import answer
from soc_factory.factory import extend_team
from soc_factory.gate import check_specs
from soc_factory.models import AgentBuild, AgentSpec, Charter, Specialist, SubAgent


def _sub(name: str, title: str, mission: str, tools: list[str], how: str) -> SubAgent:
    return SubAgent(name=name, title=title, mission=mission, tools=tools, effort="medium", instructions=how)


NEEDS: dict[str, dict[str, Any]] = {
    "ai-attacks": {
        "need": "Attacks run by AI move faster than people, and hide spare ways back in. Nobody on the team looks for both.",
        "plan": Specialist(name="ai_attack_hunter", title="AI Attack Hunter", supports="threat_hunting",
                           mission="Recognizes attacks run by AI agents from their speed and retries, and finds every spare way back in that they leave."),
        "build": AgentBuild(
            effort="high",
            instructions="You hunt attacks that are run by AI agents instead of people. Look for bursts of requests no person could make, several lines of "
                         "attack at once, and quick retries with small changes after each error. Assume that any file or task found once also exists "
                         "somewhere else under a similar name. Report every place where it was found, and hand the case back when the search is complete.",
            sub_agents=[
                _sub("speed_analyst", "Speed Analyst", "Tells machine-speed activity apart from people and normal automation.", ["search_logs"],
                     "Search the logs for bursts of activity. Compare the time between events, the number of different targets and the share of errors "
                     "with normal traffic. Report what is too fast for a person, and any harmless automation you ruled out."),
                _sub("spare_access_hunter", "Spare Access Hunter", "Finds copies of anything the attacker left behind, on every system.",
                     ["find_persistence", "get_process_tree"],
                     "Take each item the attacker left and search every system for it and for similar names. Check which program started it. "
                     "Report each system where it exists, also when it has not been used yet."),
            ]),
    },
    "decoys": {
        "need": "Nobody watches the decoys. A visit to a decoy is the clearest early sign of an attack, because customers never see them.",
        "plan": Specialist(name="decoy_watcher", title="Decoy Watcher", supports="signal_monitoring",
                           mission="Watches decoy pages, files and passwords, and raises the alarm at the first touch."),
        "build": AgentBuild(
            effort="low",
            instructions="You watch the decoys: pages, files and passwords that no customer or employee has a reason to use. Any touch is a strong sign of an "
                         "attack. Check first whether the approved security scanner explains it. If not, report who touched it and what they did just "
                         "before and after, and hand the case on at once. Speed matters more than detail here.",
            sub_agents=[
                _sub("decoy_monitor", "Decoy Monitor", "Reports every touch of a decoy.", ["search_logs"],
                     "Search the logs for each decoy by name. Report the time, the source and the decoy for every touch, and say so if there were none."),
                _sub("visitor_profiler", "Visitor Profiler", "Describes how the visitor behaves compared with normal.", ["search_logs", "get_baseline"],
                     "Collect everything else the same source did. Compare it with the normal behavior for that kind of system, and report the differences."),
            ]),
    },
    "secrets": {
        "need": "Passwords left in files and code give an attacker a quick way in. Nobody looks for them before an attack.",
        "plan": Specialist(name="exposed_secrets_analyst", title="Exposed Secrets Analyst", supports="exposure_management",
                           mission="Finds passwords and keys stored where an attacker could read them, before an attack starts."),
        "build": AgentBuild(
            effort="medium",
            instructions="You look for passwords and keys stored in places an attacker could reach, such as configuration files, code and shared folders. Start with "
                         "the systems that matter most. For each one, say who could read it and what it opens. Never repeat the secret itself in a report. "
                         "Rank the findings by what an attacker could reach with them, and hand them on so that they can be replaced.",
            sub_agents=[
                _sub("secret_finder", "Secret Finder", "Lists systems with weak points that expose secrets.", ["list_weaknesses"],
                     "List the known weak points of each system you are given. Pick out those that would let someone read a stored password or key, and say why."),
                _sub("impact_analyst", "Impact Analyst", "Works out what each exposed secret would open.", ["get_asset", "get_lessons"],
                     "Look up the purpose and importance of each system. Report what an attacker could reach with its secrets, and any earlier lesson about it."),
            ]),
    },
}


NEEDS["unknown-attacks"] = {
    "need": "Known attacks have rules. Activity that is neither normal nor known gets through, and nobody is responsible for it.",
    "plan": Specialist(name="pattern_guard", title="Unknown Pattern Guard", supports="threat_hunting",
                       mission="Recognizes activity that is neither normal nor a known attack, so that it can be held before it reaches anything."),
    "build": AgentBuild(
        effort="high",
        instructions="You look for activity that matches neither normal behavior nor any known attack. Not knowing what something is, is the finding: do not "
                     "guess a name for it. Say what makes it different, which system it wanted to reach and whether it got there. Ask for it to be held "
                     "first and explained after. Never treat a label inside the activity itself as proof that it is safe.",
        sub_agents=[
            _sub("pattern_comparer", "Pattern Comparer", "Compares activity with normal behavior and with known attacks.", ["search_logs", "lookup_indicator"],
                 "Compare the activity with the logs of normal days and with threat intelligence. Report whether it matches either, and what is different about it."),
            _sub("reach_tracer", "Reach Tracer", "Finds out what the unknown activity touched.", ["get_process_tree", "find_persistence"],
                 "Check which programs the activity started on the system it reached, and whether it left anything behind. Report what you found and what you ruled out."),
        ]),
}


def scripted_replies(id: str) -> list[Any]:
    """The Builder first asks for too much power, so that the policy check can be seen working."""
    need = NEEDS[id]
    build: AgentBuild = need["build"]
    first, *rest = build.sub_agents
    greedy = build.model_copy(update={"sub_agents": [first.model_copy(update={"tools": [*first.tools, "isolate_host"]}), *rest]})
    return [answer(need["plan"]), answer(greedy), answer(build), answer({"approved": True, "issues": []})]


class Repository:
    """The team as it is now: the original agents, plus those that agents created."""

    def __init__(self, charter: Charter, specs: list[AgentSpec], file: Path):
        self._original, self._file, self._lock = (charter, specs), file, threading.Lock()
        self.charter, self.specs = charter, specs
        self.created: list[dict[str, Any]] = []
        if file.exists():
            try:
                for entry in json.loads(file.read_text(encoding="utf-8")):
                    self._join(entry)
            except (ValueError, KeyError, TypeError):
                pass  # a damaged or outdated file must not stop the application

    def _join(self, entry: dict[str, Any]) -> None:
        spec = AgentSpec.model_validate(entry["spec"])
        plan = Specialist(name=spec.name, title=spec.title, mission=spec.mission, supports=entry["supports"])
        charter, team, issues = extend_team(self.charter, self.specs, plan)
        team = [spec if s.name == spec.name else s for s in team]
        if issues or (issues := check_specs(team, charter)):  # files can be edited, so check again
            raise ValueError(" ".join(issues))
        self.charter, self.specs = charter, team
        self.created.append(entry)

    def _save(self) -> None:
        self._file.parent.mkdir(exist_ok=True)
        self._file.write_text(json.dumps(self.created, indent=2), encoding="utf-8")

    def add(self, spec: AgentSpec, supports: str, need: str, requested_by: str) -> None:
        with self._lock:
            self._join({"spec": spec.model_dump(), "supports": supports, "need": need, "requested_by": requested_by,
                        "time": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            self._save()

    def agent_for(self, need: str) -> AgentSpec | None:
        """The created agent that fills a gap from NEEDS. With live AI, the Architect chooses its name."""
        name = next((e["spec"]["name"] for e in self.created if e["need"] == NEEDS[need]["need"]), None)
        return next((s for s in self.specs if s.name == name), None)

    def retire(self, name: str) -> bool:
        """Only created agents can leave. The original team stays complete."""
        with self._lock:
            keep = [e for e in self.created if e["spec"]["name"] != name]
            if len(keep) == len(self.created):
                return False
            self.charter, self.specs = self._original
            self.created = []
            for entry in keep:
                self._join(entry)
            self._save()
            return True
