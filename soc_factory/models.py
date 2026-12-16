"""Data passed between the charter, the factory and the running SOC."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

Effort = Literal["low", "medium", "high"]
Severity = Literal["low", "medium", "high", "critical"]


class Strict(BaseModel):
    # Model output and hand-edited files must match exactly, so unknown fields are errors.
    model_config = ConfigDict(extra="forbid")


# --- Charter: what the SOC must do ---

class Phase(Strict):
    id: str
    title: str
    outcome: str
    next: list[str]


class Capability(Strict):
    id: str
    phase: str
    outcome: str
    tools: list[str]


class Charter(Strict):
    mission: str
    phases: list[Phase]
    capabilities: list[Capability]
    separation_of_duties: list[tuple[str, str]]
    entry: str
    closing: str
    severity: dict[Severity, str]

    @classmethod
    def load(cls, path: Path) -> "Charter":
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))

    def phases_of(self, plan: "AgentPlan") -> set[str]:
        return {c.phase for c in self.capabilities if c.id in plan.capabilities}

    def phase_of(self, plan: "AgentPlan") -> str:
        """The agent's one phase. Only for teams that have passed the policy gate."""
        return next(iter(self.phases_of(plan)))


# --- Factory output: who does it ---

class AgentPlan(Strict):
    """One role in the team, decided by the Architect."""
    name: str
    title: str
    capabilities: list[str]
    mission: str
    handoffs_to: list[str]


class Blueprint(Strict):
    agents: list[AgentPlan]


class Specialist(Strict):
    """An extra agent, proposed by the Architect when the running team has a gap."""
    name: str
    title: str
    supports: str  # the capability it helps with
    mission: str


class SubAgent(Strict):
    """A specialist that does one part of an agent's work. Only sub-agents have tools."""
    name: str
    title: str
    mission: str
    tools: list[str]
    effort: Effort
    instructions: str


class AgentBuild(Strict):
    """How a role works, written by the Builder. It cannot change the plan."""
    effort: Effort
    instructions: str
    sub_agents: list[SubAgent]


class Review(Strict):
    approved: bool
    issues: list[str]


class AgentSpec(AgentBuild, AgentPlan):
    """A complete, runnable agent with its sub-agents."""


def save_specs(specs: list[AgentSpec], folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        text = yaml.safe_dump(spec.model_dump(), sort_keys=False, allow_unicode=True, width=88)
        (folder / f"{spec.name}.yaml").write_text(text, encoding="utf-8")


def load_specs(folder: Path) -> list[AgentSpec]:
    return [
        AgentSpec.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))
        for p in sorted(folder.glob("*.yaml"))
    ]


# --- Runtime: what agents report ---

class Finding(Strict):
    statement: str
    evidence: list[str]


class SubReport(Strict):
    """What a sub-agent tells the agent that gave it a task."""
    summary: str
    findings: list[Finding]


class Report(Strict):
    verdict: Literal["benign", "suspicious", "malicious", "undetermined"]
    severity: Severity
    summary: str
    findings: list[Finding]
    recommended_actions: list[str]
    next: str
    reason_for_next: str
