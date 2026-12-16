"""The Orchestrator: an AI agent that decides which main agent works next, and what it must find out.

It has no tools and no power of its own. Code gives it the agents it may choose from, checks its choice and
keeps every other rule. It cannot block, approve or close anything, and cannot overrule an agent that asks for a person.
"""

from .llm import LLM
from .models import AgentSpec, Strict

TITLE = "Orchestrator"
MISSION = "Decides which main agent works next, and gives it a clear task. It has no tools, and cannot act, approve or close a case."
HUMAN = "human"


class Assignment(Strict):
    agent: str
    task: str
    reason: str


class Orchestrator:
    """Without a model it follows the usual choice, for scripted runs."""

    def __init__(self, llm: LLM | None, rules: str):
        self.llm, self.rules = llm, rules

    @property
    def model(self) -> str:
        return self.llm.last_model or "" if self.llm else ""

    def assign(self, options: list[AgentSpec], situation: str, usual: str, usual_task: str = "", human: bool = False) -> Assignment:
        """Choose one of `options`. `human` also allows handing the work to a person. Raises if there is no valid choice."""
        names = [s.name for s in options] + ([HUMAN] if human else [])
        if self.llm is None:
            return Assignment(agent=usual, task=usual_task, reason="This is the usual next agent.")
        schema = Assignment.model_json_schema()
        schema["properties"]["agent"] = {"type": "string", "enum": names}
        team = "\n".join(f"- {s.name}: {s.title}. {s.mission}" for s in options) + ("\n- human: a person, when evidence conflicts or nobody fits" if human else "")
        return self.llm.ask(
            system=f"{self.rules}\n\nYou are the Orchestrator of a Security Operations Center. You have no tools and cannot act. Choose the one main agent "
                   "that should work next, and give it a task. `agent` is a name from the list. `task` is one short, specific sentence on what to find out or "
                   "do. `reason` is one short sentence on why this agent. Write plain words for people watching a screen, and use only the facts given.\n\n"
                   f"Agents you may choose:\n{team}",
            prompt=f"Assign the next piece of work.\n\n{situation}", output=Assignment, schema=schema, effort="low",
            problem=lambda a: None if a.agent in names else f"agent must be one of: {', '.join(names)}")
