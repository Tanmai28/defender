"""For tests only: a stand-in for an AI provider that returns queued replies in order.

The application never uses it. Tests use it so that they never call a provider, while every other part they
exercise (the runtime, the policy gate, the tools, approvals and repair checks) is the real thing.
"""

import json
from types import SimpleNamespace as Obj
from typing import Any

from .llm import LLM, Model

ToolCall = tuple[str, dict[str, str]]


class ScriptedClient:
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
