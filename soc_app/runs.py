"""Runs the agents' work in the background, and records what the browser should show.

There are three kinds of run, and all of them are live: a case on the real infrastructure, worked by the agent team;
the factory's agents creating a new agent; and the factory's Rule Author writing a detection rule for a gap. A run is
a list of events that the browser asks for a few times a second. Every step is also stored in the SOC's database
(soc_app/activity.py), so the agent pages show what really happened, also after a restart.
"""

import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from soc_factory.factory import Factory, FactoryError
from soc_factory.llm import LLM, AgentStopped, models, provider
from soc_factory.models import AgentSpec, Charter, Strict, SubAgent, load_specs
from soc_factory.notify import Ntfy
from soc_factory.orchestrator import TITLE as ORCHESTRATOR
from soc_factory.orchestrator import Orchestrator
from soc_factory.soc import COMMON_RULES, SOC, Case
from soc_factory.tools import CATALOG

from .repository import Repository

ROOT = Path(__file__).resolve().parent.parent
FACTORY = {"Architect": "Designs new agents", "Builder": "Writes their instructions", "Reviewer": "Judges every build independently",
           "Rule Author": "Writes detection rules for gaps the Supervisor finds"}
ANSWER_WITHIN = 30 * 60  # seconds; an unanswered question counts as no
STORED = {"specialist": "specialist", "agent": "took_over", "report": "report", "assign": "handover", "step": "task", "tool": "tool", "created": "created",
          "approval": "asked_person", "answer": "answer", "result": "result", "error": "error", "building": "factory"}


class Stopped(Exception):
    """The person pressed Stop."""


class Company:
    """The team, and what each agent is doing now. Shared by every run."""

    def __init__(self, created: Path = ROOT / "runs" / "created_agents.json") -> None:
        self.repository = Repository(Charter.load(ROOT / "charter.yaml"), load_specs(ROOT / "agents"), created)
        self.folder = created.parent
        self.activity: dict[str, dict[str, Any]] = {}  # agent title -> what it did last, since this start
        self.log: Any = None  # the stored record (soc_app/activity.py), set when the SOC has its database

    @property
    def charter(self) -> Charter:
        return self.repository.charter

    @property
    def specs(self) -> list[AgentSpec]:
        return self.repository.specs

    @property
    def agents(self) -> dict[str, AgentSpec]:
        return {s.name: s for s in self.specs}

    def worked(self, run: "Run", title: str, helper: str, text: str) -> None:
        steps = self.activity.get(title, {}).get("steps", 0) + 1
        self.activity[title] = {"run": run, "helper": helper, "text": text, "time": time.time(), "steps": steps}

    def now(self) -> dict[str, dict[str, Any]]:
        """What each agent is doing. Only the latest one in a run is working at this moment."""
        latest: dict[str, float] = {}
        every = list(self.activity.items())
        for _, a in every:
            latest[a["run"].id] = max(latest.get(a["run"].id, 0), a["time"])
        return {title: {"state": "standby" if not a["run"].active else "working" if a["time"] == latest[a["run"].id] else "on the case",
                        "helper": a["helper"], "text": a["text"], "steps": a["steps"], "where": a["run"].name, "run": a["run"].id}
                for title, a in every}


class Run:
    def __init__(self, company: Company, kind: str, target: str, live: bool = True, options: dict[str, str] | None = None, pace: float = 0,
                 phone: Ntfy | None = None):
        self.phone, self._sending = phone, []
        self.real: dict[str, Any] = {}  # the store, detector and responder; set where the run is started
        self.name = {"agent": "Create an agent", "rule": "Write a detection rule"}.get(kind, f"Case {target}")
        self.id = uuid.uuid4().hex
        self.kind, self.target, self.live, self.options, self.pace = kind, target, live, options or {}, pace
        self._all = company
        self.events: list[dict[str, Any]] = []
        self.status = "running"  # running, waiting, done, failed or stopped
        self.started = time.time()
        self._stop = threading.Event()
        self._answered = threading.Event()
        self._question: str | None = None
        self._answer = False
        self.in_time = True  # whether the last question was answered at all
        self._lock = threading.Lock()

    # --- Used by the server ---

    def start(self) -> None:
        threading.Thread(target=self._work, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._answered.set()

    def asks_about(self, word: str) -> str | None:
        """The id of the question now on screen, when its title names `word`."""
        with self._lock:
            last = next((e for e in reversed(self.events) if e["type"] == "approval"), None)
            return self._question if last and last["id"] == self._question and word in last["title"] else None

    def answer(self, question: str, yes: bool) -> bool:
        """Only the question now on screen can be answered, and only once."""
        with self._lock:
            if self._question is None or question != self._question:
                return False
            self._question, self._answer = None, yes
        self._answered.set()
        return True

    @property
    def active(self) -> bool:
        return self.status in ("running", "waiting")

    @property
    def campaign(self) -> str:
        return self.target if self.kind == "realcase" else self.options.get("campaign", "")

    # --- Reporting ---

    def emit(self, type: str, **details: Any) -> None:
        if self._stop.is_set():
            raise Stopped
        self.events.append({"type": type, "at": round(time.time(), 1), **details})
        log = self._all.log
        if log is not None and type in STORED:
            text = details.get("text") or details.get("title") or details.get("headline") or details.get("need") or details.get("mission") or ""
            if type == "tool":
                text = " ".join(str(a) for a in details.get("args", []))[:300]
            log.record(details.get("agent") or (ORCHESTRATOR if type == "assign" else "SOC"), "factory" if details.get("phase") == "factory"
                       else STORED[type], str(text), run=self.id, campaign=self.campaign, phase=str(details.get("phase") or ""),
                       sub_agent=str(details.get("sub_agent") or ""), tool=str(details.get("tool") or ""),
                       target=str(details.get("to") or details.get("next") or ""), model=str(details.get("ai") or ""),
                       **{k: details[k] for k in ("verdict", "severity", "error", "changes", "failed_check", "yes", "ok", "reason") if k in details})

    def wait(self, share: float = 1) -> None:
        if self._stop.wait(self.pace * share):
            raise Stopped

    def notify(self, title: str, message: str, severity: str) -> None:
        """Show a message, and send it to the phone if one is set up.

        Callers pass only fixed sentences: never hosts, accounts, log text or AI output.
        """
        id = uuid.uuid4().hex
        self.emit("notify", id=id, title=title, message=message, severity=severity, phone=self.phone is not None)
        if self.phone:
            before = self._sending[-1] if self._sending else None

            def send() -> None:  # in the background, in order: a slow phone must not slow the defense
                if before:
                    before.join()
                if self._stop.is_set():
                    return
                try:
                    self.phone.send(title, message, severity)
                    self.events.append({"type": "delivery", "id": id, "ok": True})
                except Exception as e:  # noqa: BLE001
                    self.events.append({"type": "delivery", "id": id, "ok": False, "reason": type(e).__name__})

            self._sending.append(threading.Thread(target=send, daemon=True))
            self._sending[-1].start()

    def approve(self, title: str, detail: str) -> bool:
        question = uuid.uuid4().hex
        self._answered.clear()
        with self._lock:
            self._question = question
        self.emit("approval", id=question, title=title, detail=detail)
        self.status = "waiting"
        in_time = self._answered.wait(ANSWER_WITHIN)
        with self._lock:
            self._question = None
            yes = in_time and self._answer is True
            self.in_time = bool(in_time)
        if self._stop.is_set():
            raise Stopped
        self.status = "running"
        self.emit("answer", id=question, yes=yes)
        return yes

    # --- The work itself ---

    def _work(self) -> None:
        log = self._all.log
        if log is not None:
            log.purpose.value = {"realcase": f"case {self.target}", "agent": "create an agent", "rule": "write a detection rule"}[self.kind]
        try:
            if self.kind == "realcase":
                self._real_case()
            elif self.kind == "agent":
                spec = self.create_agent(self.target, self.options.get("requested_by", "A person"), self.options.get("gap", ""))
                self.emit("outcome", ok=spec is not None, text=f"{spec.title} joined the team." if spec else "No agent was added.")
            elif self.kind == "rule":
                self._write_rule()
            else:
                raise ValueError(f"There is no run of kind {self.kind}.")
            for sending in self._sending:  # so that the browser hears how each message went
                sending.join(15)
            self.status = "done"
        except Stopped:
            self.status = "stopped"
        except (Exception, SystemExit) as e:  # shown to the person, never hidden
            self.events.append({"type": "error", "text": f"{type(e).__name__}: {e}"})
            if log is not None:
                log.record("SOC", "error", f"{type(e).__name__}: {e}", run=self.id, campaign=self.campaign)
            self.status = "failed"
        finally:
            if done := self.real.get("done"):
                try:
                    done(self)
                except Exception:  # noqa: BLE001
                    pass

    def _llms(self, log: Any) -> tuple[LLM, LLM]:
        """The models that do the work and the one that reviews it. Tests pass scripted ones."""
        if self.real.get("llm"):
            return self.real["llm"], self.real.get("reviewer") or self.real["llm"]
        return LLM(models(), log=log), LLM(models("reviewer"), log=log)

    def create_agent(self, need: str, requested_by: str, gap: str = "") -> AgentSpec | None:
        """Let the factory's agents create an agent. It joins the team only if a person says yes."""
        self.emit("building", need=need, requested_by=requested_by, agent="Architect", phase="factory")

        def log(line: str) -> None:
            author, _, text = line.partition(": ")
            if author not in FACTORY:
                return self.emit("note", text=line.strip())
            if draft := re.match(r"\w+ attempt (\d) rejected by (\w+): (.*)", text):  # in words for people
                who = "the Reviewer" if draft[2] == "Reviewer" else "the policy check"
                text = f"Draft {draft[1]} was rejected by {who}: {draft[3].split('; allowed:')[0].replace('_', ' ')}."
            rejected, text = "rejected by" in text, text[0].upper() + text[1:]
            self._all.worked(self, author, "", text)
            self.emit("step", phase="factory", agent=author, sub_agent=FACTORY[author], text=text, tone="bad" if rejected else "good")
            self.wait()

        llm, reviewer = self._llms(log)
        self.emit("note", text="The Architect is designing an agent with live AI. This takes a minute or two.")
        try:
            spec, supports = Factory(llm, self._all.charter, log, reviewer).create_specialist(self._all.specs, need)
        except (FactoryError, AgentStopped) as e:
            self.emit("note", text=f"No agent was created. {e}")
            return None
        written, reviewed = llm.last_model or "", reviewer.last_model or ""
        log(f"Reviewer: checked the final version and approved it. Written by {written}, reviewed by {reviewed}.")
        if not self.approve(f"Add {spec.title} to the team?", f"{spec.mission} It can only read. It cannot change any system."):
            return None
        try:
            self._all.repository.add(spec, supports, need, requested_by, gap, {"written_by": written, "reviewed_by": reviewed})
        except ValueError as e:  # the team changed while the person was deciding
            self.emit("note", text=f"The agent could not join the team. {e}")
            return None
        self._all.worked(self, spec.title, "", "Joined the team.")
        self.emit("created", agent=spec.title, mission=spec.mission, sub_agents=[s.title for s in spec.sub_agents], requested_by=requested_by,
                  phase=self._all.charter.phase_of(spec), text=f"Created for: {need[:300]}")
        self.wait()
        return spec

    def _write_rule(self) -> None:
        """The Rule Author writes a detection rule for a gap; code checks and replays it; a person decides. See soc_app/supervisor.py."""
        from .supervisor import write_rule  # here, because the supervisor module needs this one

        write_rule(self)

    def _real_case(self) -> None:
        """A campaign on the real infrastructure, worked by the agent team under the runtime's rules."""
        from .real import RealEnvironment

        real, status = self.real, "needs_human"
        try:
            env = RealEnvironment(self.target, real["store"], real["detector"], real["responder"], self._stop,
                                  note=lambda text: self.emit("note", text=text), parts=real)
            lookup = light = None
            if real.get("llm"):  # scripted replies, for tests
                llm, orchestrator, lookup = real["llm"], real.get("orchestrator"), real.get("lookup")
            else:
                llm = LLM(models(), log=lambda text: self.emit("note", text=text.strip()))
                if provider()["lookup"]:
                    lookup = LLM(models("lookup"), log=lambda text: self.emit("note", text=text.strip()))
                if provider()["medium"]:
                    light = LLM(models("medium"), log=lambda text: self.emit("note", text=text.strip()))
                orchestrator = Orchestrator(LLM(models("medium"), log=lambda _: None), COMMON_RULES)
            self.emit("case", alert=env.alerts[self.target], id=self.target, real=True)
            case = RealSOC(self, llm, self._all.charter, self._all.specs, env, env.approve, log=lambda _: None, phone=Feed(self),
                           orchestrator=orchestrator, lookup=lookup, light=light).handle(self.target)
            if self._stop.is_set():
                raise Stopped
            saved, status = case.save(real["folder"]), case.status
        finally:
            real["finished"](self.target, status)  # a failed or stopped case leaves the campaign to a person
        last = case.reports[-1] if case.reports else None
        reason = next((e["reason"] for e in reversed(case.audit) if e["event"] == "escalated_to_human"), "")  # not a phone message after it
        self.emit("result", source="scripted replies (a test)" if real.get("llm") else llm.last_model or "live AI",
                  headline="The case is closed: every repair check passed and nothing is still isolated or locked." if case.status == "closed"
                  else "A person must take over this case.",
                  figures={"Verdict": last["verdict"] if last else "none", "Severity": last["severity"] if last else "none",
                           "Agents used": str(len(case.reports)), "Evidence": str(len(case.evidence)),
                           "Actions inside the plan": str(sum(e["event"] == "approval" and e["approved"] for e in case.audit)),
                           "Saved as": saved.name},
                  advice=last["summary"] if case.status == "closed" and last else f"Reason: {reason}",
                  next_steps=last["recommended_actions"] if last else [])


class Feed:
    """Gives the SOC's own messages to the run, which shows them and sends them on."""

    def __init__(self, run: Run):
        self.run = run

    def send(self, title: str, message: str, severity: str = "medium") -> None:
        self.run.notify(title, message, severity)


class WatchedSOC(SOC):
    """The same SOC, reporting to the browser and the record as it works. It changes no rule."""

    def __init__(self, run: Run, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.run = run

    def _run_agent(self, spec: AgentSpec, case: Case, work: list[dict[str, Any]]) -> Any:
        self.run._all.worked(self.run, spec.title, "", "Took over the case.")
        self.run.emit("agent", phase=self.charter.phase_of(spec), agent=spec.title, text="Took over the case.")
        self.run.wait(.6)
        report = super()._run_agent(spec, case, work)
        target = self.agents.get(report.next)
        self.run.emit("report", phase=self.charter.phase_of(spec), agent=spec.title, verdict=report.verdict, severity=report.severity,
                      text=report.summary, next=target.title if target else {"close": "Close the case"}.get(report.next, "A person"),
                      next_phase=self.charter.phase_of(target) if target else None, ai=self.used.last_model or "")
        self.run.wait()
        return report

    def _assign(self, case: Case, spec: AgentSpec, report: Any) -> str:
        chosen = super()._assign(case, spec, report)
        title = self.agents[chosen].title if chosen in self.agents else "A person"
        if given := case.assignment:
            self.run._all.worked(self.run, ORCHESTRATOR, "", f"Gave the case to the {title}.")
            self.run.emit("assign", to=title, task=given["task"], reason=given["reason"], ai=self.orchestrator.model, changed=chosen != report.next,
                          text=given["task"], phase="orchestrate")
            self.run.wait(.4)
        log = self.run._all.log
        if log is not None:  # who really gave the case to whom: the lines of the agent map
            log.record(spec.title, "handover", report.reason_for_next, run=self.run.id, campaign=self.run.campaign,
                       phase=self.charter.phase_of(spec), target=title)
        return chosen

    def _created(self, spec: AgentSpec, sub: SubAgent, made: dict[str, Any]) -> None:
        self.run.emit("specialist", phase=self.charter.phase_of(spec), agent=spec.title, sub_agent=sub.title, by=made["by"], depth=made["depth"], tools=sub.tools,
                      text=f"{made['by']} created the {sub.title}: {sub.mission}")
        self.run.wait(.4)

    def _worked(self, spec: AgentSpec, sub: SubAgent, entry: dict[str, Any]) -> None:
        self.run._all.worked(self.run, spec.title, sub.title, entry["summary"])
        self.run.emit("step", phase=self.charter.phase_of(spec), agent=spec.title, sub_agent=sub.title, text=entry["summary"], tone="",
                      ai=self.used.last_model or "")
        self.run.wait(.4)

    def _run_tool(self, spec: AgentSpec, sub: SubAgent, case: Case, steps: list[dict[str, Any]], name: str, args: Any) -> tuple[str, bool]:
        content, is_error = super()._run_tool(spec, sub, case, steps, name, args)
        shown = content if len(content) < 500 else content[:500] + " ... (shortened)"
        self.run.emit("tool", agent=spec.title, phase=self.charter.phase_of(spec), sub_agent=sub.title, tool=name,
                      args=list(args.values()) if isinstance(args, dict) else [], result=shown,
                      error=is_error, changes=name in CATALOG and CATALOG[name].needs_approval,
                      failed_check=name == "verify_repair" and '"passed": false' in content)
        self.run.wait(.25)
        return content, is_error


class RealSOC(WatchedSOC):
    """The same SOC on the real infrastructure. It only tells the environment which sub-agent is acting, for the record."""

    def _run_tool(self, spec: AgentSpec, sub: SubAgent, case: Case, steps: list[dict[str, Any]], name: str, args: Any) -> tuple[str, bool]:
        self.env.actor = f"{sub.title} ({spec.title})"
        return super()._run_tool(spec, sub, case, steps, name, args)


class RuleDraft(Strict):
    """What the Rule Author writes. Code turns it into a rule, checks it and replays it; nothing here is trusted."""
    name: str
    kind: str
    component: str
    event_kind: str
    key: str
    at_least: int
    within: int
    distinct: str
    statuses: list[int] = []  # answers the event must have had
    flag: str = ""            # a true-or-false field that must be true
    severity: str
    technique: str
    stage: str
    why: str


__all__ = ["Company", "Run", "Stopped", "Feed", "WatchedSOC", "RealSOC", "RuleDraft", "FACTORY", "ROOT", "json"]
