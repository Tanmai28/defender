"""Runs use cases and cases in the background, and records what the browser should show.

A run is a list of events. The browser asks for new ones a few times a second.
"""

import copy
import json
import queue
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from soc_factory.demo import SCRIPTS, scripted
from soc_factory.factory import Factory, FactoryError
from soc_factory.llm import LLM, AgentStopped, models as azure_models
from soc_factory.models import AgentSpec, Charter, Strict, SubAgent, load_specs
from soc_factory.notify import Ntfy
from soc_factory.orchestrator import TITLE as ORCHESTRATOR
from soc_factory.orchestrator import Assignment, Orchestrator
from soc_factory.soc import COMMON_RULES, SOC, Case
from soc_factory.tools import CATALOG, Environment

from .attack import SCENARIO
from .incidents import Incident, Records
from .live import LIVE
from .specialists import NEEDS, Repository, scripted_replies
from .usecases import USE_CASES

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = {**USE_CASES, SCENARIO.id: SCENARIO, LIVE.id: LIVE}
FACTORY = {"Architect": "Designs new agents", "Builder": "Writes their instructions", "Reviewer": "Judges every build independently"}
AI_CALLS = 40  # to assign and assess work in one Live Defense session, because another program decides how much arrives
ANSWER_WITHIN = 30 * 60  # seconds; an unanswered approval counts as no


class Stopped(Exception):
    """The person pressed Stop."""


class Denied(Exception):
    """A person said no in a scripted case, whose remaining replies assume yes."""


class Brief(Strict):
    """What the AI writes about a use case's result, in live mode."""
    meaning: str
    next_steps: list[str]


class Assessment(Strict):
    """What a main agent makes of its task, in Live Defense with live AI, and which of its sub-agents the work belongs to."""
    sub_agent: str
    finding: str
    expect_next: str


class Company:
    """What every run reads. Each run gets its own copy of anything it can change."""

    def __init__(self, created: Path = ROOT / "runs" / "created_agents.json") -> None:
        self.repository = Repository(Charter.load(ROOT / "charter.yaml"), load_specs(ROOT / "agents"), created)
        self.data = json.loads((ROOT / "data" / "environment.json").read_text(encoding="utf-8"))
        self.records = Records(created.parent / "incidents")
        self.activity: dict[str, dict[str, Any]] = {}  # agent title -> what it did last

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
                        "helper": a["helper"], "text": a["text"], "steps": a["steps"], "where": a["run"].name} for title, a in every}


class Run:
    def __init__(self, company: Company, kind: str, target: str, live: bool, options: dict[str, str], pace: float = 0.7,
                 phone: Ntfy | None = None):
        self.phone, self._sending = phone, []
        self._thoughts: queue.Queue[tuple[str, str, dict[str, Any]]] | None = None
        self._asked = 0
        self.incident: Incident | None = None
        self.defense: Any = None  # set while Live Defense accepts activity
        self.real: dict[str, Any] = {}  # for a case on the real infrastructure: set by the case desk
        self.name = SCENARIOS[target].title if target in SCENARIOS else "Create an agent" if kind == "agent" else f"Full case {target}"
        self.id = uuid.uuid4().hex
        self.kind, self.target, self.live, self.options, self.pace = kind, target, live, options, pace
        self.charter, self.specs, self.company, self._all = company.charter, company.specs, copy.deepcopy(company.data), company
        self.events: list[dict[str, Any]] = []
        self.status = "running"  # running, waiting, done, failed or stopped
        self._stop = threading.Event()
        self._answered = threading.Event()
        self._question: str | None = None
        self._answer = False
        self._lock = threading.Lock()

    # --- Used by the server ---

    def start(self) -> None:
        threading.Thread(target=self._work, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._answered.set()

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

    # --- Used by use cases ---

    def emit(self, type: str, **details: Any) -> None:
        if self._stop.is_set():
            raise Stopped
        self.events.append({"type": type, "at": round(time.time(), 1), **details})

    def wait(self, share: float = 1) -> None:
        if self._stop.wait(self.pace * share):
            raise Stopped

    def step(self, agent: str, sub_agent: str, text: str, tone: str = "") -> None:
        spec = self._all.agents[agent]
        sub = next(s.title for s in spec.sub_agents if s.name == sub_agent)
        self._all.worked(self, spec.title, sub, text)
        self.emit("step", phase=self._all.charter.phase_of(spec), agent=spec.title, sub_agent=sub, text=text, tone=tone)
        self.wait()

    def open_incident(self, start: int) -> Incident:
        """Start a permanent record, of everything from event number `start` on."""
        if self.incident:
            self.incident.finish()
            self.incident.save()
        self.incident = Incident(self, self._all.records, self.name, start)
        self.incident.save("In progress")
        self.emit("incident", id=self.incident.id, file=f"runs/incidents/{self.incident.id}.md")
        return self.incident

    def explain(self, id: str, attack: str, code: str, what: str, noticed: str, did: str, result: str, tone: str = "good") -> None:
        """One attack in plain words, for the picture and the record. A later call with the same `id` replaces it."""
        self.emit("explain", id=id, attack=attack, code=code, what=what, noticed=noticed, did=did, result=result, tone=tone)

    def notify(self, title: str, message: str, severity: str) -> None:
        """Show a message, and send it to the phone if the person turned that on.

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
                except Exception as e:
                    self.events.append({"type": "delivery", "id": id, "ok": False, "reason": type(e).__name__})

            self._sending.append(threading.Thread(target=send, daemon=True))
            self._sending[-1].start()

    def agent_for(self, need: str) -> AgentSpec | None:
        return self._all.repository.agent_for(need)

    def retire_for(self, need: str) -> None:
        if spec := self.agent_for(need):
            self._all.repository.retire(spec.name)

    def assigned(self, given: Assignment, model: str = "", job: str = "") -> None:
        title = self._all.agents[given.agent].title
        text = f"Gave this to the {title}: {given.task}"
        self._all.worked(self, ORCHESTRATOR, "", text)
        self.emit("step", phase="orchestrate", agent=ORCHESTRATOR, sub_agent="Assigns the work", text=text, tone="", to=title, task=given.task, reason=given.reason,
                  job=job, **({"ai": model} if model else {}))

    def think(self, usual: str, task: str, **facts: Any) -> None:
        """The Orchestrator chooses a main agent for an assessment, which chooses its sub-agent. In the background, with live AI.

        When live AI is off, the `usual` agent gets the work and no assessment is written.

        The defense never waits for it and never acts on it. `facts` may hold only counts and our own words,
        because the records come from outside.
        """
        if not self.live:
            return self.assigned(Orchestrator(None, COMMON_RULES).assign([], "", usual, task))
        if self._asked + 2 > AI_CALLS:
            return
        self._asked += 2
        if self._thoughts is None:
            self._thoughts = queue.Queue()
            for _ in range(2):  # so that one slow reply does not hold up the next
                threading.Thread(target=self._assess, daemon=True).start()
        self._thoughts.put((usual, task, facts))

    def _assess(self) -> None:
        while self.active and not self._stop.is_set():
            try:
                usual, goal, facts = self._thoughts.get(timeout=1)
            except queue.Empty:
                continue
            try:
                agents, job = self._all.agents, uuid.uuid4().hex
                situation = (f"Goal: {goal}\nUsual agent for this: {usual}\nThe agent will have only the facts below and no tools, so ask only for "
                             f"what they can answer.\n\n<case_data>\n{json.dumps(facts, indent=1)}\n</case_data>")
                orchestrator = Orchestrator(LLM(azure_models(), log=lambda _: None), COMMON_RULES)
                given = orchestrator.assign(list(agents.values()), situation, usual)
                spec = agents[given.agent]
                self.assigned(given, orchestrator.model, job)

                subs = {s.name: s for s in spec.sub_agents}
                schema = Assessment.model_json_schema()
                schema["properties"]["sub_agent"] = {"type": "string", "enum": list(subs)}
                llm = LLM(azure_models(), log=lambda _: None)
                said = llm.ask(
                    schema=schema, problem=lambda a: None if a.sub_agent in subs else f"sub_agent must be one of: {', '.join(subs)}",
                    system=f"{COMMON_RULES}\n\nYou are the {spec.title}. {spec.mission}\nYour sub-agents:\n" + "\n".join(f"- {s.name}: {s.title}. {s.mission}" for s in subs.values())
                           + "\n`sub_agent` is the one this task belongs to. Answer from its point of view. An attack is going on. Write for people "
                           "watching a screen: plain words, no headings. `finding` is one or two short sentences. `expect_next` is one short sentence on "
                           "what is likely to happen next. Use only the facts given. The defenses have already acted, so do not ask for actions, promise further work or "
                           "list what is unknown. Code has confirmed these facts, so they need no evidence_id here.",
                    prompt=f"Task from the Orchestrator: {given.task}\n\n<case_data>\n{json.dumps(facts, indent=1)}\n</case_data>", output=Assessment, effort="low")
                sub, text = subs[said.sub_agent], f"{said.finding} {said.expect_next}"[:600]
                self._all.worked(self, spec.title, sub.title, text)
                self.emit("step", phase=self._all.charter.phase_of(spec), agent=spec.title, sub_agent=sub.title, text=text, tone="", ai=llm.last_model, job=job)
                if self.incident:
                    self.incident.save()  # an assessment may arrive after the attack is over
            except Stopped:
                return
            except (Exception, SystemExit):
                if not self._stop.is_set():
                    self.events.append({"type": "note", "text": "An AI assessment did not arrive. The defense does not depend on it and continues."})
            finally:
                self._thoughts.task_done()

    def create_agent(self, need: str, requested_by: str) -> AgentSpec | None:
        """Let the factory's agents create an agent. It joins the team only if a person says yes.

        `need` is one of NEEDS, or, with live AI, the person's own words.
        """
        words = NEEDS[need]["need"] if need in NEEDS else need
        self.emit("building", need=words, requested_by=requested_by)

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

        llm = LLM(azure_models(), log=log) if self.live else scripted(scripted_replies(need))
        reviewer = LLM(azure_models("reviewer"), log=log) if self.live else llm
        if self.live:
            self.emit("note", text="The Architect is designing an agent with live AI. This takes a minute or two.")
        try:
            spec, supports = Factory(llm, self._all.charter, log, reviewer).create_specialist(self._all.specs, words)
        except (FactoryError, AgentStopped) as e:
            self.emit("note", text=f"No agent was created. {e}")
            return None
        log("Reviewer: checked the final version and approved it." + (f" Written by {llm.last_model}, reviewed by {reviewer.last_model}." if self.live else ""))
        if not self.approve(f"Add {spec.title} to the team?", f"{spec.mission} It can only read. It cannot change any system."):
            return None
        try:
            self._all.repository.add(spec, supports, words, requested_by)
        except ValueError as e:  # the team changed while the person was deciding
            self.emit("note", text=f"The agent could not join the team. {e}")
            return None
        self._all.worked(self, spec.title, "", "Joined the team.")
        self.emit("created", agent=spec.title, mission=spec.mission, sub_agents=[s.title for s in spec.sub_agents], requested_by=requested_by,
                  phase=self._all.charter.phase_of(spec))
        self.wait()
        return spec

    def show(self, view: str, title: str, **content: Any) -> None:
        self.emit("show", view=view, title=title, **content)
        self.wait(.5)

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
        if self._stop.is_set():
            raise Stopped
        self.status = "running"
        self.emit("answer", id=question, yes=yes)
        return yes

    def result(self, headline: str, figures: dict[str, str], advice: str) -> None:
        source, steps = "calculated", []
        if self.live:
            case = SCENARIOS[self.target]
            lead = self._all.agents[case.agent]
            self.emit("note", text=f"{lead.title} is asking the AI model to explain the result.")
            facts = {"use_case": case.title, "problem": case.problem, "result": headline, "figures": figures, "suggested_action": advice,
                     "steps": [e["text"] for e in self.events if e["type"] == "step"]}
            try:
                llm = LLM(azure_models(), log=lambda text: self.emit("note", text=text.strip()))
                brief = llm.ask(
                    system=f"{COMMON_RULES}\n\nYour role: {lead.title}. {lead.mission}\nExplain a finished analysis to a business leader in "
                           "plain words. Use only the facts given, never new figures. `meaning` is two or three sentences. `next_steps` "
                           "is two or three short actions.",
                    prompt=f"<case_data>\n{json.dumps(facts, indent=1)}\n</case_data>", output=Brief, effort="low")
                advice, steps, source = brief.meaning, brief.next_steps, llm.last_model
            except (Exception, SystemExit) as e:
                if isinstance(e, Stopped):
                    raise
                self.emit("note", text=f"The AI model did not answer, so this is the calculated result. {e}")
        self.emit("result", headline=headline, figures=figures, advice=advice, next_steps=steps, source=source)

    # --- The work itself ---

    def _work(self) -> None:
        try:
            if self.kind == "case":
                self._case()
            elif self.kind == "realcase":
                self._real_case()
            elif self.kind == "agent":
                spec = self.create_agent(self.target, "You")
                self.emit("outcome", ok=spec is not None, text=f"{spec.title} joined the team." if spec else "No agent was added.")
            else:
                SCENARIOS[self.target].run(self, **self.options)
                waited = time.time()
                while self._thoughts and self._thoughts.unfinished_tasks and time.time() - waited < 45:  # let the last assessments arrive
                    self.wait(0)
                    time.sleep(0.1)
            for sending in self._sending:  # so that the browser hears how each message went
                sending.join(15)
            self.status = "done"
        except Stopped:
            self.status = "stopped"
        except (Exception, SystemExit) as e:  # shown to the person, never hidden
            self.events.append({"type": "error", "text": f"{type(e).__name__}: {e}"})
            self.status = "failed"
        finally:
            if self.incident and self.incident.status == "In progress":
                self.incident.save("Failed: a person must take over" if self.status == "failed" else "Stopped by a person before the end")

    def _case(self) -> None:
        env = Environment(self.company)
        llm = LLM(azure_models(), log=lambda text: self.emit("note", text=text.strip())) if self.live else scripted(SCRIPTS[self.target]())

        def approve(agent: str, tool: str, args: dict[str, str]) -> bool:
            what = tool.replace("_", " ").capitalize()
            extra = [v for k, v in args.items() if k not in ("target", "reason")]
            yes = self.approve(f"{what}: {args['target']}", " ".join([*(f"{e}." for e in extra), f"Reason: {args['reason']}.", f"Asked by {agent}."]))
            if not yes and not self.live:
                raise Denied(f"a person said no to: {what} {args['target']}")
            return yes

        self.emit("case", alert=env.alerts[self.target], id=self.target)
        case = WatchedSOC(self, llm, self.charter, self.specs, env, approve, log=lambda _: None,
                          phone=Feed(self), orchestrator=Orchestrator(LLM(azure_models(), log=lambda _: None) if self.live else None, COMMON_RULES)).handle(self.target)
        if self._stop.is_set():
            raise Stopped
        if self.live:
            case.save(ROOT / "runs")
        answers = json.loads((ROOT / "data" / "answers.json").read_text(encoding="utf-8"))
        last = case.reports[-1] if case.reports else None
        reason = next((e["reason"] for e in reversed(case.audit) if e["event"] == "escalated_to_human"), "")  # not a phone message after it
        self.emit("result", source="scripted replies" if not self.live else llm.last_model or "live AI",
                  headline="The case is closed." if case.status == "closed" else "A person must take over this case.",
                  figures={"Verdict": last["verdict"] if last else "none", "Severity": last["severity"] if last else "none",
                           "Agents used": str(len(case.reports)), "Evidence": str(len(case.evidence)),
                           "Approved actions": str(sum(e["event"] == "approval" and e["approved"] for e in case.audit))},
                  advice=last["summary"] if case.status == "closed" and last else f"Reason: {reason}", next_steps=last["recommended_actions"] if last else [],
                  expected=answers[self.target] if self.live else None)


    def _real_case(self) -> None:
        """A campaign on the real infrastructure, worked by the same team under the same rules. `self.real` is set by the case desk."""
        from .real import RealEnvironment  # here, so that the simulations never load the real infrastructure's code

        real, status = self.real, "needs_human"
        try:
            env = RealEnvironment(self.target, real["store"], real["detector"], real["responder"], self._stop,
                                  note=lambda text: self.emit("note", text=text))
            if real.get("llm"):  # scripted replies, for tests
                llm, orchestrator = real["llm"], real.get("orchestrator")
            else:
                llm = LLM(azure_models(), log=lambda text: self.emit("note", text=text.strip()))
                orchestrator = Orchestrator(LLM(azure_models(), log=lambda _: None), COMMON_RULES)
            self.emit("case", alert=env.alerts[self.target], id=self.target, real=True)
            case = RealSOC(self, llm, self.charter, self.specs, env, env.approve, log=lambda _: None, phone=Feed(self),
                           orchestrator=orchestrator).handle(self.target)
            if self._stop.is_set():
                raise Stopped
            saved, status = case.save(real["folder"]), case.status
        finally:
            real["finished"](self.target, status)  # a failed or stopped case leaves the campaign to a person
        last = case.reports[-1] if case.reports else None
        reason = next((e["reason"] for e in reversed(case.audit) if e["event"] == "escalated_to_human"), "")  # not a phone message after it
        self.emit("result", source="scripted replies" if real.get("llm") else llm.last_model or "live AI",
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
    """The same SOC, reporting to the browser as it works. It changes no rule."""

    def __init__(self, run: Run, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.run = run

    def _run_agent(self, spec: AgentSpec, case: Case, work: list[dict[str, Any]]) -> Any:
        self.run._all.worked(self.run, spec.title, "", "Took over the case.")
        self.run.emit("agent", phase=self.charter.phase_of(spec), agent=spec.title)
        self.run.wait(.6)
        report = super()._run_agent(spec, case, work)
        target = self.agents.get(report.next)
        self.run.emit("report", phase=self.charter.phase_of(spec), agent=spec.title, verdict=report.verdict, severity=report.severity,
                      text=report.summary, next=target.title if target else {"close": "Close the case"}.get(report.next, "A person"),
                      next_phase=self.charter.phase_of(target) if target else None)
        self.run.wait()
        return report

    def _assign(self, case: Case, spec: AgentSpec, report: Any) -> str:
        chosen = super()._assign(case, spec, report)
        if given := case.assignment:
            title = self.agents[chosen].title if chosen in self.agents else "A person"
            self.run._all.worked(self.run, ORCHESTRATOR, "", f"Gave the case to the {title}.")
            self.run.emit("assign", to=title, task=given["task"] if self.run.live else "", reason=given["reason"], ai=self.orchestrator.model, changed=chosen != report.next)
            self.run.wait(.4)
        return chosen

    def _run_sub_agent(self, spec: AgentSpec, case: Case, work: list[dict[str, Any]], name: str, args: Any) -> tuple[str, bool]:
        before = len(work)
        answer = super()._run_sub_agent(spec, case, work, name, args)
        if len(work) > before and "summary" in work[before]:
            sub = next(s for s in spec.sub_agents if s.name == name)
            self.run._all.worked(self.run, spec.title, sub.title, work[before]["summary"])
            self.run.emit("step", phase=self.charter.phase_of(spec), agent=spec.title, sub_agent=sub.title, text=work[before]["summary"], tone="")
            self.run.wait(.4)
        return answer

    def _run_tool(self, spec: AgentSpec, sub: SubAgent, case: Case, steps: list[dict[str, Any]], name: str, args: Any) -> tuple[str, bool]:
        content, is_error = super()._run_tool(spec, sub, case, steps, name, args)
        shown = content if len(content) < 500 else content[:500] + " ... (shortened)"
        self.run.emit("tool", sub_agent=sub.title, tool=name, args=list(args.values()) if isinstance(args, dict) else [], result=shown,
                      error=is_error, changes=name in CATALOG and CATALOG[name].needs_approval,
                      failed_check=name == "verify_repair" and '"passed": false' in content)
        self.run.wait(.25)
        return content, is_error


class RealSOC(WatchedSOC):
    """The same SOC on the real infrastructure. It only tells the environment which sub-agent is acting, for the record."""

    def _run_tool(self, spec: AgentSpec, sub: SubAgent, case: Case, steps: list[dict[str, Any]], name: str, args: Any) -> tuple[str, bool]:
        self.env.actor = f"{sub.title} ({spec.title})"
        return super()._run_tool(spec, sub, case, steps, name, args)
