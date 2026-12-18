"""The Supervisor: finds what the SOC is missing while attacks arrive, and has the factory's agents fill each gap.

Gaps are found in code, from the SOC's own database:
- an event that the infrastructure logs and attackers cause, which no detection rule looks at;
- a kind of attack that has reached this SOC, for which the team has no specialist of its own;
- an attack that only behavior analytics or the gateway's shield noticed: no rule names what its senders do;
- a detection rule whose alerts the Verifier keeps rating as unclear or false: nobody owns tuning it.

A gap is filled by AI agents, live:
- a missing rule by the Rule Author. Code checks what it writes, replays it on the stored events, and the Reviewer
  (a different model) judges it with the replay's figures in hand;
- a missing specialist by the Architect, the Builder and the Reviewer (soc_factory/factory.py), under the policy gate.

A person always decides whether a new agent joins or a new rule goes live; code enforces that. The Supervisor starts
this work by itself only when a person turned that on, and never more than a few times an hour, because it is billed.
The text given to the models is written here from counts and our own words: never text from an event.
"""

import json
import re
from bisect import bisect_right
import threading
import time
from typing import Any

from soc_factory.llm import AgentStopped
from soc_factory.models import Review

from . import state
from .defense import BY_ID as ATTACK_TYPES
from .defense import attack_type
from .detection import SEVERITIES, STAGES, check_rule
from .metrics import QUIET_KINDS
from .telemetry import COMPONENTS, Store

MAX_PER_HOUR = 3
MISSED_AT = 3  # attacker actions of one stage and technique missed in scored rounds before it is a gap
# Alerts that say how a sender behaves, not what its attack is. A campaign with nothing else is an attack no rule names.
BEHAVIOR_ONLY = {"DET-101", "DET-104", "DET-105", "DET-109", "DET-112", "DET-114", "DET-123", "DET-124", "DET-128"}
NAMELESS_AT = 3  # such addresses in a week before it is a gap
NAMELESS = "nameless:gateway/request"
STATUSES = (400, 401, 403, 404, 405, 413, 415, 422, 429, 500, 502, 503)  # answers a rule may look at; the services choose them, not the sender
NAME = re.compile(r"[a-z_]{1,40}")
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
IGNORED = {"delivery_failed", "integrity_differs_at_start", "decoy_port_unavailable", "login_success", "file_uploaded", "uploaded_file_requested",
           "records_read", "login_failure", "signin",  # ordinary by themselves; rules already count or qualify them
           "shield", "prediction", "log_line"}  # the first two are watched in code: DET-109, DET-128; a plain log line says nothing by itself

RULE_AUTHOR = """\
You are the Rule Author of a Security Operations Center. The SOC's Supervisor found an event that attackers cause and \
that no detection rule looks at. Write one rule for it.

- kind: `match` raises an alert on every such event; use it only when one event is already suspicious. `threshold` \
raises an alert when the events from one `key` reach `at_least` within `within` seconds; use it when one event is \
ordinary and many are not.
- key: the field that says who did it. Use one of the fields you are shown, such as client_address or username.
- distinct: for a threshold, a field whose different values are counted instead of the events; otherwise an empty string.
- For a match rule set at_least to 1 and within to 0.
- statuses: the answers the event must have had, from the list you are given, when refusals are what tells an attacker from a \
customer; otherwise an empty list.
- flag: a true-or-false field that must be true, when one tells them apart; otherwise an empty string.
- severity and stage must come from the lists given. technique is a MITRE ATT&CK id such as T1110.003.
- name is short and says what happened. why is one sentence for the person who approves the rule.

Choose numbers that the figures you are given support: the rule must catch the attackers and stay silent for customers. \
You are shown how often each address caused the event; you are not shown event contents."""

RULE_REVIEWER = """\
You are the Reviewer of detection rules for a Security Operations Center. You did not write this rule. Judge it from \
the replay on the SOC's stored events: it is ready if it would have caught the attackers and would not fire on \
customers. Report only problems that change how the rule performs, each as a concrete fix. Do not block on style."""


def referenced(rules: list[Any]) -> set[str]:
    """Every event kind that some rule looks at."""
    kinds: set[str] = set()
    for rule in rules:
        for where in (rule.where, rule.then, rule.first.get("where", {}) if rule.first else {}):
            kind = where.get("kind")
            kinds |= set(kind if isinstance(kind, list) else [kind] if kind else [])
    return kinds


class Supervisor:
    def __init__(self, store: Store, detector: Any, company: Any, start_run: Any, list_runs: Any = None, activity: Any = None, metrics: Any = None,
                 every: float = 15.0):
        self.store, self.detector, self.company, self.start_run = store, detector, company, start_run
        self.list_runs = list_runs or (lambda: [])
        self.activity, self.metrics, self.every = activity, metrics, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.started: list[float] = []
        self.lock = threading.Lock()
        state.prepare(store)

    # --- Settings and memory ---

    def settings(self) -> dict[str, Any]:
        return {"auto": False, "dismissed": [], "filled": {}, "runs": {}, **state.get(self.store, "supervisor", {})}

    def _save(self, **changes: Any) -> dict[str, Any]:
        value = {**self.settings(), **changes}
        state.put(self.store, "supervisor", value)
        return value

    def set_auto(self, on: bool) -> dict[str, Any]:
        return self._save(auto=on)

    def dismiss(self, gap: str) -> dict[str, Any]:
        s = self.settings()
        return self._save(dismissed=sorted({*s["dismissed"], gap[:120]}))

    def filled(self, gap: str, by: str, what: str) -> None:
        s = self.settings()
        self._save(filled={**s["filled"], gap: {"by": by, "what": what, "time": state.stamp()}})

    # --- Finding gaps ---

    def gaps(self) -> list[dict[str, Any]]:
        s, out = self.settings(), []
        attackers = self.metrics.attackers() if self.metrics is not None else set()
        covered = referenced([r for r in self.detector.rules if r.status == "active"])
        since = time.time() - 24 * 3600
        marks = ",".join("?" * len(QUIET_KINDS))
        seen = state.rows(self.store, f"""SELECT component, kind, COUNT(*) AS events, COUNT(DISTINCT client_address) AS addresses, MAX(time) AS last
                                          FROM events WHERE received >= ? AND kind NOT IN ({marks}) GROUP BY component, kind""", since, *QUIET_KINDS)
        for k in seen:
            if k["kind"] in covered or k["kind"] in IGNORED or not NAME.fullmatch(k["kind"]) or k["component"] not in COMPONENTS:
                continue
            by_attackers = 0
            if attackers:
                with self.store.lock:
                    by_attackers = self.store.db.execute(
                        f"SELECT COUNT(*) FROM events WHERE received >= ? AND component = ? AND kind = ? AND client_address IN ({','.join('?' * len(attackers))})",
                        (since, k["component"], k["kind"], *attackers)).fetchone()[0]
            if not by_attackers:
                continue  # nothing an attacker has caused: not a gap worth an AI's time
            out.append({"id": f"kind:{k['component']}/{k['kind']}", "fix": "rule", "title": f"No rule watches '{k['kind'].replace('_', ' ')}'",
                        "detail": f"The {k['component']} logged this {k['events']} times in a day, {by_attackers} of them from addresses in an attack. "
                                  "No active detection rule looks at it, so it raises no alert.",
                        "component": k["component"], "kind": k["kind"], "events": k["events"], "from_attackers": by_attackers, "last": k["last"]})

        if len(strange := nameless(self.store)) >= NAMELESS_AT:
            marks = ",".join("?" * len(strange))
            row = state.rows(self.store, f"SELECT COUNT(*) AS n, MAX(time) AS last FROM events WHERE client_address IN ({marks}) AND component = 'gateway' "
                             "AND kind = 'request'", *sorted(strange))[0]
            out.append({"id": NAMELESS, "fix": "rule", "title": "Attacks that no rule names",
                        "detail": f"{len(strange)} addresses this week were noticed only by how they behave (behavior analytics or the gateway's shield). "
                                  f"They sent {row['n']} ordinary requests, and no detection rule says what their attack is.",
                        "component": "gateway", "kind": "request", "events": row["n"], "from_attackers": row["n"], "last": row["last"]})

        types: dict[str, dict[str, Any]] = {}
        for a in state.rows(self.store, "SELECT rule, stage, campaign FROM alerts WHERE campaign IS NOT NULL AND created >= ?", time.time() - 7 * 86400):
            if (t := attack_type(a)) is not None:
                found = types.setdefault(t.id, {"alerts": 0, "campaigns": set()})
                found["alerts"] += 1
                found["campaigns"].add(a["campaign"])
        for ident, found in types.items():
            t = ATTACK_TYPES[ident]
            out.append({"id": f"type:{ident}", "fix": "agent", "title": f"No specialist for {t.title.lower()}",
                        "detail": f"{len(found['campaigns'])} campaign(s) of this kind reached the SOC ({found['alerts']} alerts). The team handles them "
                                  "with general roles; no agent is a specialist for this kind of attack.",
                        "attack_type": t.title, "alerts": found["alerts"], "campaigns": len(found["campaigns"]),
                        "need": f"Attacks of the kind '{t.title}' have reached this SOC: {len(found['campaigns'])} campaigns with {found['alerts']} alerts "
                                f"in the last week. The current defense for it is: {t.defense} The team needs a specialist that knows this kind of attack "
                                "in depth, gathers the evidence that tells a real one from a false alarm, and tells its lead what the general roles would miss."})

        for r in state.rows(self.store, """SELECT a.rule, a.name, COUNT(*) AS alerts, SUM(v.verdict != 'real') AS doubtful FROM alerts a
                                           JOIN verdicts v ON v.alert = a.id WHERE a.created >= ? GROUP BY a.rule HAVING alerts >= 5""", time.time() - 7 * 86400):
            if r["doubtful"] * 10 >= r["alerts"] * 6:
                out.append({"id": f"noisy:{r['rule']}", "fix": "agent", "title": f"Nobody tunes {r['rule']}",
                            "detail": f"{r['doubtful']} of {r['alerts']} alerts from '{r['name']}' were rated unclear or a false alarm. Each one costs "
                                      "an analyst's attention or a question to the application's owner.",
                            "rule": r["rule"], "alerts": r["alerts"], "doubtful": r["doubtful"],
                            "need": f"The detection rule {r['rule']} raised {r['alerts']} alerts in a week, and {r['doubtful']} of them could not be "
                                    "confirmed as real attacks. The team needs a specialist that studies how this rule's alerts compare with normal "
                                    "customer behavior and tells its lead which of them deserve attention."})

        # What the attacker did that no alert caught, from rounds that ended and were scored (never while one runs). Only the stage and
        # the technique are taken from the score: the attacker's own words are data, not part of what the factory is asked.
        missed: dict[tuple[str, str], int] = {}
        try:
            scored = state.rows(self.store, "SELECT score FROM rounds WHERE status = 'scored' AND ended_at >= ?", time.time() - 7 * 86400)
        except Exception:  # noqa: BLE001  no arena on this store
            scored = []
        for r in scored:
            for m in (json.loads(r["score"] or "{}").get("missed") or []):
                stage, technique = str(m.get("stage", "")), str(m.get("technique", ""))
                if stage in STAGES and TECHNIQUE.fullmatch(technique):
                    missed[(stage, technique)] = missed.get((stage, technique), 0) + 1
        for (stage, technique), count in sorted(missed.items(), key=lambda x: -x[1])[:8]:
            if count < MISSED_AT:
                continue
            out.append({"id": f"missed:{stage}/{technique}", "fix": "agent", "title": f"Missed in rounds: {STAGES[stage].lower()} ({technique})",
                        "detail": f"{count} attacker actions of the stage '{STAGES[stage]}' with technique {technique} raised no alert in the rounds "
                                  "scored this week.",
                        "stage": stage, "technique": technique, "missed": count,
                        "need": f"In scored rounds this week, {count} attacker actions at the stage '{STAGES[stage]}' (ATT&CK {technique}) raised no "
                                "alert. The team needs a specialist that knows how this technique shows in the gateway's, the Portal's and the host "
                                "sensor's events, finds such activity among them, and tells its lead which detection is missing."})

        active = {r.options.get("gap"): r for r in self.runs() if r.active}
        for g in out:
            done = s["filled"].get(g["id"]) or self._already(g)
            g["status"] = ("filled" if done else "being filled" if g["id"] in active else "dismissed" if g["id"] in s["dismissed"] else "open")
            g["filled"] = done or None
            g["run"] = active[g["id"]].id if g["id"] in active else s["runs"].get(g["id"])
        return sorted(out, key=lambda g: ("open", "being filled", "filled", "dismissed").index(g["status"]))

    def _already(self, gap: dict[str, Any]) -> dict[str, Any] | None:
        if gap["fix"] == "agent" and (spec := self.company.repository.for_gap(gap["id"])):
            return {"by": "the factory", "what": spec.title, "time": ""}
        return None

    def runs(self) -> list[Any]:
        return list(self.list_runs())

    # --- Filling them ---

    def fill(self, ident: str, by: str = "A person") -> Any:
        """Start the AI work that fills one gap. Refuses when it is not open, when work is running, or over the hourly limit."""
        gap = next((g for g in self.gaps() if g["id"] == ident), None)
        if gap is None or gap["status"] not in ("open", "dismissed"):
            raise ValueError("This gap is not open.")
        with self.lock:
            self.started = [t for t in self.started if t > time.time() - 3600]
            if by == "Supervisor" and len(self.started) >= MAX_PER_HOUR:
                raise ValueError(f"The Supervisor already started {MAX_PER_HOUR} pieces of AI work this hour.")
            if self.activity is not None and self.activity.over_budget():
                raise ValueError("The AI budget for this hour is used up.")
            if gap["fix"] == "agent":
                run = self.start_run("agent", gap["need"], {"requested_by": by, "gap": gap["id"]})
            else:
                run = self.start_run("rule", gap["id"], {"requested_by": by, "gap": gap["id"], "component": gap["component"], "kind": gap["kind"]})
            self.started.append(time.time())
        s = self.settings()
        self._save(runs={**s["runs"], gap["id"]: run.id})
        if self.activity is not None:
            self.activity.record("Supervisor", "factory", f"{gap['title']}. Asked the factory to fill it ({'a rule' if gap['fix'] == 'rule' else 'an agent'}).",
                                 run=run.id, phase="supervise", target="Rule Author" if gap["fix"] == "rule" else "Architect", requested_by=by)
        return run

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                if self.settings()["auto"] and not any(r.active and r.kind in ("agent", "rule") for r in self.runs()):
                    gap = next((g for g in self.gaps() if g["status"] == "open"), None)
                    if gap:
                        self.fill(gap["id"], "Supervisor")
            except ValueError:
                pass  # the limit, the budget, or the gap closed meanwhile
            except Exception:  # noqa: BLE001
                self.errors += 1

    def overview(self) -> dict[str, Any]:
        s = self.settings()
        return {"auto": s["auto"], "gaps": self.gaps(), "limit_per_hour": MAX_PER_HOUR,
                "started_this_hour": len([t for t in self.started if t > time.time() - 3600]), "errors": self.errors}


# --- The Rule Author's run ---

def nameless(store: Store, days: float = 7) -> set[str]:
    """Addresses in a campaign, not cleared as a false alarm, in which every alert only says how the sender behaves."""
    campaigns: dict[str, tuple[set[str], set[str]]] = {}
    for a in state.rows(store, """SELECT a.rule, a.campaign, a.subjects FROM alerts a LEFT JOIN verdicts v ON v.alert = a.id
                                  WHERE a.campaign IS NOT NULL AND a.created >= ? AND COALESCE(v.verdict, 'unsure') != 'false_alarm'""",
                        time.time() - days * 86400):
        rules, places = campaigns.setdefault(a["campaign"], (set(), set()))
        rules.add(a["rule"])
        places.update(state.addresses(json.loads(a["subjects"])))
    return {p for rules, places in campaigns.values() if rules <= BEHAVIOR_ONLY for p in places}


def figures_of(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts only: how many events from how many addresses, how the services refused them, and the busiest two minutes of each address."""
    answers: dict[int, int] = {}
    per: dict[str, list[float]] = {}
    for r in rows:
        if r["status"] in STATUSES:
            answers[r["status"]] = answers.get(r["status"], 0) + 1
        per.setdefault(r["client_address"] or "(none)", []).append(state.seconds(r["time"]))
    bursts = []
    for times in per.values():
        times.sort()
        bursts.append(max(bisect_right(times, start + 120) - i for i, start in enumerate(times)))
    return {"events": len(rows), "addresses": len(per), "refusing_answers": answers, "most_from_one_address_in_two_minutes": sorted(bursts, reverse=True)[:8]}


def shape(store: Store, component: str, kind: str, suspects: set[str] | None = None) -> dict[str, Any]:
    """What the Rule Author may know about an event: its field names and types, how often each address caused it, and how the services
    answered. Never a value an attacker chose. With `suspects`, the figures are theirs, beside the same figures for everyone else."""
    what = "SELECT client_address, username, time, status, data FROM events WHERE component = ? AND kind = ?"
    if suspects:
        rows = state.rows(store, f"{what} AND client_address IN ({','.join('?' * len(suspects))}) ORDER BY id DESC LIMIT 2000", component, kind, *sorted(suspects))
    else:
        rows = state.rows(store, f"{what} ORDER BY id DESC LIMIT 400", component, kind)
    fields: dict[str, str] = {}
    for r in rows:
        for name, value in json.loads(r["data"]).items():
            if NAME.fullmatch(name) and name not in ("time", "component", "kind"):
                fields[name] = "true or false" if isinstance(value, bool) else "number" if isinstance(value, (int, float)) else "text"
    found = {"fields": fields, **figures_of(rows)}
    if suspects:
        others = state.rows(store, f"{what} ORDER BY id DESC LIMIT 4000", component, kind)
        found["everyone_else"] = figures_of([r for r in others if r["client_address"] not in suspects])
    return found


def deploy_reviewed(store: Store, detector: Any, responder: Any, supervisor: Any, ident: str) -> str:
    """Turn on a reviewed rule after a person's yes, whichever page it was given on. Returns what to tell the person."""
    found = detector.reviewed(ident)
    if found is None or found["status"] != "waiting":
        raise ValueError("This rule is not waiting for a decision.")
    gap = found["gap"]
    detector.deploy(check_rule({**found["rule"], "status": "draft"}), f"Written by the Rule Author for the gap {gap}; approved by a person.")
    detector.decide_reviewed(ident, "approved")
    if responder:
        responder._record("Rule Author", "deploy_detection_rule", ident, {"target": found["rule"]["name"], "reason": gap}, f"Fills the gap {gap}", "person", "done",
                          f"{ident} runs in shadow from the next event on, and becomes active by itself if it raises no false alarm.")
    if supervisor:
        supervisor.filled(gap, "Rule Author", ident)
    return f"{ident} runs in shadow from the next event on: its alerts are judged and nothing acts on them until it has proven itself."


def write_rule(run: Any) -> None:
    """The run of kind "rule": the Rule Author writes, code checks and replays, the Reviewer judges, a person decides."""
    from .runs import RuleDraft

    real, component, kind, gap = run.real, run.options["component"], run.options["kind"], run.options.get("gap", "")
    store, detector = real["store"], real["detector"]
    if component not in COMPONENTS or not NAME.fullmatch(kind):
        raise ValueError("Not a valid event to write a rule for.")
    attackers = real["metrics"].attackers() if real.get("metrics") else set()
    customers = real["metrics"].customer_addresses() if real.get("metrics") else set()
    suspects = nameless(store) if gap == NAMELESS else set()

    def step(author: str, text: str, tone: str = "good") -> None:
        run._all.worked(run, author, "", text)
        run.emit("step", phase="factory", agent=author, sub_agent="", text=text, tone=tone)

    llm, reviewer = run._llms(lambda text: run.emit("note", text=text.strip()))
    facts = shape(store, component, kind, suspects)
    if not facts["events"]:
        raise ValueError("There are no such events to learn from.")
    keys = [f for f in ("client_address", "username", "client_id", "file") if f in facts["fields"]] or ["client_address"]
    schema = RuleDraft.model_json_schema()
    schema["properties"].update({"kind": {"type": "string", "enum": ["match", "threshold"]}, "component": {"type": "string", "enum": [component]},
                                 "event_kind": {"type": "string", "enum": [kind]}, "key": {"type": "string", "enum": keys},
                                 "severity": {"type": "string", "enum": list(SEVERITIES)}, "stage": {"type": "string", "enum": list(STAGES)},
                                 "distinct": {"type": "string", "enum": ["", *facts["fields"]]},
                                 "statuses": {"type": "array", "items": {"type": "integer", "enum": list(STATUSES)}},
                                 "flag": {"type": "string", "enum": ["", *(f for f, t in facts["fields"].items() if t == "true or false")]}})
    number = len(state.rows(store, "SELECT id FROM deployed_rules")) + 1
    ident = next(f"DET-S{n:02d}" for n in range(number, number + 500) if not any(r.id == f"DET-S{n:02d}" for r in detector.rules)
                 and detector.reviewed(f"DET-S{n:02d}") is None)

    def build(d: Any) -> Any:
        raw = {"id": ident, "name": d.name.strip()[:80], "kind": d.kind, "key": d.key,
               "where": {"component": component, "kind": kind, **({"status": sorted(set(d.statuses))} if d.statuses else {}), **({d.flag: True} if d.flag else {})},
               "severity": d.severity, "technique": d.technique.strip(), "stage": d.stage, "status": "draft",
               "explain": "{key}: " + d.name.strip()[:80].replace("{", "(").replace("}", ")") + ". Written by the Rule Author."}
        if d.kind == "threshold":
            raw.update(at_least=d.at_least, within=d.within, **({"distinct": d.distinct} if d.distinct else {}))
            raw["explain"] = "{key}: {value} within {within} seconds. " + d.name.strip()[:80].replace("{", "(").replace("}", ")") + ". Written by the Rule Author."
        if not set(d.statuses) <= set(STATUSES):
            raise ValueError(f"statuses must come from {list(STATUSES)}")
        if d.flag and facts["fields"].get(d.flag) != "true or false":
            raise ValueError("flag must be one of the event's true-or-false fields, or empty")
        if d.kind == "match" and kind == "request" and not d.flag:
            raise ValueError("a request is ordinary by itself: use a threshold, or a flag that tells attackers apart")
        if not TECHNIQUE.fullmatch(raw["technique"]):
            raise ValueError("technique must be a MITRE ATT&CK id such as T1110.003")
        if d.kind == "threshold" and not (2 <= d.at_least <= 10_000 and 10 <= d.within <= 3600):
            raise ValueError("a threshold needs at_least from 2 and within from 10 to 3600 seconds")
        return check_rule(raw)

    def problem(d: Any) -> str | None:
        try:
            build(d)
        except ValueError as e:
            return str(e)
        return None

    step("Supervisor", f"No rule watches '{kind}' from the {component}: {facts['events']} recent events from {facts['addresses']} addresses. "
                        "Asked the Rule Author for a rule.", "")
    prompt = (f"The event: `{kind}`, logged by the {component}.\nIts fields and their types: {json.dumps(facts['fields'])}\n"
              f"Recent events: {facts['events']}, from {facts['addresses']} different addresses.\n"
              f"Most events from one address within two minutes, highest first: {facts['most_from_one_address_in_two_minutes']}\n"
              f"How the services refused them (status: times): {json.dumps(facts['refusing_answers'])}. A rule may ask for statuses from {list(STATUSES)}.\n"
              + (f"These figures are of {len(suspects)} addresses that only behavior analytics or the gateway's shield noticed. The same for everyone "
                 f"else, customers included: {json.dumps(facts['everyone_else'])}\n" if suspects else "") +
              f"Addresses already known to be attacking: {len(attackers)}.\nSeverities: {list(SEVERITIES)}\nStages: {json.dumps(STAGES)}")
    feedback = ""
    for attempt in range(1, 4):
        try:
            draft = llm.ask(system=RULE_AUTHOR, prompt=prompt + feedback, output=RuleDraft, schema=schema, problem=problem, effort="medium")
        except AgentStopped as e:
            run.emit("note", text=f"No rule was written. {e}")
            return run.emit("outcome", ok=False, text="No rule was written: the AI model did not give a valid one.")
        rule = build(draft)
        what = f"every such event" if rule.kind == "match" else f"{rule.at_least} within {rule.within} seconds per {rule.key}"
        step("Rule Author", f"Wrote {rule.id} '{rule.name}' ({rule.kind}: {what}; {rule.severity}, {rule.technique}). {draft.why}")
        replay = detector.replay(rule)
        on_attack = sum(n for k, n in replay["keys"].items() if k in attackers)
        on_customers = sum(n for k, n in replay["keys"].items() if k in customers and k not in attackers)
        unknown = replay["hits"] - on_attack - on_customers  # in no campaign and nobody's own address: what a rule for an unseen attack would catch
        figures = {"events_checked": replay["events_read"], "would_have_fired": replay["hits"], "on_addresses_in_an_attack": on_attack,
                   "on_customers": on_customers, "on_unknown_senders": unknown, "different_keys": len(replay["keys"])}
        run.emit("replay", rule=rule.id, name=rule.name, figures=figures, examples=replay["examples"][:5])
        step("SOC", f"Replayed {rule.id} on {replay['events_read']} stored events: it would have fired {replay['hits']} times, {on_attack} on attackers, "
                    f"{on_customers} on customers and {unknown} on unknown senders.", "good" if on_attack + unknown and not on_customers else "bad")
        try:
            review = reviewer.ask(system=RULE_REVIEWER, output=Review, effort="medium",
                                  prompt=f"The rule:\n{json.dumps({k: getattr(rule, k) for k in ('name', 'kind', 'key', 'where', 'at_least', 'within', 'distinct', 'severity', 'technique', 'stage')})}"
                                         f"\n\nWhat it is for: `{kind}` events from the {component}. {prompt}\n\nReplay on the stored events:\n{json.dumps(figures)}")
        except AgentStopped as e:
            run.emit("note", text=f"The Reviewer did not answer. {e}")
            return run.emit("outcome", ok=False, text="The rule was not reviewed, so it was not offered for deployment.")
        if review.approved and replay["hits"]:
            step("Reviewer", f"Approved {rule.id}. Written by {llm.last_model}, reviewed by {reviewer.last_model}.")
            break
        issues = review.issues or ["It never fired on the stored events, so nothing shows that it works."]
        step("Reviewer", f"Draft {attempt} was rejected: {' '.join(issues)[:400]}", "bad")
        feedback = f"\n\nYour previous rule:\n{draft.model_dump_json()}\nIts replay: {json.dumps(figures)}\nIt was rejected. Fix:\n{json.dumps(issues)}"
    else:
        return run.emit("outcome", ok=False, text="No rule passed review after three drafts.")

    detail = (f"{rule.kind}: {what}. Severity {rule.severity}, {rule.technique}, stage '{STAGES[rule.stage]}'. On the stored events it would have fired "
              f"{replay['hits']} times: {on_attack} on attackers, {on_customers} on customers, {unknown} on unknown senders.")
    detector.keep_reviewed(rule, gap, detail, f"Written by {llm.last_model}, reviewed by {reviewer.last_model}")  # a restart does not lose it
    if not run.approve(f"Turn on {rule.id}: {rule.name}?", detail):
        if run.in_time:
            detector.decide_reviewed(rule.id, "denied")
            return run.emit("outcome", ok=False, text="A person said no. The rule was not turned on.")
        return run.emit("outcome", ok=False, text=f"Nobody answered. {rule.id} waits on the Detection page.")
    text = deploy_reviewed(store, detector, real.get("responder"), real.get("supervisor"), rule.id)
    run.emit("created", agent="Rule Author", mission=f"{rule.id}: {rule.name}", sub_agents=[], requested_by=run.options.get("requested_by", ""),
             phase="factory", text=text)
    run.emit("outcome", ok=True, text=text)
