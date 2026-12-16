"""Deterministic policy checks. A model proposes; this code decides what is allowed."""

import re
from collections import Counter

from .models import AgentBuild, AgentPlan, AgentSpec, Charter
from .tools import CATALOG

RESERVED = {"human", "close"}
MIN_AGENTS_PER_PHASE = 2
SUB_AGENTS = range(2, 6)  # per agent


def _bad_name(name: str) -> bool:
    return not re.fullmatch(r"[a-z][a-z0-9_]{2,39}", name) or name in RESERVED


def check_charter(charter: Charter) -> list[str]:
    ids = [c.id for c in charter.capabilities]
    phases = [p.id for p in charter.phases]
    issues = [f"'{i}' is defined twice." for i, n in Counter(ids + phases).items() if n > 1]
    for cap in charter.capabilities:
        issues += [f"Capability '{cap.id}' allows unknown tool '{t}'." for t in cap.tools if t not in CATALOG]
        if cap.phase not in phases:
            issues.append(f"Capability '{cap.id}' is in unknown phase '{cap.phase}'.")
    for phase in charter.phases:
        issues += [f"Phase '{phase.id}' leads to unknown phase '{n}'." for n in phase.next if n not in phases]
    referenced = {charter.entry, charter.closing, *(i for pair in charter.separation_of_duties for i in pair)}
    return issues + [f"Charter refers to unknown capability '{i}'." for i in sorted(referenced - set(ids))]


def check_team(plans: list[AgentPlan], charter: Charter) -> list[str]:
    """Coverage, separation of duties, lifecycle order and routing for the whole team."""
    issues: list[str] = []
    names = [p.name for p in plans]
    for name, count in Counter(names).items():
        if _bad_name(name):
            issues.append(f"'{name}' is not a valid agent name (use snake_case, not 'human' or 'close').")
        if count > 1:
            issues.append(f"Agent name '{name}' is used {count} times.")

    known = {c.id for c in charter.capabilities}
    owners = Counter(c for p in plans for c in p.capabilities)
    issues += [f"Capability '{c}' needs exactly one owner; it has {owners[c]}." for c in sorted(known) if owners[c] != 1]
    issues += [f"Unknown capability '{c}'." for c in sorted(set(owners) - known)]

    for p in plans:
        if not p.capabilities:
            issues.append(f"{p.name} owns no capability.")
        elif len(charter.phases_of(p)) > 1:
            issues.append(f"{p.name} works in more than one phase. Split it.")
        for a, b in charter.separation_of_duties:
            if a in p.capabilities and b in p.capabilities:
                issues.append(f"{p.name} may not own both '{a}' and '{b}' (separation of duties).")
        for target in p.handoffs_to:
            if target == p.name or target not in names:
                issues.append(f"{p.name} hands off to invalid target '{target}'.")
    if issues:
        return issues  # the checks below need a valid team

    by_name = {p.name: p for p in plans}
    staff = Counter(charter.phase_of(p) for p in plans)
    allowed = {phase.id: {phase.id, *phase.next} for phase in charter.phases}
    issues += [f"Phase '{p}' needs at least {MIN_AGENTS_PER_PHASE} agents; it has {staff[p]}."
               for p in allowed if staff[p] < MIN_AGENTS_PER_PHASE]
    for p in plans:
        here = charter.phase_of(p)
        for target in p.handoffs_to:
            there = charter.phase_of(by_name[target])
            if there not in allowed[here]:
                issues.append(f"{p.name} may not hand off to {target}: the lifecycle does not go "
                              f"from '{here}' to '{there}'.")

    entry = next(p.name for p in plans if charter.entry in p.capabilities)
    closer = next(p.name for p in plans if charter.closing in p.capabilities)

    def reachable(start: str) -> set[str]:
        seen, todo = set(), [start]
        while todo:
            name = todo.pop()
            if name not in seen:
                seen.add(name)
                todo += by_name[name].handoffs_to
        return seen

    issues += [f"{n} can never receive a case." for n in sorted(set(names) - reachable(entry))]
    issues += [f"{n} has no route to {closer}, which closes cases." for n in names if closer not in reachable(n)]
    return issues


def check_build(plan: AgentPlan, build: AgentBuild, charter: Charter) -> list[str]:
    """Least privilege and minimum substance for one agent and its sub-agents."""
    allowed = {t for c in charter.capabilities if c.id in plan.capabilities for t in c.tools}
    issues = []
    if not 200 <= len(build.instructions) <= 6000:
        issues.append(f"{plan.name} instructions must be 200 to 6000 characters; got {len(build.instructions)}.")
    if len(build.sub_agents) not in SUB_AGENTS:
        issues.append(f"{plan.name} needs {SUB_AGENTS[0]} to {SUB_AGENTS[-1]} sub-agents; it has {len(build.sub_agents)}.")
    for sub in build.sub_agents:
        where = f"{plan.name}'s sub-agent {sub.name}"
        if _bad_name(sub.name):
            issues.append(f"'{sub.name}' is not a valid sub-agent name (use snake_case).")
        issues += [f"{where} may not use '{t}'; allowed: {', '.join(sorted(allowed))}."
                   for t in sub.tools if t not in allowed]
        if not sub.tools:
            issues.append(f"{where} has no tools, so it cannot gather evidence.")
        if len(set(sub.tools)) != len(sub.tools):
            issues.append(f"{where} lists a tool twice.")
        if not 80 <= len(sub.instructions) <= 3000:
            issues.append(f"{where} instructions must be 80 to 3000 characters; got {len(sub.instructions)}.")
    issues += [f"{plan.name} has two sub-agents named '{n}'."
               for n, count in Counter(s.name for s in build.sub_agents).items() if count > 1]
    return issues


def check_specs(specs: list[AgentSpec], charter: Charter) -> list[str]:
    """Everything, for a finished team. Run again at load time, since files can be edited."""
    issues = check_charter(charter) or check_team(specs, charter)
    for spec in specs:
        issues += check_build(spec, spec, charter)
    return issues
