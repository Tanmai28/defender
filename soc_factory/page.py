"""Builds the web page that explains and replays the SOC, from the same files the SOC runs on."""

import json
from pathlib import Path
from typing import Any

from .demo import SCRIPTS, work_case
from .factory import MAX_ATTEMPTS
from .models import AgentSpec, Charter
from .soc import MAX_VISITS, Case
from .tools import CATALOG, Environment

MAX_RESULT = 600  # characters of one tool result shown on the page


def _result(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value)
    return text if len(text) <= MAX_RESULT else text[:MAX_RESULT] + " ... (shortened)"


def _case(case: Case) -> dict[str, Any]:
    def step(s: dict[str, Any]) -> dict[str, Any]:
        return {**s, "result": _result(case.evidence[s["evidence_id"]]["result"])}

    keep = ("agent", "phase", "verdict", "severity", "summary", "next")
    return {"alert": case.alert, "reports": [{
        **{k: r[k] for k in keep},
        "sub_agents": [{**{k: s[k] for k in ("agent", "task", "summary")}, "steps": [step(x) for x in s["steps"]]}
                       for s in r["sub_agents"]],
    } for r in case.reports]}


def build_page(charter: Charter, specs: list[AgentSpec], company: dict[str, Any]) -> str:
    """Expects a team that has already passed check_specs."""
    order = {c.id: i for i, c in enumerate(charter.capabilities)}
    team = sorted(specs, key=lambda s: min(order[c] for c in s.capabilities))
    cases = {}
    for alert_id in SCRIPTS:
        case = work_case(alert_id, charter, team, Environment(company), log=lambda _: None)
        if case.status == "closed":  # a different team cannot follow the script
            cases[alert_id] = _case(case)

    alerts = [{"id": i, **a} for i, a in Environment(company).alerts.items()]
    data = {
        "phases": [p.model_dump() for p in charter.phases],
        "agents": [{**s.model_dump(include={"name", "title", "mission", "handoffs_to"}),
                    "phase": charter.phase_of(s), "closes": charter.closing in s.capabilities,
                    "sub_agents": [x.model_dump(include={"name", "title", "mission", "tools"}) for x in s.sub_agents]}
                   for s in team],
        "tools": {t.name: {"description": t.description, "needs_approval": t.needs_approval}
                  for t in CATALOG.values()},
        "limits": {"attempts": MAX_ATTEMPTS, "visits": MAX_VISITS},
        "cases": cases,
        "events": {"total": len(company["logs"])},
        "alerts": alerts,
        "tables": {
            "Alerts": alerts,
            "Log events": company["logs"],
            "Assets": [{"name": n, **a} for n, a in company["assets"].items()],
            "Weak points": company["weaknesses"],
            "Detection rules": [{**d, "match": " + ".join(d["match"])} for d in company["detections"]],
            "Threat intelligence": [{"indicator": n, **i, "tags": ", ".join(i["tags"])}
                                    for n, i in company["indicators"].items()],
        },
    }
    html = Path(__file__).with_name("app.html").read_text(encoding="utf-8")
    # Escaping "<" keeps any text in the data from ending the script element.
    return html.replace("__DATA__", json.dumps(data).replace("<", "\\u003c"))
