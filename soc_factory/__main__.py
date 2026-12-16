"""Command line: python -m soc_factory {demo,watch,validate,page,data,notify,check,build,run}"""

import argparse
import json
import sys
from pathlib import Path

from .demo import SCRIPTS, run_demo
from .factory import Factory, FactoryError
from .gate import check_specs
from .llm import LLM, AgentStopped, models as azure_models
from .models import Charter, Review, Strict, load_specs, save_specs
from . import dataset, notify
from .page import build_page
from .orchestrator import Orchestrator
from .soc import COMMON_RULES, SOC
from .tools import CATALOG, Environment

ROOT = Path(__file__).resolve().parent.parent


def ask_human(agent: str, tool: str, args: dict[str, str]) -> bool:
    print(f"\nAPPROVAL NEEDED: {agent} wants {tool}")
    for name, value in args.items():  # show everything, so nobody approves something they cannot see
        print(f"  {name}: {value}")
    try:
        return input("  Approve? Type yes to approve: ").strip().lower() == "yes"
    except EOFError:  # nobody there to ask
        return False


def test_phone(settings: Path, topic: str | None, server: str) -> int:
    try:
        phone = None if topic else notify.load(settings)
        if phone is None:
            phone = notify.save(settings, topic, server)
        print(f"Subscribe to this topic in the ntfy app: {phone.topic}\nServer: {phone.server}")
        phone.send("SOC test message", "Incident messages will look like this.")
    except (OSError, ValueError) as e:
        print(f"Not sent: {e}")
        return 1
    print("Test message sent. If it has not arrived, subscribe and run this again.")
    return 0


class Asset(Strict):
    criticality: str


def check_models() -> int:
    """Have each Azure model do what its role needs: use a tool, or for the Reviewer only judge a text."""
    failed = 0
    agents = azure_models()
    known = {(m.title, m.name) for m in agents}
    for model in [*agents, *(m for m in azure_models("reviewer") if (m.title, m.name) not in known)]:
        used, reviews_only = [], model not in agents

        def run_tool(name: str, args: object) -> tuple[str, bool]:
            used.append(name)
            return '{"criticality": "critical"}', False

        try:
            if reviews_only:
                LLM([model]).ask(system="You are testing a connection.", output=Review,
                                 prompt="Approve this agent if its tool list is empty: {\"tools\": []}")
                print(f"{model.title or model.name}: works (reviews only)")
                continue
            LLM([model]).ask(system="You are testing a connection.", output=Asset,
                             prompt="Use get_asset to look up TEST-HOST, then report its criticality.",
                             tools=[CATALOG["get_asset"].schema()], run_tool=run_tool)
            if not used:
                raise AgentStopped("it answered without using the tool")
            print(f"{model.title or model.name}: works")
        except AgentStopped as e:
            failed += 1
            print(f"{model.title or model.name}: FAILED. {e}")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="soc_factory", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="offline walkthrough with scripted model replies")
    demo.add_argument("--notify", action="store_true", help="also send the incident messages to your phone")
    demo.add_argument("--alert", choices=SCRIPTS, default="ALERT-1001")
    commands.add_parser("watch", help="offline: check every log event and list the alerts")
    commands.add_parser("data", help="offline: create the synthetic company again")
    phone = commands.add_parser("notify", help="send a test message to your phone through ntfy")
    phone.add_argument("--topic", help="save this ntfy topic first (default: make up a private one)")
    phone.add_argument("--server", default="https://ntfy.sh", help="your own ntfy server, if you have one")
    commands.add_parser("check", help="test both Azure models (small billed calls)")
    validate = commands.add_parser("validate", help="check a team of agents against the charter")
    page = commands.add_parser("page", help="write the web page, ui/index.html")
    build = commands.add_parser("build", help="have the factory create a team (calls Azure)")
    run = commands.add_parser("run", help="work an alert with a team (calls Azure)")
    build.add_argument("--out", type=Path, default=ROOT / "generated")
    for command in (validate, page, run):
        command.add_argument("--agents", type=Path, default=ROOT / "agents")
    run.add_argument("alert", help="such as ALERT-1001")
    args = parser.parse_args()

    settings = ROOT / "local" / "ntfy.json"
    if args.command == "notify":
        return test_phone(settings, args.topic, args.server)
    if args.command == "check":
        return check_models()

    if args.command == "data":
        print(f"Created {len(dataset.write(ROOT / 'data')['logs'])} events in {ROOT / 'data'}")
        return 0

    charter = Charter.load(ROOT / "charter.yaml")
    env = Environment.load(ROOT / "data" / "environment.json")

    if args.command == "watch":
        print(f"{len(env.data['logs'])} events checked, {len(env.alerts)} alerts")
        for name, alert in env.alerts.items():
            print(f"  {name}  {alert['time']}  {alert['title']}  {alert.get('host') or alert['user']}")
        return 0

    if args.command == "build":
        if any(args.out.glob("*.yaml")):
            print(f"{args.out} already has agents. Choose another folder with --out.")
            return 1
        try:
            specs = Factory(LLM(azure_models()), charter, reviewer=LLM(azure_models("reviewer"))).build()
        except (FactoryError, AgentStopped) as e:
            print(f"Factory stopped: {e}")
            return 1
        save_specs(specs, args.out)
        print(f"Saved {len(specs)} agents to {args.out}. Review them before running.")
        return 0

    if args.command == "demo":
        if args.notify and not settings.exists():
            print("ntfy is not set up. Run: python -m soc_factory notify")
            return 1
        case = run_demo(charter, load_specs(ROOT / "agents"), env,
                        notify.load(settings, label="DEMO") if args.notify else None, args.alert)
    else:
        specs = load_specs(args.agents)
        if issues := check_specs(specs, charter):
            print("Policy problems:\n- " + "\n- ".join(issues))
            return 1
        if args.command == "validate":
            print(f"{len(specs)} agents with {sum(len(s.sub_agents) for s in specs)} sub-agents pass policy.")
            return 0
        if args.command == "page":
            out = ROOT / "ui"
            out.mkdir(exist_ok=True)
            (out / "index.html").write_text(build_page(charter, specs, env.data), encoding="utf-8")
            print(f"Page written to {out / 'index.html'}")
            return 0
        if args.alert not in env.alerts:
            print(f"Unknown alert. Available: {', '.join(env.alerts)}")
            return 1
        phone = notify.load(settings)
        if phone is None:
            print("Phone messages are off. To turn them on: python -m soc_factory notify")
        lessons = ROOT / "runs" / "lessons.json"  # approved by a person, read again by Identify
        if lessons.exists():
            env.lessons = json.loads(lessons.read_text(encoding="utf-8"))
        case = SOC(LLM(azure_models()), charter, specs, env, ask_human, phone=phone,
                   orchestrator=Orchestrator(LLM(azure_models()), COMMON_RULES)).handle(args.alert)
        lessons.parent.mkdir(exist_ok=True)
        lessons.write_text(json.dumps(env.lessons, indent=2), encoding="utf-8")

    print(f"\nStatus: {case.status}\nCase file: {case.save(ROOT / 'runs')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
