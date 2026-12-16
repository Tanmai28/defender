"""Command line: python -m soc_factory {validate,check,build,notify}

validate   offline: check the agents in agents/ against the charter
check      calls the AI provider (a few small requests): test every model
build      calls the AI provider (many requests): the factory designs and writes a whole team from the charter
notify     send a test message to a phone through ntfy

Cases run in the application (python run.py), on the real infrastructure.
"""

import argparse
import sys
from pathlib import Path

from . import notify
from .factory import Factory, FactoryError
from .gate import check_specs
from .llm import LLM, AgentStopped, models
from .models import Charter, Review, Strict, load_specs, save_specs
from .tools import CATALOG

ROOT = Path(__file__).resolve().parent.parent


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
    """Have each model do what its role needs: use a tool, or for the Reviewer only judge a text."""
    failed = 0
    agents = models()
    known = {m.name for m in agents}
    for model in [*agents, *(m for m in models("reviewer") if m.name not in known)]:
        used, reviews_only = [], model.name not in known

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
    parser = argparse.ArgumentParser(prog="soc_factory", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    phone = commands.add_parser("notify", help="send a test message to your phone through ntfy")
    phone.add_argument("--topic", help="save this ntfy topic first (default: make up a private one)")
    phone.add_argument("--server", default="https://ntfy.sh", help="your own ntfy server, if you have one")
    commands.add_parser("check", help="test every model (small requests to the AI provider)")
    validate = commands.add_parser("validate", help="check a team of agents against the charter")
    validate.add_argument("--agents", type=Path, default=ROOT / "agents")
    build = commands.add_parser("build", help="have the factory create a whole team from the charter (many requests)")
    build.add_argument("--out", type=Path, default=ROOT / "generated")
    args = parser.parse_args()

    if args.command == "notify":
        return test_phone(ROOT / "local" / "ntfy.json", args.topic, args.server)
    if args.command == "check":
        return check_models()

    charter = Charter.load(ROOT / "charter.yaml")
    if args.command == "build":
        if any(args.out.glob("*.yaml")):
            print(f"{args.out} already has agents. Choose another folder with --out.")
            return 1
        try:
            specs = Factory(LLM(models()), charter, reviewer=LLM(models("reviewer"))).build()
        except (FactoryError, AgentStopped) as e:
            print(f"Factory stopped: {e}")
            return 1
        save_specs(specs, args.out)
        print(f"Saved {len(specs)} agents to {args.out}. Review them before running.")
        return 0

    specs = load_specs(args.agents)
    if issues := check_specs(specs, charter):
        print("Policy problems:\n- " + "\n- ".join(issues))
        return 1
    print(f"{len(specs)} agents with {sum(len(s.sub_agents) for s in specs)} sub-agents pass policy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
