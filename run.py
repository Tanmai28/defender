"""Start the Agentic SOC application and the company infrastructure it protects:  python run.py

Options: --port 8000, --no-browser, --build (after changing the React code in web/src),
--no-infra (the SOC only), --reset-infra (undo every change an attack or a repair made),
--real-only (for protecting real applications: no practice customers, no practice attackers, and a database of its own in runs/live),
--listen ADDRESS (the gateway and the decoy ports also listen there, for an attacker on another machine),
--practice (start the practice customers and attackers at once; without it they start only when a person presses
"Start practice data" on the Data Pipeline page, soc_app/practice.py).

It runs as a small launcher that starts the SOC and starts it again when a person removed all the data (soc_app/fresh.py).
"""

import argparse
import os
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

from soc_factory.programs import find_program

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"


def use_project_python() -> None:
    """Continue with the project's own Python, so any `python` on the PATH can start the application."""
    python = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if python.exists() and Path(sys.prefix).resolve() != (ROOT / ".venv").resolve():
        try:
            raise SystemExit(subprocess.call([str(python), str(ROOT / "run.py"), *sys.argv[1:]]))
        except KeyboardInterrupt:
            raise SystemExit(0)


def build() -> None:
    npm = find_program("npm")  # never from the current folder
    if not npm:
        raise SystemExit("Building the React code needs Node.js, from https://nodejs.org")
    env = {**os.environ}
    if "--use-system-ca" not in env.get("NODE_OPTIONS", ""):  # trust what Windows trusts, such as a company proxy
        env["NODE_OPTIONS"] = f"{env.get('NODE_OPTIONS', '')} --use-system-ca".strip()
    if not (WEB / "node_modules").exists():
        print("Installing the React packages...")
        if subprocess.call([npm, "ci", "--ignore-scripts", "--no-fund", "--no-audit"], cwd=WEB, env=env):
            raise SystemExit("Installing the React packages failed. The reason is above.")
    print("Building the React code...")
    if subprocess.call([npm, "run", "build"], cwd=WEB, env=env):
        raise SystemExit("Building the React code failed. The reason is above.")


def launch() -> None:
    """Start the SOC, and start it again, with empty data, each time it ends asking for that. Anything else ends the launcher too."""
    from soc_app import fresh
    argv = sys.argv[1:]
    while True:
        try:
            code = subprocess.call([sys.executable, str(ROOT / "run.py"), *argv], env={**os.environ, "SOC_RUN_CHILD": "1"})
        except KeyboardInterrupt:
            raise SystemExit(0)
        if code != fresh.AGAIN:
            raise SystemExit(code)
        print("\n  All data was moved to runs/archive. Starting again with an empty SOC...\n", flush=True)
        argv = [a for a in argv if a not in ("--build", "--practice")] + ([] if "--no-browser" in argv else ["--no-browser"])  # empty means empty


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the Agentic SOC application.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-browser", action="store_true", help="don't open the browser")
    parser.add_argument("--build", action="store_true", help="build the React code first")
    parser.add_argument("--no-infra", action="store_true", help="start the SOC without the company infrastructure")
    parser.add_argument("--reset-infra", action="store_true", help="put the infrastructure back as it was before any attack")
    parser.add_argument("--no-attacks", action="store_true", help="start no practice attackers, for a round a real attacker plays")
    parser.add_argument("--real-only", action="store_true", help="protect real applications only: no practice traffic, and separate data in runs/live")
    parser.add_argument("--practice", action="store_true", help="start the practice customers and attackers at once, not on a person's click")
    parser.add_argument("--listen", default="127.0.0.1",
                        help="address where the gateway and the decoys listen, for an attacker on another machine (0.0.0.0: every network)")
    args = parser.parse_args()
    use_project_python()
    from soc_app import fresh
    if not fresh.child():
        launch()
    handover = fresh.take()  # after "Start from scratch": the same sign-in, and the applications to add again

    if args.build or not (WEB / "dist" / "index.html").exists():
        build()
    try:
        from infra.setup import default_settings, prepare
        from soc_app.server import App, Server
        from soc_app.response import Controls
        from soc_app.telemetry import Collector, Store
        from soc_factory.llm import load_env
    except ModuleNotFoundError as e:
        raise SystemExit(f"Missing Python package '{e.name}'. Run: python -m pip install -r requirements.txt")
    load_env()  # the AI provider's address, key and models, from .env
    settings = default_settings(args.real_only)
    data = ROOT / "runs" / "live" if args.real_only else ROOT / "runs"
    if not args.no_infra:
        prepare(settings, reset=args.reset_infra)  # before the SOC starts, which needs the collector's token
    app = App(scanner=ROOT / "tools" / "trivy")
    app.real_only = args.real_only
    app.autonomous = True  # the user's choice on 2026-12-18: the SOC acts without waiting for a person, inside its guardrails
    try:
        server = Server(args.port, app, key=handover.get("key"))
        server._sessions |= set(handover.get("sessions", []))
        app.server = server
    except OSError:
        raise SystemExit(f"Port {args.port} is in use. Try: python run.py --port {args.port + 1}")
    if settings.secrets_file.exists():
        try:
            collector = Collector(settings.ports["collector"], Store(data / "soc.db"), settings.secrets["ingest"],
                                  refused=lambda address, reason: server.record("collector_refused", address, reason=reason))
        except OSError:
            raise SystemExit(f"Port {settings.ports['collector']} for the log collector is in use, perhaps by an earlier start.")
        app.attach(collector.store, collector, Controls(settings.ports, settings.secrets["control"]), data / "real_cases",
                   tuple(settings.decoy_ports))
        app.telemetry.inventory.internal[args.port] = "soc page"  # this page is for this computer only: DET-125 if it ever is not
        app.telemetry.applications.own_ports.add(args.port)  # never an application to protect
        app.telemetry.start()
        from soc_app.practice import Practice

        def rounds() -> None:  # the practice attackers' rounds, scored by themselves outside the SOC
            if not args.no_attacks:
                from infra.practice_rounds import PracticeRounds
                PracticeRounds(app.telemetry.arena, settings.state / "practice").start()
        app.practice = Practice(ROOT, settings.state, allowed=not args.no_infra and not args.real_only, on_start=rounds,
                                parts=("traffic",) if args.no_attacks else ("traffic", "intruders"))

    infra = None
    if not args.no_infra:
        # It holds a pipe from this program, so it also stops if this program is ended by force.
        # No practice customers or attackers from the launcher: the SOC starts them on a person's click (soc_app/practice.py).
        infra = subprocess.Popen([sys.executable, "-m", "infra", "--with-parent", "--listen", args.listen, "--no-traffic", "--no-attacks",
                                  *(["--real-only"] if args.real_only else [])], cwd=ROOT, stdin=subprocess.PIPE)
        if args.practice and app.practice and app.practice.allowed:
            threading.Timer(5, app.practice.start).start()  # once the gateway answers
    if handover and app.telemetry is not None and not args.no_infra:
        def again() -> None:
            failed = fresh.restore(app.telemetry.applications, handover.get("apps", []))
            server.record("data_cleared", "127.0.0.1", archive=str(handover.get("archive", ""))[-60:], not_added_again=", ".join(failed)[:200])
        threading.Thread(target=again, daemon=True).start()
    url = server.signin_link
    print(f"\n  Agentic SOC is running at http://127.0.0.1:{server.server_port}\n"
          f"  Sign in with this link (new at every start, keep it private):\n  {url}\n  Press Ctrl+C to stop.\n", flush=True)
    if args.real_only:
        print("  Real applications only: no practice customers and no practice attackers. This start has its own data (runs/live), so\n"
              "  approve the response plan and add your applications on their pages here too.\n", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()
        parts, app.telemetry = app.telemetry, None  # a page's question that is still being answered now says "not running", not an error
        if parts:
            parts.stop()
        if infra and infra.poll() is None:
            infra.stdin.close()  # the launcher stops its parts and then itself
            try:
                infra.wait(10)
            except subprocess.TimeoutExpired:
                infra.kill()
    if getattr(app, "again", False):  # a person removed all the data: move it out, and let the launcher start an empty SOC
        moved = fresh.archive(data, ROOT / "runs" / "archive", "live" if args.real_only else "practice")
        fresh.note(moved)
        print(f"  Moved the data to {moved}." if moved else "  There was no data to move.", flush=True)
        raise SystemExit(fresh.AGAIN)


if __name__ == "__main__":
    main()
