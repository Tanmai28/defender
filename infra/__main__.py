"""Start the company's infrastructure, each part as its own process:  python -m infra

Options: --reset puts the company back as it was before any attack. --no-traffic starts no customers.
--no-attacks starts no practice attackers (infra/intruders.py), for a round a real attacker plays.
--real-only starts neither, and keeps its state in runs/live/infra, apart from the practice data.
--listen ADDRESS lets the gateway and the decoy ports listen on that address (0.0.0.0 for every network), for an attacker
on another machine. Everything else stays on this computer.
Press Ctrl+C to stop everything.
"""

import argparse
import ipaddress
import socket
import subprocess
import sys
import threading
import time

from .common import HOST, ROOT, exit_with_parent
from .setup import default_settings, prepare

PARTS = ("records", "portal", "gateway", "decoys", "host_sensor", "shipper")


def free(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex((HOST, port)) != 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="infra", description=__doc__)
    parser.add_argument("--reset", action="store_true", help="undo every change an attack or a repair made")
    parser.add_argument("--no-traffic", action="store_true", help="start no normal customers")
    parser.add_argument("--no-attacks", action="store_true", help="start no practice attackers")
    parser.add_argument("--real-only", action="store_true", help="no customers and no practice attackers, with a state of its own")
    parser.add_argument("--with-parent", action="store_true", help="stop when the program that started this one stops")
    parser.add_argument("--listen", default=HOST, help="address for the gateway and the decoys (default: this computer only)")
    args = parser.parse_args()
    try:
        listen = str(ipaddress.ip_address(args.listen))
    except ValueError:
        print(f"--listen needs an IP address, such as 0.0.0.0 or this computer's address on the network, not '{args.listen[:60]}'.")
        return 2
    stopped = threading.Event()
    if args.with_parent:
        exit_with_parent(stopped)
    args.no_traffic, args.no_attacks = args.no_traffic or args.real_only, args.no_attacks or args.real_only
    settings = default_settings(args.real_only)
    settings.public_host = listen
    busy = [f"{name} ({port})" for name, port in settings.ports.items() if name != "collector" and not free(port)]  # the SOC owns the collector
    if busy:
        print(f"These ports are in use, perhaps by an earlier start: {', '.join(busy)}")
        return 1
    prepare(settings, reset=args.reset)
    parts = [*PARTS, *([] if args.no_traffic else ["traffic"]), *([] if args.no_attacks else ["intruders"])]
    # Each part holds a pipe from this launcher, so it stops by itself if the launcher is ended by force.
    running = {name: subprocess.Popen([sys.executable, "-m", f"infra.{name}", "--state", str(settings.state), "--with-parent"], cwd=ROOT,
                                      stdin=subprocess.PIPE) for name in parts}
    deadline = time.time() + 15
    while free(settings.ports["gateway"]) and time.time() < deadline:
        time.sleep(0.2)
    if free(settings.ports["gateway"]):
        print(f"  WARNING: the gateway does not answer on port {settings.ports['gateway']} yet. Nothing is protected until it does.", flush=True)
    print(f"  Company infrastructure is running. The Customer Portal is at http://{HOST}:{settings.ports['gateway']}\n"
          f"  Logs: {settings.state / 'logs'}", flush=True)
    if not args.no_attacks:
        print("  Practice attackers are on: about 15 of every 100 events are real attacks, from addresses that begin with 127.66.\n"
              "  Start with --no-attacks for a round a real attacker plays.", flush=True)
    if listen != HOST:
        print(f"  The gateway (port {settings.ports['gateway']}) and the decoy ports also listen on {listen}, for the attacker.\n"
              "  The Portal, the Records API, the gateway's admin port and the SOC stay on this computer only.", flush=True)
    try:
        while not stopped.wait(1):
            for name, process in running.items():
                if process.poll() is not None:
                    print(f"  The {name} stopped unexpectedly (exit code {process.returncode}). Stopping everything.")
                    return 1
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        for process in running.values():
            if process.poll() is None:
                process.terminate()
        for process in running.values():
            try:
                process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    sys.exit(main())
