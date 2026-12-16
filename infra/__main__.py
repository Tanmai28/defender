"""Start the company's infrastructure, each part as its own process:  python -m infra

Options: --reset puts the company back as it was before any attack. --no-traffic starts no customers.
Press Ctrl+C to stop everything.
"""

import argparse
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
    parser.add_argument("--with-parent", action="store_true", help="stop when the program that started this one stops")
    args = parser.parse_args()
    stopped = threading.Event()
    if args.with_parent:
        exit_with_parent(stopped)
    settings = default_settings()
    busy = [f"{name} ({port})" for name, port in settings.ports.items() if name != "collector" and not free(port)]  # the SOC owns the collector
    if busy:
        print(f"These ports are in use, perhaps by an earlier start: {', '.join(busy)}")
        return 1
    prepare(settings, reset=args.reset)
    parts = [*PARTS, *([] if args.no_traffic else ["traffic"])]
    # Each part holds a pipe from this launcher, so it stops by itself if the launcher is ended by force.
    running = {name: subprocess.Popen([sys.executable, "-m", f"infra.{name}", "--state", str(settings.state), "--with-parent"], cwd=ROOT,
                                      stdin=subprocess.PIPE) for name in parts}
    deadline = time.time() + 15
    while free(settings.ports["gateway"]) and time.time() < deadline:
        time.sleep(0.2)
    print(f"  Company infrastructure is running. The Customer Portal is at http://{HOST}:{settings.ports['gateway']}\n"
          f"  Logs: {settings.state / 'logs'}", flush=True)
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
