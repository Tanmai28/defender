"""Start from scratch: a person removes all the data, for a demo that begins with an empty SOC.

Only a person can ask for it, on the Data Pipeline page, and must type WORD to confirm. Then, in this order:

1. The SOC writes a short handover to `local/handover.json` (never committed): the applications a person added, the sign-in key and the
   sessions, so that the person stays signed in and the applications stay guarded. The next start reads it once and deletes it, and ignores
   one older than FRESH_FOR seconds.
2. The web server stops, and `run.py` stops every part and the infrastructure as at any stop.
3. All the data is moved, not deleted, to `runs/archive/<mode>-<time>/`: the events, alerts, cases, the infrastructure's state and logs. A
   person can look at it later or delete it.
4. `run.py` ends with AGAIN, and its launcher starts the SOC again: an empty database, the same sign-in, and the applications added again
   on the person's earlier word, so that their data flows in at once.

The response plan's approval is not carried over: approving it is a person's yes, and an empty SOC starts by only watching.
"""

import json
import os
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
HANDOVER = ROOT / "local" / "handover.json"
AGAIN = 75          # the exit code with which run.py asks its launcher to start it again
WORD = "CLEAR"      # what a person types to confirm
FRESH_FOR = 120     # seconds a handover stays good
KEEP_OUT = {"live", "archive"}  # in the practice data's folder: the real-only data and the archives are not the practice data
RESTORE_FOR = 90    # seconds to wait for the gateway, to add the applications again


def ask(body: dict[str, Any], applications: Any, key: str, sessions: set[str], stop: Callable[[], None], handover: Path = HANDOVER) -> dict[str, Any]:
    """A person's request. Writes the handover and stops the web server; run.py does the rest."""
    if str(body.get("word", "")).strip().upper() != WORD:
        raise ValueError(f"Type {WORD} to confirm. Every event, alert, case and finding is moved out of the SOC.")
    apps = []
    if applications is not None:
        try:
            guarded = applications.guarded()
        except Exception:  # noqa: BLE001  the gateway may be restarting: the addresses a person gave are enough
            guarded = {}
        for ident, about in applications.kept().items():
            apps.append({"id": ident, "title": about.get("title", ident), "address": about.get("address", ""), "log": about.get("log", ""),
                         "folder": about.get("folder", ""), "owner": about.get("owner", ""), "port": (guarded.get(ident) or {}).get("port")})
    handover.parent.mkdir(parents=True, exist_ok=True)
    handover.write_text(json.dumps({"time": time.time(), "key": key, "sessions": sorted(sessions), "apps": apps}), encoding="utf-8")
    threading.Thread(target=stop, daemon=True).start()  # not from inside the request that is being answered
    return {"restarting": True, "applications": [a["title"] for a in apps]}


def take(handover: Path = HANDOVER) -> dict[str, Any]:
    """The handover of the start before, read once and deleted. Empty when there is none, or it is too old."""
    try:
        said = json.loads(handover.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    finally:
        try:
            handover.unlink()
        except OSError:
            pass
    if not isinstance(said, dict) or time.time() - float(said.get("time", 0)) > FRESH_FOR:
        return {}
    return said


def archive(data: Path, archives: Path, mode: str) -> Path | None:
    """Moves everything in the data folder to a new archive folder, and returns where. Nothing is deleted."""
    if not data.is_dir():
        return None
    inside = [p for p in data.iterdir() if p.name not in KEEP_OUT]
    if not inside:
        return None
    to = archives / f"{mode}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    to.mkdir(parents=True)
    for p in inside:
        shutil.move(str(p), str(to / p.name))
    return to


def restore(applications: Any, apps: list[dict[str, Any]], wait: float = RESTORE_FOR) -> list[str]:
    """Adds the applications again, on the earlier word of the person who added them, once the gateway answers. Returns what failed."""
    left, until = list(apps), time.time() + wait
    while left and time.time() < until:
        for a in list(left):
            try:
                applications.add({**{k: v for k, v in a.items() if v}, "mine": True})
                left.remove(a)
            except Exception:  # noqa: BLE001  the gateway is still starting
                pass
        if left:
            time.sleep(2)
    return [a["title"] for a in left]


def note(moved: Path | None, handover: Path = HANDOVER) -> None:
    """Adds to the handover where the data went, for the record of the next start."""
    try:
        said = json.loads(handover.read_text(encoding="utf-8"))
        said["archive"] = moved.name if moved else ""
        handover.write_text(json.dumps(said), encoding="utf-8")
    except (OSError, ValueError):
        pass


def child() -> bool:
    """Whether this is the SOC itself, started by run.py's launcher."""
    return os.environ.get("SOC_RUN_CHILD") == "1"
