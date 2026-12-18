"""Logs from Azure: a Log Analytics workspace's App Service request logs and its activity log, read and never changed.

A person gives the workspace's ID and turns the reading on (Applications page); it is off until then. Every EVERY seconds the new records
are asked for through the Log Analytics query API, with a token from the person's own Azure CLI sign-in (`az account get-access-token`):
read-only, and held in memory only, never stored, logged or shown. Each request is put into the SOC's form by the log reader's own step
(`LogSource._events`), so the gateway's signatures and the model judge it as they judge any application's log, and it is stored with the
component `applog` and the application's short name. Seen in a log only: an attack is detected, nothing can be refused.
What Azure sends is untrusted data: paths, queries and user agents are what a sender chose, and secrets in them are hidden (`hide`).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from soc_factory.programs import find_program

from . import state
from .logsource import hide

ROOT = Path(__file__).resolve().parent.parent
PORTABLE = ROOT / "tools" / "azure-cli" / "cli" / "bin" / "az.cmd"  # the Azure CLI in tools/, never committed
API = "https://api.loganalytics.io"
EVERY = 60          # seconds between two questions; Log Analytics takes a few minutes to hold a record anyway
OVERLAP = 15 * 60   # each question goes back this far, for records that arrived late; repeats are known by their id
FIRST = 24 * 3600   # the first question, once the reading is turned on: the last day
MOST = 2000         # records in one answer
APP = "azure-lab"   # the short name its events carry, for "Data shown in the SOC"
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

HTTP = """AppServiceHTTPLogs | where TimeGenerated > datetime({since})
| project TimeGenerated, _ResourceId, CIp, CsMethod, CsUriStem, CsUriQuery, ScStatus, ScBytes, TimeTaken, UserAgent, CsHost, Referer
| order by TimeGenerated asc | take {most}"""
ACTIVITY = """AzureActivity | where TimeGenerated > datetime({since})
| project TimeGenerated, _ResourceId, OperationNameValue, ActivityStatusValue, CallerIpAddress
| order by TimeGenerated asc | take {most}"""


def az_token(cli: str | None = None) -> str:
    """A token for the Log Analytics API from the person's Azure CLI sign-in. Raises ValueError with words for a person, never with the output."""
    cli = cli or (str(PORTABLE) if PORTABLE.is_file() else find_program("az")) or str(PORTABLE)  # never from the current folder
    try:
        done = subprocess.run([cli, "account", "get-access-token", "--resource", API, "--output", "json"], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=90, check=True)
        return str(json.loads(done.stdout)["accessToken"])
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):  # the output may hold a token, so it is never repeated
        raise ValueError("Not signed in to Azure on this computer. Sign in with the Azure CLI (az login), then turn the reading on again.") from None


def ask(workspace: str, query: str, token: str) -> list[dict[str, Any]]:
    """The rows of one query, as dictionaries. Raises ValueError with words for a person."""
    request = urllib.request.Request(f"{API}/v1/workspaces/{workspace}/query", json.dumps({"query": query}).encode(),
                                     {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310  a fixed https address
            body = json.loads(reply.read(20_000_000))
    except urllib.error.HTTPError as e:
        raise ValueError({401: "Azure did not accept the sign-in. Sign in again with az login.",
                          403: "This sign-in may not read that workspace. It needs the role Log Analytics Reader on it.",
                          404: "There is no workspace with that ID."}.get(e.code, f"Azure answered {e.code}.")) from None
    except (OSError, ValueError):
        raise ValueError("Azure did not answer.") from None
    if not body.get("tables"):
        return []
    table = body["tables"][0]
    names = [c["name"] for c in table["columns"]]
    return [dict(zip(names, row)) for row in table["rows"]]


class AzureLogs:
    def __init__(self, store: Any, logs: Any, every: float = EVERY, token: Callable[[], str] = az_token,
                 query: Callable[[str, str, str], list[dict[str, Any]]] = ask) -> None:
        self.store, self.logs, self.every, self.token, self.query = store, logs, every, token, query
        self.stopped, self.thread, self.busy = threading.Event(), None, threading.Lock()

    # --- What a person chose ---

    def settings(self) -> dict[str, Any]:
        return {"workspace": "", "on": False, "since": "", "read": 0, "last": "", "error": "", "sites": [], **state.get(self.store, "azure_logs", {})}

    def status(self) -> dict[str, Any]:
        s = self.settings()
        return {k: s[k] for k in ("workspace", "on", "read", "last", "error", "sites")} | {"app": APP, "every": self.every}

    def save(self, workspace: str, on: bool) -> dict[str, Any]:
        """A person gives the workspace's ID and turns the reading on or off. Off is the default."""
        workspace = workspace.strip().lower()
        if workspace and not GUID.fullmatch(workspace):
            raise ValueError("The workspace ID looks like 8-4-4-4-12 letters and digits; it is on the workspace's Overview page in Azure.")
        if on and not workspace:
            raise ValueError("Give the workspace ID first.")
        with self.busy:
            s = self.settings()
            if workspace != s["workspace"]:
                s.update(since="", read=0, last="", sites=[])
            s.update(workspace=workspace, on=bool(on), error="")
            state.put(self.store, "azure_logs", s)
        if on:
            threading.Thread(target=self.step, daemon=True).start()  # the first records at once, not in a minute
        return self.status()

    # --- Reading ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                self.step()
            except Exception:  # noqa: BLE001  the next round tries again; step() keeps the reason for people
                pass

    def step(self) -> int:
        """Ask the workspace for what is new; store it. Returns how many records came."""
        with self.busy:
            s = self.settings()
            if not s["on"] or not s["workspace"]:
                return 0
            now = datetime.now(timezone.utc)
            since = (datetime.fromisoformat(s["since"]) - timedelta(seconds=OVERLAP)) if s["since"] else now - timedelta(seconds=FIRST)
            moment = since.strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                token = self.token()
                rows = [("http", r) for r in self.query(s["workspace"], HTTP.format(since=moment, most=MOST), token)]
                rows += [("activity", r) for r in self.query(s["workspace"], ACTIVITY.format(since=moment, most=MOST), token)]
                del token
            except ValueError as e:
                s["error"] = str(e)
                state.put(self.store, "azure_logs", s)
                return 0
            events, latest, sites = [], s["since"], set(s["sites"])
            for kind, r in rows:
                made = self._event(kind, r)
                if made is None:
                    continue
                site = made.pop("_site")
                sites.add(site)
                events += self._judged(made, site)
                latest = max(latest, made["time"]) if latest else made["time"]
            for i in range(0, len(events), 200):
                self.store.add(events[i:i + 200])
            s.update(since=latest or s["since"], read=s["read"] + len(rows), last=state.stamp(), error="", sites=sorted(sites)[:20])
            state.put(self.store, "azure_logs", s)
            return len(rows)

    def _event(self, kind: str, r: dict[str, Any]) -> dict[str, Any] | None:
        when = str(r.get("TimeGenerated") or "")
        try:
            moment = datetime.fromisoformat(when.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(timespec="milliseconds")
        except ValueError:
            return None
        site = str(r.get("_ResourceId") or "").rstrip("/").rsplit("/", 1)[-1][:80].lower() or "azure"
        uid = "azure/" + hashlib.sha256(json.dumps(r, sort_keys=True, default=str).encode()).hexdigest()[:32]
        if kind == "activity":
            return {"_site": site, "uid": uid, "time": moment, "kind": "cloud_change", "operation": str(r.get("OperationNameValue") or "")[:120],
                    "result": str(r.get("ActivityStatusValue") or "")[:40], "client_address": str(r.get("CallerIpAddress") or "")[:45]}
        status = r.get("ScStatus")
        return {"_site": site, "uid": uid, "time": moment, "kind": "request", "method": str(r.get("CsMethod") or "")[:10],
                "path": str(r.get("CsUriStem") or "/")[:300], "query": hide(str(r.get("CsUriQuery") or ""))[:300],
                "status": int(status) if str(status).isdigit() else None, "bytes": r.get("ScBytes"), "ms": r.get("TimeTaken"),
                "user_agent": str(r.get("UserAgent") or "")[:160], "client_address": str(r.get("CIp") or "")[:45],
                "host": str(r.get("CsHost") or "")[:120]}

    def _judged(self, e: dict[str, Any], site: str) -> list[dict[str, Any]]:
        uid = e.pop("uid")
        body = {k: v for k, v in e.items() if v not in (None, "")}
        out = self.logs._events(APP, uid, body) if self.logs is not None else [{**body, "uid": uid, "component": "applog", "app": APP, "service": APP}]
        for one in out:
            one["site"], one["source"] = site, "azure"
        return out
