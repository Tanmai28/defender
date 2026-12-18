"""Response: the real tools that act on the company infrastructure, the response plan that limits them, and the
playbook that contains an attack in code as soon as detection raises an alert.

The tools keep the names and parameters of soc_factory/tools.py, so agents can use them later. Each call goes to
the infrastructure's controls with the SOC's token. Whether an action runs, is asked of a person, or is refused is
decided here, in code:

- A person's explicit yes on the Response page approves the plan. Actions inside an approved plan then run at once.
- Autonomous mode (the user's choice on 2026-12-18, on by default in run.py, off on the Response page): the plan counts as approved
  without a person, the self-scan patches by itself, and what the SOC's own code proposed outside the plan goes ahead after
  `fallback.AUTONOMOUS_AFTER` seconds. The code rules in `only_a_person`, the plan's `never` list, the change limit and the stop
  switch still hold; AI agents stay inside the plan and act only on what the case's evidence names (`real.RealEnvironment.approve`).
- Anything outside the plan, or while the plan is not approved, waits for a person.
- Some actions always wait for a person (ALWAYS_ASK), and reconnect_host is refused until the repair check passes.
- The gateway's shield (infra/shield.py) refuses what it recognizes by itself only after a person turned that on here,
  and the stop switch turns it off again.

Every action and every decision is stored in the SOC's database. No secret is ever stored or returned.
"""

import hashlib
import http.client
import ipaddress
import json
import re
import sqlite3
import threading
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

from infra.apps import NAME as APP_USER
from infra.apps import PATCHES as APP_PATCHES
from soc_factory.tools import CATALOG, Refused

from . import audit
from .defense import Defense, attack_type, plan_for, repair_again
from .telemetry import Store

PLAN_FILE = Path(__file__).with_name("response_plan.yaml")
SEVERITIES = ("low", "medium", "high", "critical")
SERVICES = ("portal", "records")
SERVICE_ACCOUNT = "records-service"
CLIENT = re.compile(r"client:[0-9a-f]{16}")
ACCOUNT = re.compile(r"[\w.@-]{1,64}")
REPAIRS = {"clean_host", "remove_persistence", "reset_credentials", "close_weakness"}
MAX_FAILED_CHECKS = 3
LIMIT_PER_MINUTE = 30  # block_behavior: more than a person sends, far less than a machine
SCRIPT_SUFFIXES = {".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".py", ".sh", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".js", ".vbs",
                   ".pl", ".cgi"}
UNBLOCK = {"name": "unblock_indicator", "params": {"target": "Address or client id", "reason": "Why"}}
# An action in a security tool outside the SOC (soc_app/connect.py). No plan can allow it: each one is a person's yes.
OUTSIDE = {"name": "outside_action", "params": {"connector": "Which connector", "action": "What it does", "target": "Address, host or user", "reason": "Why"}}
RELEASE_WITHIN = 60 * 60  # seconds: approving the plan runs the SOC's own waiting requests from this recent past
DEFENDER = "soc defense"
MAX_AUTOMATIC = 40    # changes the plan may make in ten minutes; beyond that a person must look (a runaway or a provoked SOC)
WINDOW = 600
# Requests the SOC itself raised end when their reason has: stopping a sender that went away, or a step nobody answered for a day.
# A repair, and a question an agent waits on, stay until a person decides.
STOPS_SENDER = ("block_indicator", "block_behavior", "plant_decoy")
QUIET_ENDS = 60 * 60       # seconds without a new event of the campaign, as long as the block itself would have lasted
DAY_ENDS = 24 * 3600
ENDS_IN_A_DAY = ("disable_account", "force_recheck", "unblock_indicator", "outside_action")
EXPIRE_EVERY = 30
SHIELD_EVERY = 30     # seconds between telling the gateway's shield its mode and the established customers again
SHIELD_MODES = ("watch", "stop")
UNDO = {"block_indicator": "unblock", "block_behavior": "remove the limit", "disable_account": "unlock", "isolate_host": "reconnect",
        "force_recheck": "stop requiring the second step", "virtual_patch": "lift the virtual patch", "outside_action": "take back"}
PLANT_PER_CAMPAIGN = 3   # decoy paths planted for one campaign at most
DECOY_PATH = re.compile(r"/[A-Za-z0-9._\-/]{1,60}")
APP_LOCK_MINUTES = 24 * 60  # an account of another application is refused at the gateway for a day; its owner gives it a new password meanwhile
PATCH_MINUTES = 24 * 60  # a virtual patch stands in for a real fix for a day at most; the self-scan lifts it once the fix is proven


class ControlError(Exception):
    """The infrastructure did not do what was asked."""


def _own_computer(target: str) -> bool:
    """Whether a block's target is this computer itself (loopback or one of its network cards)."""
    from .operations import own_addresses
    try:
        found = indicator(target)
    except Refused:
        return False
    return found.startswith("address:") and found.removeprefix("address:") in own_addresses()


def stamp(moment: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if moment is None else moment, timezone.utc).isoformat(timespec="milliseconds")


def seconds(when: str) -> float:
    moment = datetime.fromisoformat(when)
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


def indicator(target: str) -> str:
    """The gateway's form of an address or client id, or Refused."""
    target = target.strip()
    if CLIENT.fullmatch(target):
        return target
    address = target.removeprefix("address:")
    try:
        return f"address:{ipaddress.ip_address(address)}"
    except ValueError:
        raise Refused(f"'{target[:60]}' is neither an address nor a client id (client: and 16 hex digits).") from None


class Controls:
    """The infrastructure's controls: the gateway's admin port, and /_control on the Portal and the Records API."""

    def __init__(self, ports: dict[str, int], token: str, timeout: float = 10):
        self.ports, self.token, self.timeout = ports, token, timeout

    def call(self, where: str, action: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        port, path = (self.ports["gateway_admin"], f"/{action}") if where == "gateway" else (self.ports[where], f"/_control/{action}")
        link = http.client.HTTPConnection("127.0.0.1", port, timeout=self.timeout)
        ask = action == "status"  # a question carries no body: the other side would not read it, and Windows may then cut the connection before the answer
        try:
            link.request("GET" if ask else "POST", path, None if ask else json.dumps(body or {}),
                         {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
            reply = link.getresponse()
            value = json.loads(reply.read() or b"{}")
        except (OSError, ValueError) as e:
            raise ControlError(f"The {where} did not answer ({type(e).__name__}).") from None
        finally:
            link.close()
        if reply.status != 200:
            raise ControlError(f"The {where} refused {action}: {str(value.get('error', reply.status))[:100]}")
        return value


class Plan:
    """The response plan, its approval, and what it allows."""

    def __init__(self, file: Path = PLAN_FILE):
        self.file = file
        self.text = file.read_text(encoding="utf-8")
        self.sha256 = hashlib.sha256(self.text.encode()).hexdigest()
        raw = yaml.safe_load(self.text) or {}
        self.automatic: dict[str, dict[str, Any]] = raw.get("automatic") or {}
        self.playbook: dict[str, bool] = raw.get("playbook") or {}
        unknown = set(self.automatic) - set(CATALOG)
        if unknown or not all(isinstance(v, dict) for v in self.automatic.values()):
            raise ValueError(f"The response plan names unknown tools or is not a mapping: {sorted(unknown)}")
        for name, rule in self.automatic.items():
            level = rule.get("when_severity_at_least")
            if level is not None and level not in SEVERITIES:
                raise ValueError(f"{name}: when_severity_at_least must be one of {SEVERITIES}")
            if "minutes" in rule and not (type(rule["minutes"]) is int and 1 <= rule["minutes"] <= 1440):
                raise ValueError(f"{name}: minutes must be 1 to 1440")

    def minutes(self) -> int:
        return self.automatic.get("block_indicator", {}).get("minutes", 60)

    def never(self, action: str, target: str) -> bool:
        """Whether the plan names this target as one never to take this action on without a person."""
        def same(value: str) -> str:
            try:
                return indicator(value) if action == "block_indicator" else value
            except Refused:
                return value
        return same(target) in {same(str(n)) for n in (self.automatic.get(action) or {}).get("never", [])}

    def outside(self, action: str, target: str, severity: str | None, app: bool = False) -> str:
        """`app`: the target is another application behind the gateway. Why the plan does not allow this action, or an empty string if it does."""
        rule = self.automatic.get(action)
        if rule is None:
            return f"The response plan does not allow {action} without a person."
        if self.never(action, target):
            return f"The response plan says never to {action} {target} without a person."
        level = rule.get("when_severity_at_least")
        if level and (severity not in SEVERITIES or SEVERITIES.index(severity) < SEVERITIES.index(level)):
            return f"The response plan allows {action} only for {level} severity or above; this is {severity or 'not rated'}."
        targets = rule.get("targets")
        if targets is not None:
            kind = target if target in (*SERVICES, SERVICE_ACCOUNT) else "applications" if app else "accounts"
            if kind not in targets:
                return f"The response plan does not allow {action} on {target} without a person."
        return ""


class Responder:
    """Runs the real tools, under the plan, and keeps the record. Also runs the playbook."""

    def __init__(self, store: Store, controls: Controls, plan: Plan | None = None, detector: Any = None, every: float = 1.0,
                 autonomous: bool = False):
        self.store, self.controls, self.detector, self.every = store, controls, detector, every
        self.autonomous_default, self.started = autonomous, stamp()  # autonomous mode when no person has chosen otherwise
        self.plan = plan or Plan()
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.verifier: Any = None  # soc_app/verify.py, when it runs: only alerts it rates as real set off the playbook
        self.outside: Any = None  # soc_app/connect.py, when tools are connected
        self.apps: Any = None  # soc_app/applications.py: the other applications behind the gateway
        self.restart: Any = None  # soc_app/restart.py: while it holds everything closed, the plan opens nothing
        self.busy = threading.Lock()  # one action at a time, so two never undo each other
        self.shield_told = 0.0
        self.expired_at = 0.0
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS response_state (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS actions (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
                    args TEXT NOT NULL, reason TEXT, approved_by TEXT NOT NULL, outcome TEXT NOT NULL, result TEXT, campaign TEXT, alert TEXT,
                    request TEXT, ms INTEGER);
                CREATE INDEX IF NOT EXISTS actions_target ON actions (target, number);
                CREATE TABLE IF NOT EXISTS requests (
                    number INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, created TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                    target TEXT NOT NULL, args TEXT NOT NULL, reason TEXT, why TEXT NOT NULL, severity TEXT, campaign TEXT, alert TEXT,
                    status TEXT NOT NULL, decided TEXT);
            """)
            try:  # 1: an agent waits for the answer and then acts itself; 0: the action runs when a person says yes
                store.db.execute("ALTER TABLE requests ADD COLUMN waits INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            audit.prepare(store.db)
        self.tools: dict[str, Callable[..., Any]] = {
            "block_indicator": self._block, "isolate_host": self._isolate, "disable_account": self._disable, "close_weakness": self._close,
            "virtual_patch": self._virtual_patch, "plant_decoy": self._decoy,
            "clean_host": self._clean, "remove_persistence": self._remove, "reset_credentials": self._reset, "verify_repair": self._verify,
            "reconnect_host": self._reconnect, "block_behavior": self._limit, "force_recheck": self._recheck,
            UNBLOCK["name"]: self._unblock, OUTSIDE["name"]: self._outside}

    # --- The plan's approval ---

    def _state(self, name: str) -> str | None:
        row = self.store.db.execute("SELECT value FROM response_state WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def _set_state(self, name: str, value: str) -> None:
        self.store.db.execute("INSERT INTO response_state VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value", (name, value))

    def approval(self) -> dict[str, Any] | None:
        with self.store.lock:
            raw = self._state("plan_approval")
        value = json.loads(raw) if raw else None
        if value and value.get("sha256") == self.plan.sha256:
            return value
        if auto := self.autonomous():  # the plan file itself still limits every action; only the wait for a person is gone
            return {"sha256": self.plan.sha256, "approved": auto["since"], "by": "autonomous mode"}
        return None

    def autonomous(self) -> dict[str, Any] | None:
        """Autonomous mode, when it is on: {on, since, by}."""
        with self.store.lock:
            raw = self._state("autonomous")
        value = json.loads(raw) if raw else {"on": self.autonomous_default, "since": self.started, "by": "the SOC's setting"}
        return value if value.get("on") else None

    def set_autonomous(self, on: bool, by: str = "person") -> dict[str, Any]:
        """A person turns autonomous mode on or off. Off: everything outside an approved plan waits for a person again."""
        value = {"on": on, "since": stamp(), "by": by}
        with self.store.lock, self.store.db:
            self._set_state("autonomous", json.dumps(value))
        self._record(by, "autonomous_on" if on else "autonomous_off", "automatic response", {}, "", by, "done",
                     "The SOC responds, patches and goes ahead by itself, inside its guardrails." if on else "Actions wait for a person again.")
        if on:
            self.release_waiting()
        return value

    def approve_plan(self, sha256: str) -> dict[str, Any]:
        """A person's explicit yes to this exact version of the plan."""
        if sha256 != self.plan.sha256:
            raise Refused("The plan has changed since it was shown. Read it again before approving.")
        value = {"sha256": sha256, "approved": stamp()}
        with self.store.lock, self.store.db:
            self._set_state("plan_approval", json.dumps(value))
        self._record("person", "approve_response_plan", "response plan", {}, "A person approved the response plan.", "person", "done", sha256[:12])
        self.release_waiting()
        return value

    def release_waiting(self) -> list[str]:
        """After the plan is approved: run what the SOC itself asked for while it was not, if the plan now allows it. Requests an
        agent waits on stay for the person; so does everything the plan or the code rules still send to a person."""
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(  # older requests may no longer fit the situation: a person decides those
                "SELECT * FROM requests WHERE status = 'waiting' AND waits = 0 AND actor IN ('soc playbook', 'soc defense', 'soc patcher', "
                "'soc recovery') AND created >= ? "
                "ORDER BY number", (stamp(time.time() - RELEASE_WITHIN),))]
        released, campaigns = [], []
        for row in rows:
            if self._why_ask(row["action"], row["target"], row["severity"]) or self.lifted_after(row["action"], row["target"], row["alert"]):
                continue
            with self.store.lock, self.store.db:
                changed = self.store.db.execute("UPDATE requests SET status = 'approved', decided = ? WHERE id = ? AND status = 'waiting'",
                                                (stamp(), row["id"])).rowcount
            if changed:
                self._run(row["action"], json.loads(row["args"]), row["actor"], "plan", row["campaign"], row["alert"], row["id"])
                released.append(row["id"])
                if row["campaign"] and row["campaign"] not in campaigns:
                    campaigns.append(row["campaign"])
        if self.detector and self.plan.playbook.get("defend_by_attack_type"):
            for campaign in campaigns:  # finish each campaign's defense, and prove it
                for alert in self.detector.alerts(campaign=campaign, size=200, oldest_first=True):
                    self._defend(alert)
        return released

    def withdraw_plan(self) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM response_state WHERE name = 'plan_approval'")
        if self.autonomous():  # otherwise the withdrawal would change nothing
            self.set_autonomous(False)
        self._record("person", "withdraw_response_plan", "response plan", {}, "A person withdrew the approval.", "person", "done", "")

    # --- Asking for an action ---

    def request(self, action: str, args: dict[str, str], actor: str, severity: str | None = None, campaign: str | None = None,
                alert: str | None = None) -> dict[str, Any]:
        """An agent or the playbook asks for an action. It runs if the approved plan allows it; otherwise it waits for a person."""
        self._check(action, args)
        target = args.get("target", "")
        if actor != "person" and (lifted := self.lifted_after(action, target, alert)):
            return {"outcome": "skipped", "why": lifted}
        why = self._why_ask(action, target, severity)
        if why:
            return self._queue(action, args, actor, why, severity, campaign, alert)
        return self._run(action, args, actor, "plan", campaign, alert)

    def act(self, action: str, args: dict[str, str]) -> dict[str, Any]:
        """A person runs an action from the Response page. Their explicit yes is the approval."""
        self._check(action, args)
        return self._run(action, args, "person", "person")

    def decide(self, ident: str, yes: bool) -> dict[str, Any]:
        with self.store.lock, self.store.db:
            row = self.store.db.execute("SELECT * FROM requests WHERE id = ?", (ident,)).fetchone()
            if not row or row["status"] != "waiting":
                raise Refused("No such request is waiting.")
            self.store.db.execute("UPDATE requests SET status = ?, decided = ? WHERE id = ?", ("approved" if yes else "denied", stamp(), ident))
        args = json.loads(row["args"])
        if row["waits"]:
            return {"outcome": "approved" if yes else "denied"}  # the agent that asked is waiting, and acts or records the no itself
        if not yes:
            self._record(row["actor"], row["action"], row["target"], args, args.get("reason", ""), "person", "denied",
                         "A person said no. Nothing was done.", row["campaign"], row["alert"], ident)
            return {"outcome": "denied"}
        done = self._run(row["action"], args, row["actor"], "person", row["campaign"], row["alert"], ident)
        if done["outcome"] == "done" and row["action"] in REPAIRS and row["actor"] in (DEFENDER, "soc patcher", "soc recovery"):
            try:  # the repair a person let run is proven at once, as the playbook proves its own
                self._prove(self._system(row["action"], row["target"]), row["campaign"], row["alert"], row["severity"],
                            f"approved by a person: {ident}")
            except ControlError:
                self.errors += 1
        return done

    def _check(self, action: str, args: Any) -> None:
        if action == UNBLOCK["name"]:
            params = UNBLOCK["params"]
        elif action == OUTSIDE["name"]:
            params = OUTSIDE["params"]
        elif action in self.tools and action in CATALOG:
            params = CATALOG[action].params
        else:
            raise Refused(f"{action[:40]} is not a response tool for the real infrastructure.")
        if not isinstance(args, dict) or set(args) != set(params) or not all(isinstance(v, str) and v.strip() for v in args.values()):
            raise Refused(f"{action} takes exactly: {', '.join(params)}, each as text.")
        if any(len(v) > 300 for v in args.values()):
            raise Refused("Each value must be at most 300 characters.")

    def ask_and_wait(self, action: str, args: dict[str, str], actor: str, why: str, severity: str | None, campaign: str | None,
                     stopped: threading.Event, timeout: float = 30 * 60, every: float = 0.5) -> bool | None:
        """An agent's request that a person must answer on the Response page. True only on an explicit yes; no answer in time is a no.
        Returns None if the case was stopped while waiting."""
        ident = self._queue(action, args, actor, why, severity, campaign, None, waits=True)["request"]
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.store.lock:
                status = self.store.db.execute("SELECT status FROM requests WHERE id = ?", (ident,)).fetchone()["status"]
            if status != "waiting":
                return status == "approved"
            if stopped.wait(every):
                return None
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE requests SET status = 'expired', decided = ? WHERE id = ? AND status = 'waiting'", (stamp(), ident))
        return False

    def why_ask(self, action: str, target: str, severity: str | None) -> str:
        return self._why_ask(action, target, severity)

    def execute(self, action: str, args: dict[str, str], actor: str, approved_by: str, campaign: str | None = None) -> dict[str, Any]:
        """Run an action that was already approved, by the plan or a person, for an agent. Recorded like every other."""
        self._check(action, args)
        return self._run(action, args, actor, approved_by, campaign)

    def _why_ask(self, action: str, target: str, severity: str | None) -> str:
        """Why a person must decide, or an empty string. Code rules first; the plan cannot loosen them."""
        if why := self.only_a_person(action, target):
            return why
        if not CATALOG[action].needs_approval:
            return ""
        if not self.approval():
            return "The response plan is not approved, so every action that changes something needs a person."
        return self.plan.outside(action, target, severity, self._is_app(target))

    def only_a_person(self, action: str, target: str) -> str:
        """The code rules that send an action to a person whatever the plan says, and that no time without an answer loosens either
        (`fallback.GoAhead`). An empty string when none applies."""
        if action in ("deploy_detection_rule", "record_lesson"):
            return "New detection rules and lessons always need a person."
        if action in ("isolate_host", "reconnect_host") and target == "records":
            return "Isolating or reconnecting the Records/Payments API always needs a person."
        if action == "reconnect_host" and self.restart is not None and self.restart.holds():
            return "The whole organization is closed for a restart. A person opens the doors, on the Restart page."
        if action == UNBLOCK["name"]:
            return "Lifting a block always needs a person."
        if action in ("block_indicator", "block_behavior") and _own_computer(target):
            return ("This is the SOC's own computer: its self-test of each application runs from here and asks what scanners ask. "
                    "Blocking it would stop the SOC's own checks, so a person decides.")
        if action == OUTSIDE["name"]:
            return "An action in a security tool outside the SOC always needs a person."
        if action in REPAIRS and self.failed_checks(self._system(action, target)) >= MAX_FAILED_CHECKS:
            return f"The repair check of {self._system(action, target)} has failed {MAX_FAILED_CHECKS} times. A person must look first."
        if action not in CATALOG or not CATALOG[action].needs_approval:
            return ""
        if switch := self.kill_switch():
            return f"The kill switch is on since {switch['time'][:19]}: nothing changes a system without a person."
        if self.automatic_changes() >= MAX_AUTOMATIC:
            return f"The plan already made {MAX_AUTOMATIC} changes in ten minutes. That is the limit, so a person must look first."
        if action == "block_indicator" and self.verifier is not None and not target.startswith("client:"):
            try:
                if self.verifier.established(indicator(target).removeprefix("address:")):
                    return "This address is an established customer. Blocking it would lock out a real user, so a person decides."
            except Refused:
                pass
        return ""

    def lifted_after(self, action: str, target: str, alert: str | None) -> str:
        """A person's unblock stands: the SOC does not block or slow the same address again for an alert whose last event came before
        that unblock. New activity (a new alert, or a new event of the same one) may block it again. An empty string when none applies."""
        if action not in ("block_indicator", "block_behavior") or not alert:
            return ""
        try:
            found = indicator(target)
        except Refused:
            return ""
        with self.store.lock:
            try:
                row = self.store.db.execute("SELECT last_time FROM alerts WHERE id = ?", (alert,)).fetchone()
            except sqlite3.OperationalError:  # no detector, no alerts table
                return ""
            lifted = self.store.db.execute("SELECT MAX(time) FROM actions WHERE action = 'unblock_indicator' AND outcome = 'done' "
                                           "AND approved_by = 'person' AND target IN (?, ?)", (found, found.split(":", 1)[-1])).fetchone()[0]
        if row and row["last_time"] and lifted and seconds(lifted) > seconds(row["last_time"]):
            return f"A person lifted the block on {target} at {lifted[11:19]}, after {alert}'s last event. Only new activity blocks it again."
        return ""

    def go_ahead(self, ident: str, waited: float) -> dict[str, Any]:
        """A request nobody answered in time runs as proposed (`fallback.GoAhead`, chosen by the user on 2026-12-18 for a live demo).
        Only when no code rule keeps it for a person; recorded as allowed by the silence, not by a person."""
        with self.store.lock:
            row = self.store.db.execute("SELECT * FROM requests WHERE id = ?", (ident,)).fetchone()
        if not row or row["status"] != "waiting" or row["waits"]:
            raise Refused("No such request is waiting.")
        if why := self.only_a_person(row["action"], row["target"]):  # reads the store itself: never while holding its lock
            raise Refused(why)
        if lifted := self.lifted_after(row["action"], row["target"], row["alert"]):
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE requests SET status = 'expired', decided = ? WHERE id = ? AND status = 'waiting'", (stamp(), ident))
            raise Refused(lifted)
        if self.plan.never(row["action"], row["target"]):
            raise Refused("The plan names this target as one a person decides about.")
        with self.store.lock, self.store.db:
            if not self.store.db.execute("UPDATE requests SET status = 'approved', decided = ? WHERE id = ? AND status = 'waiting'", (stamp(), ident)).rowcount:
                raise Refused("A person decided it meanwhile.")
        args = json.loads(row["args"])
        by = f"autonomous mode after {round(waited)} s" if self.autonomous() else f"no answer in {round(waited)} s"
        return self._run(row["action"], args, row["actor"], by, row["campaign"], row["alert"], ident)

    def _is_app(self, target: str) -> bool:
        return self.apps is not None and self.apps.known(target)

    def _app_account(self, target: str) -> tuple[str, str] | None:
        """(name, application) for an account of another application, written name@application."""
        user, _, app = target.rpartition("@")
        return (user, app) if user and APP_USER.fullmatch(user) and self._is_app(app) else None

    def _system(self, action: str, target: str) -> str:
        """The system whose repair check counts for this repair."""
        return "portal" if action in ("clean_host", "remove_persistence", "close_weakness") else target

    def _queue(self, action: str, args: dict[str, str], actor: str, why: str, severity: str | None, campaign: str | None,
               alert: str | None, waits: bool = False) -> dict[str, Any]:
        with self.store.lock, self.store.db:
            # One waiting request per action and target. A request nobody waits on differs only in its reason (each alert gives its
            # own), so the person sees it once. One an agent waits on must match exactly, because the agent acts on that answer.
            if waits:
                same = self.store.db.execute("SELECT id FROM requests WHERE status = 'waiting' AND action = ? AND target = ? AND waits = 1 AND args = ?",
                                             (action, args.get("target", ""), json.dumps(args))).fetchone()
            else:  # the same action on the same thing; only the reason may differ
                bare = {k: v for k, v in args.items() if k != "reason"}
                same = next((r for r in self.store.db.execute(
                    "SELECT id, args FROM requests WHERE status = 'waiting' AND action = ? AND target = ? AND waits = 0", (action, args.get("target", "")))
                    if {k: v for k, v in json.loads(r["args"]).items() if k != "reason"} == bare), None)
            if same:
                return {"outcome": "waiting", "request": same["id"], "why": why}
            if not waits and campaign and action in STOPS_SENDER:  # asked before, and it ended because the sender went quiet: not asked again
                ended = self.store.db.execute("SELECT id, decided FROM requests WHERE status = 'expired' AND action = ? AND target = ? AND campaign = ? "
                                              "ORDER BY number DESC LIMIT 1", (action, args.get("target", ""), campaign)).fetchone()
                last = self.store.db.execute("SELECT last_time FROM campaigns WHERE id = ?", (campaign,)).fetchone() if ended else None
                if last and last["last_time"] and seconds(last["last_time"]) < seconds(ended["decided"]):
                    return {"outcome": "waiting", "request": ended["id"], "why": "It ended because the sender had gone quiet."}
            number = self.store.db.execute("SELECT COALESCE(MAX(number), 0) FROM requests").fetchone()[0] + 1
            ident = f"REQ-{number:05d}"
            self.store.db.execute("""INSERT INTO requests (number, id, created, actor, action, target, args, reason, why, severity, campaign, alert,
                                     status, waits) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'waiting', ?)""",
                                  (number, ident, stamp(), actor, action, args.get("target", ""), json.dumps(args), args.get("reason", ""), why,
                                   severity, campaign, alert, int(waits)))
        return {"outcome": "waiting", "request": ident, "why": why}

    def expire_requests(self, now: float | None = None) -> list[str]:
        """End the SOC's own requests whose reason is gone, so that a person sees only what still matters. Returns their ids."""
        now, ended = time.time() if now is None else now, []
        with self.store.lock, self.store.db:
            rows = self.store.db.execute("SELECT id, created, action, target, campaign FROM requests WHERE status = 'waiting' AND waits = 0 AND created < ?",
                                         (stamp(now - QUIET_ENDS),)).fetchall() if self.detector is not None else []
            for r in map(dict, rows):
                # The sender's newest campaign counts, whichever one this request was raised for: campaigns are joined into each other.
                r["last_time"] = self.store.db.execute("SELECT MAX(last_time) FROM campaigns WHERE id = ? OR subjects LIKE ?", (
                    r["campaign"], f'%"address:{r["target"].removeprefix("address:")}"%')).fetchone()[0] if r["action"] in STOPS_SENDER else None
                age = now - seconds(r["created"])
                quiet = now - seconds(r["last_time"]) if r["last_time"] else None
                if r["action"] in STOPS_SENDER and (quiet >= QUIET_ENDS if quiet is not None else age >= DAY_ENDS) or \
                        r["action"] in ENDS_IN_A_DAY and age >= DAY_ENDS:
                    self.store.db.execute("UPDATE requests SET status = 'expired', decided = ? WHERE id = ? AND status = 'waiting'", (stamp(now), r["id"]))
                    ended.append(r["id"])
        if ended:
            self._record("soc response", "requests_ended", f"{len(ended)} requests", {"requests": ", ".join(ended[:40])},
                         "The sender has been quiet for an hour, or nobody answered for a day", "not needed", "expired",
                         "Nothing was done. If the activity comes back, it is a new alert and is asked again.")
        return ended

    # --- Running ---

    def _run(self, action: str, args: dict[str, str], actor: str, approved_by: str, campaign: str | None = None, alert: str | None = None,
             request: str | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        # An outside tool may take seconds to answer, and the SOC's own containment never waits for it.
        with nullcontext() if action == OUTSIDE["name"] else self.busy:
            try:
                result, outcome = self.tools[action](**args), "done"
            except Refused as e:
                result, outcome = str(e), "refused"
            except ControlError as e:
                result, outcome = str(e), "failed"
        text = result if isinstance(result, str) else json.dumps(result)
        self._record(actor, action, args.get("target", ""), args, args.get("reason", ""), approved_by, outcome, text, campaign, alert, request,
                     round(1000 * (time.perf_counter() - started)))
        return {"outcome": outcome, "result": result}

    def _record(self, actor: str, action: str, target: str, args: dict[str, str], reason: str, approved_by: str, outcome: str, result: str,
                campaign: str | None = None, alert: str | None = None, request: str | None = None, ms: int | None = None) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("""INSERT INTO actions (time, actor, action, target, args, reason, approved_by, outcome, result, campaign, alert,
                                     request, ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                  (stamp(), actor, action, target, json.dumps(args), reason[:300], approved_by, outcome, result[:1000], campaign,
                                   alert, request, ms))
            audit.append(self.store.db, actor, action, target, {"args": args, "reason": reason[:300], "approved_by": approved_by, "outcome": outcome,
                                                                "result": result[:300], "campaign": campaign, "alert": alert, "request": request})

    # --- The tools, for real ---

    def _service(self, target: str) -> str:
        if target not in SERVICES and not self._is_app(target):
            raise Refused(f"'{target[:60]}' is not a service. Use portal, records or the short name of an application behind the gateway.")
        return target

    def _account(self, target: str) -> str:
        users = self.controls.call("portal", "status").get("accounts")
        if not ACCOUNT.fullmatch(target) or (users is not None and target not in users):
            raise Refused(f"'{target[:60]}' is not a Portal account.")
        return target

    def _block(self, target: str, reason: str) -> str:
        found = indicator(target)
        self.controls.call("gateway", "block", {"target": found, "minutes": self.plan.minutes(), "reason": reason})
        return f"The gateway now refuses every request from {found} for {self.plan.minutes()} minutes."

    def _limit(self, target: str, behavior: str, reason: str) -> str:
        """The gateway can limit how fast one client sends, which slows an attack at machine speed and not a person."""
        found = indicator(target)
        self.controls.call("gateway", "limit", {"target": found, "per_minute": LIMIT_PER_MINUTE, "reason": f"{behavior[:100]}: {reason}"})
        return (f"The gateway now lets {found} send at most {LIMIT_PER_MINUTE} requests a minute. It can limit speed per address or client; "
                f"it cannot recognize other kinds of behavior, so '{behavior[:100]}' is limited by speed only.")

    def _unblock(self, target: str, reason: str) -> str:
        found = indicator(target)
        self.controls.call("gateway", "unblock", {"target": found, "reason": reason})
        return f"The block on {found} was lifted."

    def _outside(self, connector: str, action: str, target: str, reason: str) -> str:
        if self.outside is None:
            raise Refused("No outside tool is connected.")
        return self.outside.perform(connector, action, target, reason)

    def _isolate(self, target: str, reason: str) -> str:
        service = self._service(target)
        self.controls.call("gateway", "isolate", {"service": service, "reason": reason})
        if service not in SERVICES:
            return f"{service} is isolated: the gateway answers 503 for it. The SOC cannot stop the application itself."
        self.controls.call(service, "isolate", {"reason": reason})
        return f"{service} is isolated: the gateway answers 503 for it, and it refuses work even from inside."

    def _reconnect(self, target: str, reason: str) -> str:
        service = self._service(target)
        if not self.last_check(service):
            raise Refused(f"{service} cannot be reconnected until verify_repair passes.")
        if service in SERVICES:
            self.controls.call(service, "reconnect", {"reason": reason})
        self.controls.call("gateway", "reconnect", {"service": service, "reason": reason})
        return f"{service} is back in service."

    def _lock_at_gateway(self, user: str, app: str, reason: str, minutes: int = APP_LOCK_MINUTES) -> str:
        if app not in self.controls.call("gateway", "status").get("apps", {}):
            raise Refused(f"{app} is not behind the gateway, so its accounts cannot be locked here.")
        self.controls.call("gateway", "app_lock", {"app": app, "user": user, "minutes": minutes, "reason": reason})
        return (f"The gateway refuses {user} at {app} for {minutes // 60} hours: new sign-ins, and the session that browser has there. Its owner "
                "must change the password in the application." if minutes else f"The gateway lets {user} sign in at {app} again.")

    def _disable(self, target: str, reason: str) -> str:
        if found := self._app_account(target):
            return self._lock_at_gateway(*found, reason)
        account = self._account(target)
        self.controls.call("portal", "lock_account", {"user": account, "reason": reason})
        ended = self.controls.call("portal", "end_sessions", {"user": account, "reason": reason})["result"]
        return f"{account} is locked; {ended.split(' of ')[0]} ended."

    def _recheck(self, target: str, reason: str) -> str:
        if found := self._app_account(target):
            raise Refused(f"The SOC cannot ask for a second sign-in step at {found[1]}, an application it does not run. Locking the account is possible.")
        account = self._account(target)
        done = self.controls.call("portal", "force_recheck", {"user": account, "reason": reason})["result"]
        return f"{done}. Whoever uses the account must sign in again and pass the second step, which a stolen password alone cannot."

    def _close(self, target: str, weakness_id: str, reason: str) -> str:
        self._service(target)
        if target != "portal":
            raise Refused("Only the Portal has weak points the SOC can close itself. For another application, use virtual_patch.")
        weakness = weakness_id.strip()
        self.controls.call("portal", "close_weakness", {"id": weakness, "reason": reason})
        closed = any(w["id"] == weakness and not w["open"] for w in self.controls.call("portal", "status")["weaknesses"])
        if closed and weakness in self.controls.call("gateway", "status").get("patches", {}):  # the real fix is in: the stand-in goes
            self.controls.call("gateway", "virtual_patch", {"weakness": weakness, "minutes": 0, "reason": f"{weakness} is closed on the Portal."})
            return f"{weakness} is closed on the Portal, which confirms it, so the gateway no longer stands in for it."
        return f"{weakness} is closed on the Portal."

    def _virtual_patch(self, target: str, weakness_id: str, reason: str) -> str:
        self._service(target)
        weakness = weakness_id.strip()
        if target not in SERVICES:
            if weakness not in APP_PATCHES:
                raise Refused(f"The gateway can cover these for an application: {', '.join(APP_PATCHES)}.")
            self.controls.call("gateway", "app_patch", {"app": target, "patch": weakness, "minutes": PATCH_MINUTES, "reason": reason})
            return f"For {target}, the gateway now {APP_PATCHES[weakness][0]}, for everyone, for up to {PATCH_MINUTES // 60} hours. The application itself is not repaired by this."
        patchable = self.controls.call("gateway", "status").get("patchable", [])
        if target != "portal" or weakness not in patchable:
            raise Refused(f"The gateway can stand in for these weak points of the Portal only: {', '.join(patchable)}.")
        self.controls.call("gateway", "virtual_patch", {"weakness": weakness, "minutes": PATCH_MINUTES, "reason": reason})
        return f"The gateway now refuses, for everyone, whatever would use {weakness}, for up to {PATCH_MINUTES // 60} hours or until the real fix is proven."

    def _decoy(self, target: str, path: str, reason: str) -> str:
        if self._service(target) != "portal":
            raise Refused("Only the Portal answers decoy paths.")
        self.controls.call("portal", "plant_decoy", {"path": path.strip(), "reason": reason})
        return f"The Portal now answers {path.strip()[:60]} as a decoy: whoever asks for it is reported at once."

    def lift_virtual_patch(self, weakness: str, reason: str) -> None:
        """Once the real fix is proven, the stand-in at the gateway goes. Lifting it changes nothing for customers, so no plan check."""
        self.controls.call("gateway", "virtual_patch", {"weakness": weakness, "minutes": 0, "reason": reason})
        self._record("soc patcher", "lift_virtual_patch", weakness, {"target": "portal", "weakness_id": weakness}, reason, "not needed", "done",
                     f"{weakness} is fixed on the Portal itself, so the gateway no longer stands in for it.")

    def _clean(self, target: str, reason: str) -> Any:
        if target != "portal":
            raise Refused("Only the Portal's served files can be rebuilt.")
        found = self.controls.call("portal", "rebuild", {"reason": reason})["result"]
        return {"quarantined": found["added"], "restored": found["changed"] + found["missing"],
                "note": "Extra files were moved to quarantine and kept as evidence."}

    def _remove(self, target: str, item: str, reason: str) -> str:
        if target != "portal":
            raise Refused("Files can be quarantined only on the Portal.")
        path = item.strip().replace("\\", "/")
        moved = self.controls.call("portal", "quarantine", {"path": path, "reason": reason})["result"]
        return f"{moved} was moved to quarantine and kept as evidence."

    def _reset(self, target: str, reason: str) -> str:
        if target in (SERVICE_ACCOUNT, "records"):
            # The new password goes straight from the Records API to the Portal. It is never stored, logged or returned.
            credential = self.controls.call("records", "rotate_credential", {"reason": reason})["credential"]
            self.controls.call("portal", "set_service_credential", {"credential": credential, "reason": reason})
            return "The Records/Payments API has a new service password, and the Portal uses it. The old one no longer works."
        if found := self._app_account(target):
            raise Refused(f"The SOC cannot change a password inside {found[1]}, an application it does not run. Lock the account, and ask its owner.")
        account = self._account(target)
        self.controls.call("portal", "reset_password", {"user": account, "reason": reason})
        self.controls.call("portal", "unlock_account", {"user": account, "reason": reason})
        return f"{account} has a new random password, its sessions are ended and it is unlocked. The owner sets a new password through the help desk."

    def _verify(self, target: str) -> dict[str, Any]:
        """A real check of the system, and of the events since its last repair. The result is recorded."""
        since = self._last_repair(target)
        if target == "portal":
            status = self.controls.call("portal", "status")
            site = status["site"]
            scripts = sorted(p for p in status["uploads"] if Path(p).suffix.lower() in SCRIPT_SUFFIXES)
            problems = [*(f"site/{p} is not in the approved copy" for p in site["added"]),
                        *(f"site/{p} differs from the approved copy" for p in site["changed"]),
                        *(f"site/{p} is missing" for p in site["missing"]),
                        *(f"uploads/{p} is a script and still served for download" for p in scripts)]
            if since:
                problems += [f"{e['data'].get('area')}/{e['data'].get('file')} was {e['kind'].split('_')[1]} again since the repair"
                             for e in self._events_since(since, "host_sensor", ("file_created", "file_changed"))
                             if e["data"].get("area") == "site" and not e["data"].get("approved")]
            opened = [w["id"] for w in status["weaknesses"] if w["open"]]
            detail = {"passed": not problems, "problems": problems, "still_open_weaknesses": opened}
        elif target in (SERVICE_ACCOUNT, "records"):
            portal, records = self.controls.call("portal", "status"), self.controls.call("records", "status")
            problems = [] if since else ["The service password has not been changed since the attack."]
            if portal["service_credential"] != records["service_credential"]:
                problems.append("The Portal and the Records API do not hold the same service password.")
            if since:
                problems += [f"A client used a service password from {e['client_address']} after the change"
                             for e in self._events_since(since, "records", ("records_read",)) if e["data"].get("via") == "gateway"][:3]
            detail = {"passed": not problems, "problems": problems}
        elif self._is_app(target):
            detail = self.apps.check(target)
        else:
            account = self._account(target)
            problems = [] if since else [f"{account}'s password has not been reset since the attack."]
            if since:
                attackers = self._attacker_addresses()
                problems += [f"{account} signed in from {e['client_address']}, an address from an attack, after the reset"
                             for e in self._events_since(since, "portal", ("login_success", "login_password_ok"))
                             if e["username"] == account and e["client_address"] in attackers][:3]
            detail = {"passed": not problems, "problems": problems}
        with self.store.lock, self.store.db:
            before = json.loads(self._state(f"check:{target}") or "{}")
            failed = 0 if detail["passed"] else before.get("failed_in_a_row", 0) + 1
            self._set_state(f"check:{target}", json.dumps({"passed": detail["passed"], "time": stamp(), "failed_in_a_row": failed}))
        return detail

    # --- What the record says ---

    def _last_repair(self, target: str) -> str | None:
        system = {"portal": ("clean_host", "remove_persistence"), SERVICE_ACCOUNT: ("reset_credentials",),
                  "records": ("reset_credentials",)}.get(target, ("reset_credentials",))
        targets = (SERVICE_ACCOUNT, "records") if target in (SERVICE_ACCOUNT, "records") else (target,)
        with self.store.lock:
            row = self.store.db.execute(f"""SELECT MAX(time) FROM actions WHERE outcome = 'done' AND action IN ({','.join('?' * len(system))})
                                           AND target IN ({','.join('?' * len(targets))})""", (*system, *targets)).fetchone()
        return row[0]

    def _events_since(self, since: str, component: str, kinds: tuple[str, ...]) -> list[dict[str, Any]]:
        with self.store.lock:
            rows = [dict(r) for r in self.store.db.execute(
                f"SELECT * FROM events WHERE component = ? AND kind IN ({','.join('?' * len(kinds))}) AND time > ? ORDER BY id DESC LIMIT 500",
                (component, *kinds, since))]
        for r in rows:
            r["data"] = json.loads(r["data"])
        return rows

    def _attacker_addresses(self) -> set[str]:
        if not self.detector:
            return set()
        return self.detector.senders()

    def check_result(self, target: str) -> bool | None:
        """Whether the last repair check of a system passed. None: no check has ever run, which is not the same as a failed one."""
        with self.store.lock:
            raw = self._state(f"check:{target}")
        return bool(json.loads(raw)["passed"]) if raw else None

    def last_check(self, target: str) -> bool:
        return bool(self.check_result(target))

    def failed_checks(self, target: str) -> int:
        """Failed repair checks in a row, since the last one that passed."""
        with self.store.lock:
            raw = self._state(f"check:{target}")
        return json.loads(raw).get("failed_in_a_row", 0) if raw else 0

    # --- The playbook ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=15)

    def _loop(self) -> None:
        while not self.stopped.is_set():
            if self.detector:
                self.detector.raised.clear()
            try:
                self.react()
            except Exception:  # noqa: BLE001  the playbook must keep running; the next round tries again from the same alert
                self.errors += 1
            if time.time() - self.expired_at >= EXPIRE_EVERY:
                self.expired_at = time.time()
                try:
                    self.expire_requests()
                except Exception:  # noqa: BLE001
                    self.errors += 1
            if time.time() - self.shield_told >= SHIELD_EVERY:
                self.shield_told = time.time()
                try:
                    self.tell_shield()
                except Exception:  # noqa: BLE001  the gateway may be away: it is told again in SHIELD_EVERY seconds
                    pass
            if self.detector:
                self.detector.raised.wait(self.every)  # wakes as soon as detection stores an alert
            else:
                self.stopped.wait(self.every)

    def react(self) -> int:
        """Contain what new alerts show, as the playbook and the plan allow. Returns how many alerts were read."""
        if not self.detector:
            return 0
        with self.store.lock:
            last = int(self._state("last_alert") or 0)
        alerts = self.detector.alerts(after=last, size=200, oldest_first=True)
        for a in alerts:
            if a.get("status") == "shadow":  # a rule still proving itself: judged by the Verifier, acted on by nobody
                with self.store.lock, self.store.db:
                    self._set_state("last_alert", str(a["number"]))
                continue
            verdict = self.verifier.judge(a) if self.verifier is not None else None
            if verdict and verdict["verdict"] != "real":
                # Not clear enough to act on. The Verifier keeps judging it and releases it the moment it is real.
                self.verifier.hold(a["id"])
                why = "; ".join(r["text"] for r in verdict["reasons"][1:4]) or verdict["reasons"][0]["text"]
                self._record("soc verifier", "hold_response", a["id"], {}, f"{a['rule']} {a['name']}", "not needed", "held",
                             f"Rated {verdict['verdict'].replace('_', ' ')} ({verdict['confidence']} of 100), so nothing was blocked. {why}"[:1000],
                             a["campaign"], a["id"])
            else:
                self._respond(a)
            with self.store.lock, self.store.db:
                self._set_state("last_alert", str(a["number"]))
        return len(alerts)

    def respond_now(self, alert: dict[str, Any], why: str) -> None:
        """Run the playbook for an alert that was held and is now rated real."""
        self._record("soc verifier", "release_response", alert["id"], {}, why, "not needed", "done", "The playbook runs for this alert now.",
                     alert.get("campaign"), alert["id"])
        try:
            self._respond(alert)
        except Exception:  # noqa: BLE001  recorded as an error; the alert stays visible on the Signals page
            self.errors += 1

    def _respond(self, a: dict[str, Any]) -> None:
        blocked, locked = None, None
        reason = f"{a['id']} {a['rule']} {a['name']} ({a['severity']})"
        for subject in a["subjects"]:
            kind, _, value = subject.partition(":")
            if kind == "address" and self.plan.playbook.get("block_attacker"):
                if blocked is None:
                    blocked = set(self.controls.call("gateway", "status")["blocks"])
                if f"address:{value}" not in blocked and self._slow_instead(value, a, reason):
                    continue  # a real attack below the blocking severity: slowed now, as the plan allows; a block still needs a person
                if f"address:{value}" not in blocked:
                    done = self.request("block_indicator", {"target": value, "reason": reason}, "soc playbook", a["severity"], a["campaign"], a["id"])
                    if done["outcome"] == "done":
                        blocked.add(f"address:{value}")
            elif kind == "user" and self.plan.playbook.get("lock_taken_over_account"):
                if locked is None:
                    locked = {*self.controls.call("portal", "status")["locked"], *self._app_locks()}
                if a["rule"] == "DET-127" and value not in (self.controls.call("portal", "status").get("accounts") or {}):
                    continue  # an account of the company's computers, not of the Portal: connect.py asks for it in the tool that can suspend it
                if value not in locked and not self._reset_after(a["campaign"], value, a.get("last_time") or ""):
                    done = self.request("disable_account", {"target": value, "reason": reason}, "soc playbook", a["severity"], a["campaign"], a["id"])
                    if done["outcome"] == "done":
                        locked.add(value)
        if self.plan.playbook.get("defend_by_attack_type"):
            try:
                self._defend(a)
            except ControlError:  # a service did not answer: the record shows what ran; the next alerts carry on
                self.errors += 1
        if self.plan.playbook.get("plant_decoys"):
            try:
                self._plant(a, reason)
            except ControlError:
                self.errors += 1

    def _app_locks(self) -> list[str]:
        return [f"{u}@{i}" for i, app in self.controls.call("gateway", "status").get("apps", {}).items() for u in app["locked"]]

    def _plant(self, a: dict[str, Any], reason: str) -> None:
        """Paths a real attacker asked for that the Portal does not have become decoys, at most PLANT_PER_CAMPAIGN of them: the same
        wordlist from another address of the operation is then recognized at its first request. Never a path anyone else asked for."""
        senders = [s.split(":", 1)[1] for s in a["subjects"] if s.startswith("address:")]
        if not senders or not a.get("campaign") or self._why_ask("plant_decoy", "portal", a["severity"]):
            return  # a decoy is worth having, not worth a person's time: planted only where the plan allows it
        with self.store.lock:
            done = self.store.db.execute("SELECT COUNT(*) FROM actions WHERE action = 'plant_decoy' AND campaign = ? AND outcome IN ('done', 'waiting')",
                                         (a["campaign"],)).fetchone()[0]
            asked = self.store.db.execute("SELECT COUNT(*) FROM requests WHERE action = 'plant_decoy' AND campaign = ? AND status = 'waiting'",
                                          (a["campaign"],)).fetchone()[0]
            if done + asked >= PLANT_PER_CAMPAIGN:
                return
            marks = ",".join("?" * len(senders))
            paths = [r[0] for r in self.store.db.execute(
                f"""SELECT path FROM events WHERE component = 'gateway' AND kind = 'request' AND status = 404 AND client_address IN ({marks})
                    AND data NOT LIKE '%"app": %'
                    GROUP BY path ORDER BY COUNT(*) DESC LIMIT 10""", senders)]
            paths = [p for p in paths if p and DECOY_PATH.fullmatch(p) and ".." not in p and not self.store.db.execute(
                f"SELECT 1 FROM events WHERE path = ? AND client_address NOT IN ({marks}) LIMIT 1", (p, *senders)).fetchone()]
        planted = set(self.controls.call("portal", "status").get("planted_decoys", []))
        for path in [p for p in paths if p not in planted][:PLANT_PER_CAMPAIGN - done - asked]:
            self.request("plant_decoy", {"target": "portal", "path": path, "reason": reason}, "soc playbook", a["severity"], a["campaign"], a["id"])

    def _slow_instead(self, address: str, a: dict[str, Any], reason: str) -> bool:
        """When the plan allows a speed limit but not a block at this severity, limit the sender's speed instead of waiting for a person.
        True if that is what happened (or had happened already in this campaign)."""
        severity = a.get("severity")
        if not self.approval() or not self.plan.outside("block_indicator", address, severity) or self.plan.outside("block_behavior", address, severity):
            return False
        if self.plan.never("block_indicator", address):
            return False  # the plan names this address as one a person decides about: it is asked, not slowed in its place
        if self.verifier is not None and self.verifier.established(address):
            return False  # an established customer is a person's decision, slowed or blocked
        if self._done_in(a.get("campaign"), "block_behavior", address):
            return True
        done = self.request("block_behavior", {"target": address, "behavior": "a real attack below the blocking severity", "reason": reason},
                            "soc playbook", severity, a.get("campaign"), a.get("id"))
        return done["outcome"] == "done"

    # --- Limits on the SOC itself ---

    def kill_switch(self) -> dict[str, Any] | None:
        with self.store.lock:
            raw = self._state("kill_switch")
        value = json.loads(raw) if raw else None
        return value if value and value.get("on") else None

    def set_kill_switch(self, on: bool, reason: str = "") -> dict[str, Any]:
        """A person stops, or allows again, every automatic change. While it is on, the SOC still detects, judges and asks."""
        value = {"on": on, "time": stamp(), "reason": reason[:200]}
        with self.store.lock, self.store.db:
            self._set_state("kill_switch", json.dumps(value))
        self._record("person", "kill_switch_on" if on else "kill_switch_off", "automatic response", {}, reason[:200], "person", "done",
                     "Every action that changes a system now waits for a person." if on else "The approved plan decides again.")
        if on and (self.shield() or {}).get("mode") == "stop":
            try:  # the gateway must not refuse anything by itself either; a person turns it on again
                self.set_shield("watch", by="stop switch")
            except Refused as e:
                self._record("stop switch", "shield_watch", "gateway", {}, reason[:200], "person", "failed", str(e))
        if on and (self.gate() or {}).get("mode") == "stop":
            try:
                self.set_gate("watch", by="stop switch")
            except Refused as e:
                self._record("stop switch", "gate_watch", "gateway", {}, reason[:200], "person", "failed", str(e))
        if not on:
            self.release_waiting()
        return value

    # --- Stopping at the gateway ---

    def shield(self) -> dict[str, Any] | None:
        """What a person last chose for the gateway's shield: the mode and when."""
        with self.store.lock:
            raw = self._state("shield")
        return json.loads(raw) if raw else None

    def set_shield(self, mode: str, by: str = "person") -> dict[str, Any]:
        """A person turns stopping at the gateway on or off. With it on, the gateway refuses what it recognizes as an attack and
        holds the sender, by itself and at the first request, inside the limits written in infra/shield.py."""
        if mode not in SHIELD_MODES:
            raise Refused("Say mode: watch or stop.")
        if mode == "stop" and self.kill_switch():
            raise Refused("The stop switch is on, so nothing may act by itself. Allow automatic response first.")
        try:
            self.controls.call("gateway", "shield", {"mode": mode, "trusted": self.established()})
        except ControlError as e:
            raise Refused(str(e)) from None
        value = {"mode": mode, "time": stamp()}
        with self.store.lock, self.store.db:
            self._set_state("shield", json.dumps(value))
        self._record(by, f"shield_{mode}", "gateway", {}, "", "person", "done",
                     "The gateway now refuses a request it recognizes as an attack, and everything from its sender for a while, without asking."
                     if mode == "stop" else "The gateway lets these requests through again and only reports them.")
        return value

    def gate(self) -> dict[str, Any] | None:
        """What a person last chose for the model at the gateway (infra/mlgate.py): the mode and when."""
        with self.store.lock:
            raw = self._state("gate")
        return json.loads(raw) if raw else None

    def set_gate(self, mode: str, by: str = "person") -> dict[str, Any]:
        """A person lets the model refuse a request it is nearly certain about, or has it only report. It never holds a sender."""
        if mode not in SHIELD_MODES:
            raise Refused("Say mode: watch or stop.")
        if mode == "stop" and self.kill_switch():
            raise Refused("The stop switch is on, so nothing may act by itself. Allow automatic response first.")
        try:
            self.controls.call("gateway", "gate", {"mode": mode})
        except ControlError as e:
            raise Refused(str(e)) from None
        value = {"mode": mode, "time": stamp()}
        with self.store.lock, self.store.db:
            self._set_state("gate", json.dumps(value))
        self._record(by, f"gate_{mode}", "gateway", {}, "", "person", "done",
                     "The model now refuses a request it is nearly certain is an attack, before any application or the SOC spends work on it."
                     if mode == "stop" else "The model lets every request through again and only reports what it predicts.")
        return value

    def tell_shield(self) -> None:
        """Tell the gateway again what a person chose and who the established customers are now. A gateway that was restarted
        or put back catches up this way, and one whose mode nobody here chose goes back to watching."""
        chosen = self.shield()
        mode = chosen["mode"] if chosen and not self.kill_switch() else "watch"
        self.controls.call("gateway", "shield", {"mode": mode, "trusted": self.established()})
        chosen = self.gate()
        self.controls.call("gateway", "gate", {"mode": chosen["mode"] if chosen and not self.kill_switch() else "watch"})

    def established(self) -> list[str]:
        """The addresses that are established customers now. The shield never holds them: that would need a person."""
        if self.verifier is None:
            return []
        with self.store.lock:
            seen = [r[0] for r in self.store.db.execute(
                """SELECT client_address FROM events WHERE kind = 'login_success' AND client_address IS NOT NULL
                   GROUP BY client_address HAVING COUNT(*) >= 2 ORDER BY COUNT(*) DESC LIMIT 500""")]
        return [a for a in seen if self.verifier.established(a)]

    def automatic_changes(self) -> int:
        with self.store.lock:
            # every change no person said yes to counts: the plan's, autonomous mode's and the go-ahead's
            return self.store.db.execute("SELECT COUNT(*) FROM actions WHERE (approved_by = 'plan' OR approved_by LIKE 'autonomous mode%' "
                                         "OR approved_by LIKE 'no answer in %') AND outcome = 'done' AND time > ? "
                                         "AND action != 'verify_repair'", (stamp(time.time() - WINDOW),)).fetchone()[0]

    def undo(self, number: int) -> dict[str, Any]:
        """A person takes back one action the SOC took. Recorded like every other action."""
        with self.store.lock:
            row = self.store.db.execute("SELECT * FROM actions WHERE number = ?", (number,)).fetchone()
        if not row or row["outcome"] != "done" or row["action"] not in UNDO:
            raise Refused("This action cannot be taken back here.")
        action, target, reason = row["action"], row["target"], f"A person took back action {number} ({row['action']})."
        started = time.perf_counter()
        with nullcontext() if action == OUTSIDE["name"] else self.busy:
            try:
                if action == "block_indicator":
                    result = self._unblock(target, reason)
                elif action == OUTSIDE["name"]:
                    if self.outside is None:
                        raise Refused("No outside tool is connected.")
                    args = json.loads(row["args"])
                    result = self.outside.take_back(args["connector"], args["action"], target)
                elif action == "block_behavior":
                    self.controls.call("gateway", "limit", {"target": indicator(target), "per_minute": 0, "reason": reason})
                    result = f"The speed limit on {indicator(target)} was removed."
                elif action == "disable_account" and (found := self._app_account(target)):
                    result = self._lock_at_gateway(*found, reason, minutes=0)
                elif action == "disable_account":
                    self.controls.call("portal", "unlock_account", {"user": self._account(target), "reason": reason})
                    result = f"{target} is unlocked. Its password is unchanged."
                elif action == "force_recheck":
                    result = self.controls.call("portal", "clear_recheck", {"user": self._account(target), "reason": reason})["result"]
                elif action == "virtual_patch":
                    weakness = json.loads(row["args"]).get("weakness_id", "")
                    if target in SERVICES:
                        self.controls.call("gateway", "virtual_patch", {"weakness": weakness, "minutes": 0, "reason": reason})
                    else:
                        self.controls.call("gateway", "app_patch", {"app": target, "patch": weakness, "minutes": 0, "reason": reason})
                    result = f"The virtual patch for {weakness} was lifted."
                else:
                    result = self._reconnect(target, reason)
                outcome = "done"
            except Refused as e:
                result, outcome = str(e), "refused"
            except ControlError as e:
                result, outcome = str(e), "failed"
        self._record("person", "undo", target, {"number": str(number), "undone": action}, reason, "person", outcome, result, row["campaign"],
                     row["alert"], None, round(1000 * (time.perf_counter() - started)))
        return {"outcome": outcome, "result": result}

    def _defend(self, alert: dict[str, Any]) -> Defense:
        """The defense for the alert's attack type: each step checked against the plan, then the real repair checks. A failed check
        brings one more repair and check; after MAX_FAILED_CHECKS failures in a row, _why_ask sends the repair to a person."""
        if self.apps is not None and (events := self.detector.evidence(alert.get("evidence") or []) if self.detector else []):
            if any(e["data"].get("app") for e in events):
                self.apps.defend(alert, DEFENDER)
            if all(e["data"].get("app") for e in events):
                return Defense(attack_type(alert))  # nothing of it touched the Portal, so nothing is repaired there
            if all(e["component"] == "connector" for e in events):
                return Defense(None)  # it happened on another computer: the Portal has nothing to repair for it
        portal = self.controls.call("portal", "status")
        patched = set(self.controls.call("gateway", "status").get("patches", {})) if self.plan.playbook.get("virtual_patch_first") else None
        defense = plan_for(alert, portal, patched)
        campaign, severity, ident = alert.get("campaign"), alert.get("severity"), alert.get("id")
        waiting: set[str] = set()  # the systems with a step still waiting for a person
        for step in defense.steps:
            if step.action == "reset_credentials" and self._done_in(campaign, step.action, step.args["target"]):
                continue  # once per campaign: a second new password would only interrupt the owner again
            outcome = self.request(step.action, step.args, DEFENDER, severity, campaign, ident)["outcome"]
            if outcome == "waiting":
                waiting.add(self._system(step.action, step.args.get("target", "")))
        # Each system is proven as soon as its own repairs ran. A step waiting for a person on another system no longer stops the proof;
        # the waiting system is proven when the person lets its step run (decide).
        for target in defense.prove:
            if target in waiting:
                continue
            if self._done_in(campaign, "reset_credentials", target) or target == "portal":
                self._prove(target, campaign, ident, severity, f"{defense.type.title}: {ident}" if defense.type else str(ident))
        return defense

    def _prove(self, target: str, campaign: str | None, alert: str | None, severity: str | None, reason: str) -> bool:
        for _ in range(2):  # check; if it fails, repair once more and check again
            result = self.request("verify_repair", {"target": target}, DEFENDER, severity, campaign, alert).get("result")
            if isinstance(result, dict) and result.get("passed"):
                return True
            if not isinstance(result, dict):  # refused or failed: nothing to repair against
                return False
            again = repair_again(target, self.controls.call("portal", "status"), f"repair check failed: {reason}")
            if any(self.request(s.action, s.args, DEFENDER, severity, campaign, alert)["outcome"] != "done" for s in again):
                return False  # waits for a person, or failed: the record shows which
        return False

    def _reset_after(self, campaign: str | None, account: str, when: str) -> bool:
        """Whether the account got a new password, in this campaign, after the alert's last event: then the alert is older than the
        repair, and locking the account again would only lock out its owner."""
        with self.store.lock:
            row = self.store.db.execute("SELECT MAX(time) FROM actions WHERE campaign IS ? AND action = 'reset_credentials' AND target = ? "
                                        "AND outcome = 'done'", (campaign, account)).fetchone()
        return bool(row[0]) and seconds(row[0]) > seconds(when) if when else bool(row[0])

    def _done_in(self, campaign: str | None, action: str, target: str) -> bool:
        with self.store.lock:
            return self.store.db.execute("SELECT 1 FROM actions WHERE campaign IS ? AND action = ? AND target = ? AND outcome = 'done' LIMIT 1",
                                         (campaign, action, target)).fetchone() is not None

    def attack_types(self, size: int = 20) -> list[dict[str, Any]]:
        """Each recent campaign's attack types, worked out from its alerts in code, with the defense for each."""
        if not self.detector:
            return []
        out = []
        for c in self.detector.campaigns()[:size]:
            seen: dict[str, Any] = {}
            for a in self.detector.alerts(campaign=c["id"], size=500, oldest_first=True):
                if (t := attack_type(a)) and t.id not in seen:
                    seen[t.id] = {"id": t.id, "title": t.title, "defense": t.defense, "first_alert": a["id"]}
            out.append({"campaign": c["id"], "status": c["status"], "types": list(seen.values())})
        return out

    # --- Reading ---

    def unresolved(self) -> list[str]:
        """What is still contained or unproven, from the systems themselves."""
        gateway, portal = self.controls.call("gateway", "status"), self.controls.call("portal", "status")
        records = self.controls.call("records", "status")
        return [*(f"{s} is isolated" for s in sorted(set(gateway["isolated"]) | ({"portal"} if portal["isolated"] else set())
                                                    | ({"records"} if records["isolated"] else set()))),
                *(f"{a} is locked" for a in [*portal["locked"], *self._app_locks()])]

    def overview(self) -> dict[str, Any]:
        with self.store.lock:
            actions = [dict(r) for r in self.store.db.execute("SELECT * FROM actions ORDER BY number DESC LIMIT 200")]
            waiting = [dict(r) for r in self.store.db.execute("SELECT * FROM requests WHERE status = 'waiting' ORDER BY number")]
            decided = [dict(r) for r in self.store.db.execute("SELECT * FROM requests WHERE status != 'waiting' ORDER BY number DESC LIMIT 50")]
        for r in [*actions, *waiting, *decided]:
            r["args"] = json.loads(r["args"])
        state: dict[str, Any] = {}
        shield = None
        try:
            gateway, portal = self.controls.call("gateway", "status"), self.controls.call("portal", "status")
            records = self.controls.call("records", "status")
            if "shield" in gateway:  # read from the gateway itself; `since` is the SOC's record of the person's yes
                shield = {**gateway["shield"], "since": (self.shield() or {}).get("time", ""),
                          "held": sorted(t for t, b in gateway["blocks"].items() if b.get("by") == "shield")}
            state = {"blocks": gateway["blocks"], "limits": gateway["limits"], "isolated": sorted(set(gateway["isolated"])
                     | ({"portal"} if portal["isolated"] else set()) | ({"records"} if records["isolated"] else set())),
                     "locked": [*portal["locked"], *(f"{u}@{i}" for i, a in gateway.get("apps", {}).items() for u in a["locked"])],
                     "gate": {**gateway.get("gate", {}), "since": (self.gate() or {}).get("time", "")}, "weaknesses": portal["weaknesses"], "site": portal["site"],
                     "uploads": sorted(portal["uploads"]), "service_password_matches": portal["service_credential"] == records["service_credential"]}
        except ControlError as e:
            state = {"error": str(e)}
        checks = {t: {"passed": self.check_result(t), "failed_in_a_row": self.failed_checks(t)} for t in ("portal", SERVICE_ACCOUNT)}
        undone = {r["args"].get("number") for r in actions if r["action"] == "undo" and r["outcome"] == "done"}
        for r in actions:
            r["can_undo"] = UNDO.get(r["action"]) if r["outcome"] == "done" and str(r["number"]) not in undone else None
            if r["action"] == OUTSIDE["name"] and (self.outside is None or not self.outside.can_take_back(r["args"].get("connector", ""), r["args"].get("action", ""))):
                r["can_undo"] = None
        return {"plan": {"text": self.plan.text, "sha256": self.plan.sha256, "approval": self.approval()}, "waiting": waiting,
                "shield": shield,
                "kill_switch": self.kill_switch(), "limits": {"automatic_changes": self.automatic_changes(), "max": MAX_AUTOMATIC,
                                                              "window_minutes": WINDOW // 60},
                "decided": decided, "actions": actions, "state": state, "checks": checks, "errors": self.errors,
                "attack_types": self.attack_types(),
                "running": bool(self.thread and self.thread.is_alive()),
                "tools": {n: {"params": list(CATALOG[n].params) if n in CATALOG else list(UNBLOCK["params"]),
                              "description": CATALOG[n].description if n in CATALOG else "Lift a block at the gateway. Always needs a person."}
                          for n in self.tools if n != OUTSIDE["name"]}}
