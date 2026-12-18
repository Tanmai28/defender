"""Behavior analytics for users and clients (UEBA), and the force check with the application's owner.

From the stored events, the SOC learns what is normal for every Portal account and every client address: where an
account signs in from, how fast a client sends, what it does. It then scores what is unusual: an account signing in
from a new address, one address signing in to several accounts, an account in two places at once, guessing at the
second sign-in step, a first upload, a client far faster than customers are, a sign-in at an hour the account never
keeps (once a full day of its sign-ins is known).

It also learns what kinds of request the customers send. A client that has never signed in and does several things no
customer does (requests of a kind no customer has sent, which fail or carry extra fields; failed sign-ins to different
accounts) becomes an alert, DET-101, even when no detection rule names what it is doing. This needs no knowledge of the
attack, only of the customers.

Each unusual thing adds points to the risk of the account or address. The risk fades slowly (it halves every two
hours), so an attacker who goes slowly still adds up. When an account looks taken over, the SOC does the force check:

1. It makes the account prove itself again (sessions ended, second sign-in step required from it), under the plan.
2. It asks the application's owner whether the activity was expected. Yes teaches the SOC and clears the alert as a
   false alarm. No confirms the attack: the account is locked and reset, the address blocked, under the plan.

Everything is worked out in code from real events. Values from events are data, never instructions.
"""

import json
import statistics
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

from soc_factory.tools import Refused

from . import state
from .state import seconds
from .telemetry import Store
from .verify import HEADLESS_AGENT, TOOL_AGENT

HALF_LIFE = 2 * 3600      # seconds in which a risk halves
ASK_FROM = 35             # points of one unusual thing on an account from which the owner is asked
ASK_TOTAL = 60            # risk of an account at which several small findings together start the force check too
OWNER_KNOWS = ("DET-003", "DET-004", "DET-104", "DET-114", "DET-123")  # about a bare address: what a partner, a test or a monitor can do
ASK_ADDRESSES = 3         # questions about bare addresses waiting at once, at most: asking a person is the exception
PROVEN_EVERY = 30         # seconds between looking for accounts that proved themselves after a forced re-check
PROVEN_WITHIN = 24 * 3600
BROWSER_RISK = 60         # risk of an address from which its browser's next address starts under suspicion too
ANSWER_WITHIN = 30 * 60   # seconds; after that a check counts as not answered
HOURS_AFTER = 24 * 3600   # seconds of an account's history before its hours are judged: every hour of the day has had its turn
HOURS_SIGN_INS = 20       # sign-ins before its hours are judged
HOURS_SHARE = 0.02        # an hour is unusual when it and the hours beside it hold less than this share of the sign-ins
HOURS_AGAIN = 6 * 3600    # seconds before the same account is told about again for an unusual hour
UNLIKE_AT = 3             # things no customer does, from a client that never signed in, before they are an alert
UNLIKE_WINDOW = 2 * 3600  # seconds they count for: long, so that an attacker who spaces them out still adds up
UNLIKE_KNOWN = 3          # customers that must be known before anything is called unlike them
SHAPE_CUSTOMERS = 2       # customers who must have sent a kind of request before it counts as what customers do
PACED_AT = 12             # requests whose spacing is judged together; a person never keeps a beat this steady for this long
PACED_SPREAD = 0.15       # spacing varies less than this share of its mean: a timer, not a person reading pages
PACED_GAP = 1.0           # seconds between requests at least: faster than this, the speed rules and the flood count already speak
SPRAY_ACCOUNTS = 3        # different accounts failed from one address that never signed in, within SPRAY_WINDOW
SPRAY_WINDOW = 3600       # seconds: long, so a spray that waits between accounts still adds up
GUESSES = 3               # failures on an account from a new address before signing in that make the client a suspicious stranger
VOLUME_CAP = 120          # requests a minute above which a client is always far faster than customers, however busy they become
SPREAD_ADDRESSES = 4      # different addresses failing on one account within SPREAD_WINDOW: a distributed spray
SPREAD_WINDOW = 1800
RETRY_AT = 5              # times the same request was refused, with the same or a doubling wait between them
RETRY_SPREAD = 0.12       # how far the waits may be from that schedule, as a share
RETRY_GAP = 0.5           # seconds between tries at least: faster is a flood, which other rules count
RETRY_LONGEST = 900       # seconds between tries at most
REFUSED = (401, 403, 429, 503)
STOP_BUSY = 20            # requests in the minute before the refusal: without that, going away means nothing
STOP_AFTER = 30           # seconds of silence after the refusal
STOP_GRACE = 2            # seconds in which requests already on their way may still arrive
RELAY_LATE = 60           # seconds between the password and the finished second step after which a code may have been relayed
WAVES_AT = 4              # bursts with steady quiet between them before they are a schedule
WAVE_BURST = 5            # requests within WAVE_QUIET of each other that make a burst
WAVE_QUIET = 30           # seconds of quiet that end a burst
WAVE_SPREAD = 0.2         # the quiet between bursts varies less than this share of its mean
SHIELD_AGAIN = 600        # seconds before the same address is raised again for the shield's reports
# The finding that raises each of these alerts. Its points are already what the alert is about.
OWN_FINDING = {"DET-101": "unlike_customers", "DET-104": "paced", "DET-105": "slow_spray", "DET-108": "stranger", "DET-109": "shield",
               "DET-111": "spread_spray", "DET-112": "waves", "DET-113": "relay", "DET-114": "headless", "DET-123": "retries", "DET-124": "stopped",
               "DET-128": "predicted"}
ALERT_POINTS = {"low": 5, "medium": 12, "high": 25, "critical": 40}
TITLES = {
    "new_address": "Sign-in from a new address", "many_accounts": "One address, several accounts", "two_places": "One account in two places",
    "tool_agent": "Signed in with a program, not a browser", "guessed": "Sign-in after failures from a new address",
    "rare_action": "First time this account does this", "volume": "Far faster than customers", "rare_page": "Opened a page customers never open",
    "second_step": "Guessing at the second sign-in step", "alert": "A detection rule fired",
    "odd_hour": "Sign-in at an hour this account never keeps", "unlike_customers": "Behaves like no customer",
    "paced": "Sends on a timer, like a program", "slow_spray": "Failed sign-ins to several accounts, slowly",
    "predicted": "The model predicted an attack",
    "stranger": "Signed in after behaving like an attacker", "shield": "The gateway's shield recognized an attack",
    "spread_spray": "One account failed from many addresses", "relay": "Second step finished elsewhere or late",
    "headless": "A headless or automated browser", "waves": "Sends in timed waves",
    "same_browser": "The browser of a risky address, at a new address", "adds_up": "Small findings that add up",
    "not_expected": "The owner said it was not expected",
    "retries": "Retries on a program's schedule", "stopped": "Stopped the moment it was refused",
}
STRANGER_TEXT = ("{key} signed in to an account from an address it never used, and before that {why}. Valid credentials in the hands of a "
                 "client that behaved like an attacker.")
SHIELD_TEXT = "The gateway's shield recognized {value} request(s) from {key} as an attack by itself: {what}."
PREDICTED_TEXT = "The model at the gateway predicted an attack in {value} request(s) from {key}: {what}, at most {sure} sure."
SPREAD_TEXT = "{key} failed to sign in from {value} different addresses within {minutes} minutes. One person signs in from one or two places."
RELAY_TEXT = "{key} gave the right password from {first} and finished the second step {how}. That is how a stolen code or sign-in is relayed."
HEADLESS_TEXT = "{key} sends with a headless or automated browser ({program}). A person uses an ordinary browser."
WAVES_TEXT = ("{key} sent in {value} bursts about {gap} seconds apart, varying by only {spread}%, and never signed in. A schedule, not a "
              "person.")
RETRY_TEXT = ("{key} sent the same refused request {value} times, {how}. That is how a program tries again; it never signed in.")
STOP_TEXT = ("{key} sent {value} requests in a minute, was refused, and sent nothing more from that moment. A program told to stay unseen "
             "does that; it never signed in.")
PACED_TEXT = ("{key} sent {value} requests spaced {gap} seconds apart, varying by only {spread}% of that. People reading pages do not keep a "
              "beat; a program on a timer does. It never signed in.")
SLOW_SPRAY_TEXT = ("{key} failed to sign in to {value} different accounts within {minutes} minutes, slowly enough to stay under the "
                   "password-spraying threshold, and never signed in to any account.")


@dataclass
class Client:
    first: str = ""
    last: str = ""
    events: int = 0
    peak: int = 0
    window: deque = field(default_factory=deque)       # times of its requests in the last minute
    paths: set = field(default_factory=set)
    statuses: Counter = field(default_factory=Counter)
    agents: Counter = field(default_factory=Counter)
    users: Counter = field(default_factory=Counter)    # accounts it signed in to, as their owner as far as the SOC can tell
    doubtful: Counter = field(default_factory=Counter) # accounts it signed in to after behaving like an attacker: it stays a stranger
    tried: Counter = field(default_factory=Counter)    # accounts it failed to sign in to
    recent: deque = field(default_factory=deque)       # (time, account) of its sign-ins in the last ten minutes
    told: float = 0
    shapes: set = field(default_factory=set)           # the kinds of request it sent before it ever signed in
    strange: dict = field(default_factory=dict)        # what it did that no customer does -> (when, the event)
    unlike: int = 0                                    # how many such things it had done when the SOC last said so
    beats: deque = field(default_factory=lambda: deque(maxlen=PACED_AT + 1))  # (time, event) of its latest requests, while never signed in
    paced_told: float = 0
    sprayed: dict = field(default_factory=dict)        # account it failed to sign in to -> (when, event), while never signed in
    spray_told: int = 0                                # how many accounts it had failed when the SOC last said so
    shielded: deque = field(default_factory=lambda: deque(maxlen=20))  # ids of the shield's reports about it
    shield_told: float = 0
    predicted: deque = field(default_factory=lambda: deque(maxlen=20))  # (event, how sure) of what the model predicted about it
    predicted_told: float = 0
    headless_told: bool = False
    burst: list = field(default_factory=lambda: [0.0, 0.0, 0])  # the burst of requests under way: start, last, count
    waves: deque = field(default_factory=lambda: deque(maxlen=WAVES_AT + 1))  # (start, event) of its earlier bursts
    waves_told: float = 0
    ids: set = field(default_factory=set)              # the gateway's client ids it used (a few are enough)
    refused: dict = field(default_factory=dict)        # request -> times (and events) it was refused, while never signed in
    retry_told: float = 0
    cut: dict | None = None                            # the refusal after which it has sent nothing more, and how busy it was before
    last_refusal: float = 0
    at: float = 0                                      # when it was last seen

    def suspicious(self, name: str) -> str:
        """What this client did before signing in to `name` that the account's owner would not: empty when nothing."""
        others = [a for a in self.tried if a != name]
        if others:
            return f"it had failed to sign in to {len(others)} other account(s)"
        if self.shielded:
            return f"the gateway's shield had recognized {len(self.shielded)} attack request(s) from it"
        if self.paced_told:
            return "it had sent on a timer, like a program"
        if self.unlike:  # only once the SOC has said so (DET-101): a newcomer's missing icon or one mistyped password is no reason
            return f"it had done {self.unlike} thing(s) no customer does"
        if self.tried.get(name, 0) >= GUESSES:
            return f"it had failed {self.tried[name]} times on this account first"
        return ""


def shape(e: dict[str, Any]) -> str:
    """The kind of request: its method, its path and the names of its query fields, without their values."""
    names = sorted({k for k, _ in parse_qsl(str(e["data"].get("query", "")), keep_blank_values=True)})
    return f"{str(e['data'].get('method', ''))[:8]} {(e['path'] or '')[:120]}" + ("?" + "&".join(names)[:80] if names else "")


@dataclass
class User:
    first: str = ""
    last: str = ""
    role: str = ""
    sign_ins: int = 0
    failures: int = 0
    addresses: Counter = field(default_factory=Counter)   # its own places: only sign-ins from clients that gave no reason for doubt
    doubtful: Counter = field(default_factory=Counter)    # sign-ins from clients that behaved like attackers first: never learned as its own
    actions: Counter = field(default_factory=Counter)
    hours: Counter = field(default_factory=Counter)     # sign-ins by hour of the day, UTC
    began: float = 0                                    # when it first signed in
    told_hour: float = 0
    told_places: dict = field(default_factory=dict)     # address -> when it was last reported as a second place
    recent: deque = field(default_factory=deque)        # (time, address) of its sign-ins in the last ten minutes
    failed: deque = field(default_factory=deque)        # (time, address) of failed sign-ins in the last ten minutes
    second_step: deque = field(default_factory=deque)   # times of wrong second-step codes in the last ten minutes


def usual_hours(hours: Counter) -> str:
    """The hours of the day that hold nearly all of an account's sign-ins, as ranges: '09-17' or '21-05'."""
    total = sum(hours.values())
    kept = [h for h in range(24) if hours[h] >= max(1, HOURS_SHARE * total)]
    if not kept or len(kept) == 24:
        return "all hours" if kept else "no hours yet"
    start = next(h for h in kept if (h - 1) % 24 not in kept)  # begin after a gap, so a night shift reads 21-05
    order = [(start + i) % 24 for i in range(24) if (start + i) % 24 in kept]
    runs = [[order[0], order[0]]]
    for h in order[1:]:
        if h == (runs[-1][1] + 1) % 24:
            runs[-1][1] = h
        else:
            runs.append([h, h])
    return ", ".join(f"{a:02d}-{(b + 1) % 24:02d}" for a, b in runs)


class Behavior:
    def __init__(self, store: Store, detector: Any = None, responder: Any = None, verifier: Any = None, every: float = 2.0):
        self.store, self.detector, self.responder, self.verifier, self.every = store, detector, responder, verifier, every
        self.stopped, self.thread, self.errors, self.ready = threading.Event(), None, 0, False
        self.lock = threading.RLock()
        self.clients: dict[str, Client] = {}
        self.users: dict[str, User] = {}
        self.risks: dict[str, tuple[float, float]] = {}  # name -> (points, when)
        self.shapes: dict[str, set[str]] = {}            # a kind of request -> the customers' addresses that sent it (a few are enough)
        self.todo: list[tuple[str, str, str, str]] = []  # force checks to start once the profiles are free again
        self.password_ok: dict[str, tuple[float, str, int]] = {}  # account -> (when, address, event) of its latest right password
        self.failed_on: dict[str, deque] = {}            # account -> (when, address, event) of failed sign-ins in SPREAD_WINDOW
        self.spread_told: dict[str, float] = {}
        self.browsers: dict[str, set[str]] = {}          # client id -> the addresses it was seen at
        self.proven_at = 0.0
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS anomalies (
                    number INTEGER PRIMARY KEY, time TEXT NOT NULL, at REAL NOT NULL, entity TEXT NOT NULL, kind TEXT NOT NULL, points INTEGER NOT NULL,
                    detail TEXT, event INTEGER, username TEXT, address TEXT);
                CREATE INDEX IF NOT EXISTS anomalies_entity ON anomalies (entity, number);
                CREATE INDEX IF NOT EXISTS anomalies_at ON anomalies (at);
                CREATE TABLE IF NOT EXISTS checks (
                    number INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, created TEXT NOT NULL, at REAL NOT NULL, username TEXT, address TEXT,
                    question TEXT NOT NULL, context TEXT NOT NULL, asked_of TEXT NOT NULL, status TEXT NOT NULL, answer TEXT, decided TEXT,
                    alert TEXT, campaign TEXT, forced TEXT, outcome TEXT);
                CREATE TABLE IF NOT EXISTS entity_risk (name TEXT PRIMARY KEY, points REAL NOT NULL, at REAL NOT NULL);
            """)
            self.risks = {r["name"]: (r["points"], r["at"]) for r in store.db.execute("SELECT * FROM entity_risk")}
        self.trusted: dict[str, list[str]] = state.get(store, "behavior_trusted", {})
        self.last = int(state.get(store, "behavior_last_event", 0))
        self.last_alert = int(state.get(store, "behavior_last_alert", 0))

    # --- Running ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        try:
            self.warm()
        except Exception:  # noqa: BLE001
            self.errors += 1
        while not self.stopped.is_set():
            try:
                while self.step() and not self.stopped.is_set():
                    pass
                self.silences()
                self.alerts()
                self.expire()
                self.proven()
            except Exception:  # noqa: BLE001  the next round tries again from the same event
                self.errors += 1
            self.stopped.wait(self.every)

    def warm(self, limit: int = 300_000) -> None:
        """Learn what is normal from the events already stored, without raising anything."""
        after = max(0, self.last - limit)
        while after < self.last and not self.stopped.is_set():
            found = self._read(after, self.last)
            if not found:
                break
            for e in found:
                self.learn(e, quiet=True)
            after = found[-1]["id"]
        self.ready = True

    def _read(self, after: int, up_to: int | None = None) -> list[dict[str, Any]]:
        found = state.rows(self.store, "SELECT id, time, component, kind, client_address, client_id, username, path, status, data FROM events "
                           "WHERE id > ? AND id <= ? AND kind != 'heartbeat' ORDER BY id LIMIT 2000", after, up_to if up_to is not None else 1 << 62)
        for e in found:
            e["data"] = json.loads(e["data"])
        return found

    def step(self) -> int:
        found = self._read(self.last)
        for e in found:
            self.learn(e)
        todo, self.todo = self.todo, []
        for check in todo:  # outside the profiles' lock: a force check calls the Portal
            try:
                self.force_check(*check)
            except Exception:  # noqa: BLE001
                self.errors += 1
        if found:
            self.last = found[-1]["id"]
            state.put(self.store, "behavior_last_event", self.last)
        self.ready = True
        return len(found)

    # --- Learning, and noticing ---

    def learn(self, e: dict[str, Any], quiet: bool = False) -> None:
        """Take one event into the profiles. Unless `quiet`, raise what is unusual about it first."""
        try:
            moment = seconds(e["time"])
        except (TypeError, ValueError):
            return
        address, name, kind = e["client_address"] or "", e["username"] or "", e["kind"]
        with self.lock:
            client = self.clients.setdefault(address, Client(first=e["time"])) if address else None
            if client is not None:
                client.last, client.events, client.at = e["time"], client.events + 1, moment
                if e.get("client_id") and len(client.ids) < 5 and (browser := str(e["client_id"])[:40]) not in client.ids:
                    client.ids.add(browser)
                    self._browser(browser, address, client, e, quiet)
            if kind == "request" and e["component"] in ("gateway", "applog") and client is not None:
                client.window.append(moment)
                while client.window and client.window[0] < moment - 60:
                    client.window.popleft()
                client.peak = max(client.peak, len(client.window))
                if len(client.paths) < 300:
                    client.paths.add(e["path"])
                client.statuses[(e["status"] or 0) // 100] += 1
                agent = str(e["data"].get("user_agent", ""))[:80]
                if len(client.agents) < 12 or agent in client.agents:
                    client.agents[agent] += 1
                usual = self.customer_peak()
                # Capped: an attacker who first makes the customers look busy must not raise the bar out of reach.
                if not quiet and len(client.window) > max(60, min(VOLUME_CAP, 4 * usual)) and moment - client.told > 300:
                    client.told = moment
                    self.raise_(address, "volume", 30, f"{address} sent {len(client.window)} requests in one minute. Customers peak at about {usual}.", e)
                self._shape(e, moment, address, client, quiet)
                if not quiet and not client.headless_told and HEADLESS_AGENT.search(agent):
                    client.headless_told = True
                    self._headless(e, address, agent)
                if not client.users:
                    self._beat(e, moment, address, client, quiet)
                    self._wave(e, moment, address, client, quiet)
                    self._retry(e, moment, address, client, quiet)
                    self._cut(e, moment, client, quiet)
                else:
                    client.cut = None
                return
            if kind == "shield" and client is not None:
                client.shielded.append(e["id"])
                if not quiet and moment - client.shield_told >= SHIELD_AGAIN:
                    client.shield_told = moment
                    self._shield(e, address, client)
                return
            if kind == "prediction" and client is not None:
                client.predicted.append((e["id"], float(e["data"].get("confidence") or 0)))
                if not quiet and moment - client.predicted_told >= SHIELD_AGAIN:
                    client.predicted_told = moment
                    self._predicted(e, address, client)
                return
            if kind == "login_password_ok" and name:
                self.password_ok[name[:80]] = (moment, address, e["id"])
                if len(self.password_ok) > 5000:
                    self.password_ok.pop(next(iter(self.password_ok)))
                return
            # An account gets a profile at its first real sign-in. Names an attacker merely tried never do.
            if kind == "login_success" and name and not name.startswith("(") and client is not None:
                self.users.setdefault(name, User(first=e["time"]))
            user = self.users.get(name)
            if user is not None:
                user.last = e["time"]
            if kind == "login_success" and user is not None and client is not None:
                # A place becomes the account's own only when the client gave no reason for doubt before it got in. Otherwise an
                # attacker with a stolen password would, after three sign-ins, look like the owner at home.
                doubt = "" if address in user.addresses or address in self.trusted.get(name, []) else client.suspicious(name)
                if not quiet:
                    self._sign_in(e, moment, name, user, address, client, doubt)
                    self._relay(e, moment, name, address)
                user.role = str(e["data"].get("role", user.role))
                user.sign_ins += 1
                user.hours[time.gmtime(moment).tm_hour] += 1
                user.began = user.began or moment
                if doubt:
                    user.doubtful[address] += 1
                    client.doubtful[name] += 1
                else:
                    user.addresses[address] += 1
                    client.users[name] += 1
                if not doubt and len(client.users) == 1 and client.users[name] == 1:  # what it asked for before signing in is what a customer asks for
                    for what in client.shapes:
                        self._customers_send(what, address)
                    client.strange.clear()
                for seen, limit in ((user.recent, (moment, address)), (client.recent, (moment, name))):
                    seen.append(limit)
                    while seen and seen[0][0] < moment - 600:
                        seen.popleft()
            elif kind == "login_failure" and client is not None:
                client.tried[name or "?"] += 1
                if name:
                    self._spread(e, moment, name[:80], address, quiet)
                if not client.users:
                    self._strange(e, moment, address, client, f"account:{name or '?'}"[:80], quiet)
                    self._spray(e, moment, address, client, (name or "?")[:80], quiet)
                if user is not None:
                    user.failures += 1
                    user.failed.append((moment, address))
                    while user.failed and user.failed[0][0] < moment - 600:
                        user.failed.popleft()
            elif kind == "second_step_failure" and user is not None:
                user.second_step.append(moment)
                while user.second_step and user.second_step[0] < moment - 600:
                    user.second_step.popleft()
                if not quiet and len(user.second_step) == 3:
                    self.raise_(name, "second_step", 40, f"{name}: three wrong codes at the second sign-in step within ten minutes, from {address}. "
                                "Someone has the password but not the owner's device.", e, name, address)
            elif kind in ("file_uploaded", "payment_created") and user is not None:
                if not quiet and not user.actions[kind] and user.sign_ins >= 1:
                    doing = sum(1 for u in self.users.values() if u.actions[kind])
                    share = round(100 * doing / max(1, len(self.users)))
                    if share < 10:
                        what = "uploaded a file" if kind == "file_uploaded" else "created a payment"
                        script = " It is a script." if e["data"].get("script_like") else ""
                        self.raise_(name, "rare_action", 35 if script else 25,
                                    f"{name} {what} for the first time. {share}% of accounts have ever done that.{script}", e, name, address)
                user.actions[kind] += 1
            elif kind == "debug_page_viewed" and address and not quiet:
                self.raise_(address, "rare_page", 20, f"{address} opened the diagnostics page. No customer journey leads there.", e)

    def _browser(self, browser: str, address: str, client: Client, e: dict[str, Any], quiet: bool) -> None:
        """One browser (the gateway's client id) at several addresses. An attacker who changes address does not start with a clean record:
        when the browser's earlier address is risky, and no customer uses this browser, the new address starts with some of that risk."""
        if browser not in self.browsers and len(self.browsers) >= 5000:
            self.browsers.pop(next(iter(self.browsers)))
        places = self.browsers.setdefault(browser, set())
        earlier = [a for a in places if a != address]
        if len(places) < 50:
            places.add(address)
        if quiet or client.users or not earlier or any(self.clients[a].users for a in earlier if a in self.clients):
            return
        worst = max(earlier, key=self.risk)
        if self.risk(worst) >= BROWSER_RISK:
            self.raise_(address, "same_browser", 20, f"The browser seen at {address} was at {worst} before, which has a risk of {round(self.risk(worst))}.", e)

    def _customers_send(self, what: str, address: str) -> None:
        if what in self.shapes or len(self.shapes) < 2000:
            known = self.shapes.setdefault(what, set())
            if len(known) < SHAPE_CUSTOMERS:
                known.add(address)

    def _shape(self, e: dict[str, Any], moment: float, address: str, client: Client, quiet: bool) -> None:
        """Learn from a customer's request what customers send. For a client that never signed in, see whether customers send this."""
        what = shape(e)
        if client.users:
            if len(client.users) == 1:  # one address signed in to several accounts is not what a customer looks like
                self._customers_send(what, address)
            return
        if len(client.shapes) < 60:
            client.shapes.add(what)
        failed_or_extra = (e["status"] or 0) >= 400 or "?" in what  # a page that simply exists and was served is no sign of anything
        if failed_or_extra and len(self.shapes.get(what, ())) < SHAPE_CUSTOMERS:
            self._strange(e, moment, address, client, f"page:{what}", quiet)

    def _strange(self, e: dict[str, Any], moment: float, address: str, client: Client, what: str, quiet: bool) -> None:
        """One more thing no customer does, from a client that never signed in. UNLIKE_AT of them in UNLIKE_WINDOW are an alert."""
        for old in [k for k, (at, _) in client.strange.items() if at < moment - UNLIKE_WINDOW]:
            del client.strange[old]
        client.unlike = min(client.unlike, len(client.strange))
        if what in client.strange or len(client.strange) >= 40:
            return
        client.strange[what] = (moment, e["id"])
        known = sum(1 for c in self.clients.values() if len(c.users) == 1)
        if quiet or known < UNLIKE_KNOWN or len(client.strange) < client.unlike + UNLIKE_AT:
            return
        client.unlike = len(client.strange)
        pages = sum(k.startswith("page:") for k in client.strange)
        accounts = len(client.strange) - pages
        self.raise_(address, "unlike_customers", 30, f"{address} did {len(client.strange)} things no customer does, without ever signing in: "
                    f"{pages} kinds of request no customer has sent, and failed sign-ins to {accounts} different accounts. "
                    f"Judged against the requests of {known} customers.", e)
        if self.detector is not None:
            self.detector.unlike_customers(address, e, [i for _, i in client.strange.values()], pages, accounts)

    def _beat(self, e: dict[str, Any], moment: float, address: str, client: Client, quiet: bool) -> None:
        """A client that never signed in and sends on a steady timer: the mark of a program, whatever it asks for and however slowly.
        Judged on the spacing alone, so it needs no knowledge of the attack."""
        client.beats.append((moment, e["id"]))
        if quiet or len(client.beats) <= PACED_AT or moment - client.paced_told < 600:
            return
        times = [t for t, _ in client.beats]
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.mean(gaps)
        if mean < PACED_GAP:
            return
        spread = statistics.pstdev(gaps) / mean
        if spread >= PACED_SPREAD:
            return
        client.paced_told = moment
        self.raise_(address, "paced", 25, f"{address} sent {len(gaps) + 1} requests about {mean:.1f} seconds apart, varying by {round(100 * spread)}%. "
                    "A person does not keep such a beat.", e)
        if self.detector is not None:
            from .detection import PACED_RULE
            self.detector.raise_in_code(PACED_RULE, "client_address", address, {**e["data"], "time": e["time"]}, [i for _, i in client.beats],
                                        len(gaps) + 1, PACED_TEXT.replace("{gap}", f"{mean:.1f}").replace("{spread}", str(round(100 * spread))))

    def _spray(self, e: dict[str, Any], moment: float, address: str, client: Client, account: str, quiet: bool) -> None:
        """Failed sign-ins to several accounts from an address that never signed in, spread over up to an hour. A customer who forgets a
        password fails on one account; trying several is a spray, also when it goes slowly to stay under the fast rule (DET-005)."""
        for old in [k for k, (at, _) in client.sprayed.items() if at < moment - SPRAY_WINDOW]:
            del client.sprayed[old]
        client.spray_told = min(client.spray_told, len(client.sprayed))
        client.sprayed[account] = (moment, e["id"])
        count = len(client.sprayed)
        # Within DET-005's two minutes it is a fast spray, and that rule speaks for it; this one is for what is spread out longer.
        fast = moment - min(at for at, _ in client.sprayed.values()) <= 120
        if quiet or fast or count < SPRAY_ACCOUNTS or count <= client.spray_told:
            return
        client.spray_told = count
        minutes = max(1, round((moment - min(at for at, _ in client.sprayed.values())) / 60))
        self.raise_(address, "slow_spray", 35, f"{address} failed to sign in to {count} different accounts within {minutes} minutes and never "
                    "signed in.", e)
        if self.detector is not None:
            from .detection import SLOW_SPRAY_RULE
            self.detector.raise_in_code(SLOW_SPRAY_RULE, "client_address", address, {**e["data"], "time": e["time"]},
                                        [i for _, i in client.sprayed.values()], count, SLOW_SPRAY_TEXT.replace("{minutes}", str(minutes)))

    def _in_code(self, raw: dict[str, Any], key: str, value: str, e: dict[str, Any], evidence: list[int], measure: Any, text: str,
                 extra: tuple = ()) -> None:
        if self.detector is not None:
            self.detector.raise_in_code(raw, key, value, {**e["data"], "client_address": e.get("client_address") or "",
                                                          "username": e.get("username") or "", "time": e["time"]},
                                        evidence, measure, text, extra)

    def _shield(self, e: dict[str, Any], address: str, client: Client) -> None:
        """The gateway's shield recognized an attack in one request. In watch mode it lets it through: the SOC acts on it here."""
        from .detection import SHIELD_RULE
        what = str(e["data"].get("what", "an attack request"))[:120]
        self.raise_(address, "shield", 30, f"The gateway's shield recognized {len(client.shielded)} attack request(s) from {address}.", e)
        self._in_code(SHIELD_RULE, "client_address", address, {**e, "data": {**e["data"], "what_": what}}, list(client.shielded),
                      len(client.shielded), SHIELD_TEXT.replace("{what}", "{what_}"))

    def _predicted(self, e: dict[str, Any], address: str, client: Client) -> None:
        """The model predicted an attack that no sign of the shield named, or beside one. The Verifier decides what it is worth."""
        from .detection import PREDICTION_RULE
        what, sure = str(e["data"].get("what", "an attack"))[:120], max(c for _, c in client.predicted)
        self.raise_(address, "predicted", 20, f"The model predicted an attack in {len(client.predicted)} request(s) from {address}.", e)
        self._in_code(PREDICTION_RULE, "client_address", address, {**e, "data": {**e["data"], "what_": what, "sure_": f"{sure:.1%}"}},
                      [i for i, _ in client.predicted], len(client.predicted), PREDICTED_TEXT.replace("{what}", "{what_}").replace("{sure}", "{sure_}"))

    def _headless(self, e: dict[str, Any], address: str, agent: str) -> None:
        from .detection import HEADLESS_RULE
        self.raise_(address, "headless", 20, f"{address} sends with a headless or automated browser.", e)
        self._in_code(HEADLESS_RULE, "client_address", address, {**e, "data": {**e["data"], "program": agent[:80]}}, [e["id"]], 1, HEADLESS_TEXT)

    def _wave(self, e: dict[str, Any], moment: float, address: str, client: Client, quiet: bool) -> None:
        """Bursts of requests with the same quiet between them, from a client that never signed in: a program on a schedule that waits
        out a short window, which no one burst shows."""
        start, last, count = client.burst
        if moment - last > WAVE_QUIET:
            if count >= WAVE_BURST:
                client.waves.append((start, e["id"]))
            client.burst = [moment, moment, 1]
        else:
            client.burst = [start, moment, count + 1]
        if quiet or len(client.waves) < WAVES_AT or moment - client.waves_told < 3600:
            return
        starts = [s for s, _ in client.waves][-WAVES_AT:]
        gaps = [b - a for a, b in zip(starts, starts[1:])]
        mean = statistics.mean(gaps)
        if mean < 60 or statistics.pstdev(gaps) / mean >= WAVE_SPREAD:
            return
        client.waves_told = moment
        from .detection import WAVES_RULE
        spread = round(100 * statistics.pstdev(gaps) / mean)
        self.raise_(address, "waves", 25, f"{address} sent in {len(starts)} bursts about {round(mean)} seconds apart and never signed in.", e)
        self._in_code(WAVES_RULE, "client_address", address, e, [i for _, i in client.waves], len(starts),
                      WAVES_TEXT.replace("{gap}", str(round(mean))).replace("{spread}", str(spread)))

    def _retry(self, e: dict[str, Any], moment: float, address: str, client: Client, quiet: bool) -> None:
        """The same request, refused again and again with the same wait between tries, or a wait that doubles: a program's retry loop."""
        if (e["status"] or 0) < 400:
            return
        what = f"{str(e['data'].get('method', ''))[:8]} {(e['path'] or '')[:160]}?{str(e['data'].get('query', ''))[:160]}"
        if what not in client.refused and len(client.refused) >= 40:
            client.refused.pop(next(iter(client.refused)))
        tries = client.refused.setdefault(what, deque(maxlen=RETRY_AT))
        tries.append((moment, e["id"]))
        if quiet or len(tries) < RETRY_AT or moment - client.retry_told < 600:
            return
        waits = [b[0] - a[0] for a, b in zip(tries, list(tries)[1:])]
        if min(waits) < RETRY_GAP or max(waits) > RETRY_LONGEST:
            return
        mean = statistics.mean(waits)
        if all(abs(w - mean) <= RETRY_SPREAD * mean for w in waits):
            how = f"about {mean:.1f} seconds apart each time"
        elif all(abs(b / a - 2) <= 2 * RETRY_SPREAD for a, b in zip(waits, waits[1:])):
            how = f"waiting twice as long each time, from {waits[0]:.1f} to {waits[-1]:.1f} seconds"
        else:
            return
        client.retry_told = moment
        from .detection import RETRY_RULE
        self.raise_(address, "retries", 25, f"{address} sent the same refused request {len(tries)} times, {how}.", e)
        self._in_code(RETRY_RULE, "client_address", address, e, [i for _, i in tries], len(tries), RETRY_TEXT.replace("{how}", how))

    def _cut(self, e: dict[str, Any], moment: float, client: Client, quiet: bool) -> None:
        """Remember the first refusal of a busy client. Whether it then falls silent is seen later (`silences`)."""
        refused = e["status"] in REFUSED
        if client.cut is not None and moment - client.cut["at"] > STOP_GRACE:
            client.cut = None  # it went on: no sudden stop
        if refused and not quiet and client.cut is None and moment - client.last_refusal > 60 and len(client.window) >= STOP_BUSY:
            client.cut = {"at": moment, "event": e, "count": len(client.window)}
        if refused:
            client.last_refusal = moment

    def silences(self, now: float | None = None) -> int:
        """Clients that were busy, were refused, and have sent nothing since. Returns how many were found."""
        now, count = time.time() if now is None else now, 0
        with self.lock:
            for address, client in self.clients.items():
                if client.cut is None or now - client.at < STOP_AFTER:
                    continue
                cut, client.cut = client.cut, None
                if client.users or now - cut["at"] > 10 * STOP_AFTER:  # long over: the SOC itself was away
                    continue
                count += 1
                from .detection import STOP_RULE
                self.raise_(address, "stopped", 10, f"{address} sent {cut['count']} requests in a minute, was refused, and fell silent at once.", cut["event"])
                self._in_code(STOP_RULE, "client_address", address, cut["event"], [cut["event"]["id"]], cut["count"], STOP_TEXT)
        return count

    def _spread(self, e: dict[str, Any], moment: float, name: str, address: str, quiet: bool) -> None:
        """One account failing from many addresses: a spray spread over addresses so that no one address fails often."""
        seen = self.failed_on.setdefault(name, deque(maxlen=200))
        seen.append((moment, address, e["id"]))
        while seen and seen[0][0] < moment - SPREAD_WINDOW:
            seen.popleft()
        if len(self.failed_on) > 5000:
            self.failed_on.pop(next(iter(self.failed_on)))
        places = {a for _, a, _ in seen if a}
        if quiet or len(places) < SPREAD_ADDRESSES or moment - self.spread_told.get(name, 0) < SPREAD_WINDOW:
            return
        self.spread_told[name] = moment
        minutes = max(1, round((moment - seen[0][0]) / 60))
        from .detection import SPREAD_SPRAY_RULE
        self.raise_(name, "spread_spray", 35, f"{name} failed to sign in from {len(places)} different addresses within {minutes} minutes.", e,
                    name if name in self.users else "", "")
        self._in_code(SPREAD_SPRAY_RULE, "username", name, e, [i for _, _, i in seen], len(places), SPREAD_TEXT.replace("{minutes}", str(minutes)),
                      tuple(f"address:{a}" for a in sorted(places)))

    def _relay(self, e: dict[str, Any], moment: float, name: str, address: str) -> None:
        """The second sign-in step finished from another address than the password, or long after it: the code or the half-done sign-in
        was handed on. A customer types the code at once, where they typed the password."""
        got = self.password_ok.pop(name[:80], None)
        if not got or moment - got[0] > 300 or moment < got[0]:
            return
        elsewhere, late = got[1] != address, moment - got[0] >= RELAY_LATE
        if not elsewhere and not late:
            return
        how = f"from {address}" + (f", {round(moment - got[0])} seconds later" if late else "") if elsewhere else f"{round(moment - got[0])} seconds later"
        from .detection import RELAY_RULE
        self.raise_(name, "relay", 40, f"{name} gave the password from {got[1]} and finished the second step {how}.", e, name, address)
        self._in_code(RELAY_RULE, "username", name, e, [got[2], e["id"]], round(moment - got[0]),
                      RELAY_TEXT.replace("{first}", got[1] or "?").replace("{how}", how),
                      tuple(f"address:{a}" for a in {got[1], address} if a))

    def _sign_in(self, e: dict[str, Any], moment: float, name: str, user: User, address: str, client: Client, doubt: str = "") -> None:
        """What is unusual about a sign-in that just succeeded, judged against what was known before it."""
        if doubt and not client.doubtful.get(name):  # once per client and account: later sign-ins update the same alert
            from .detection import STRANGER_RULE
            self.raise_(name, "stranger", 45, f"{name} signed in from {address}, an address it never used; before that {doubt}.", e, name, address)
            self._in_code(STRANGER_RULE, "username", name, e, [e["id"]], 1, STRANGER_TEXT.replace("{why}", doubt))
        known = set(user.addresses) | set(self.trusted.get(name, []))
        if user.sign_ins >= 3 and address not in known:
            usual = ", ".join(a for a, _ in user.addresses.most_common(2)) or "addresses that behaved like attackers"
            self.raise_(name, "new_address", 35, f"{name} signed in from {address}. All {user.sign_ins} earlier sign-ins came from {usual}.", e, name, address)
        others = {u for t, u in client.recent if t >= moment - 600 and u != name}
        if others:
            count = len(others) + 1
            self.raise_(address, "many_accounts", 60 if count >= 3 else 40,
                        f"{address} signed in to {count} different accounts within ten minutes. A customer has one.", e, name, address)
        elsewhere = {a for t, a in user.recent if t >= moment - 120 and a != address}
        # Two of the account's own places (home and the office, a laptop and a phone) are not news: places the owner confirmed,
        # or where the account has signed in three times or more.
        own = set(self.trusted.get(name, [])) | {a for a, n in user.addresses.items() if n >= 3}
        strange = sorted(({address} | elsewhere) - own)
        # The place in question is the one that is not the account's own, whichever of the two signed in last. Said once in ten minutes.
        if elsewhere and strange and moment - user.told_places.get(strange[0], 0) >= 600:
            user.told_places[strange[0]] = moment
            self.raise_(name, "two_places", 40, f"{name} signed in from {address} while also signed in from {', '.join(sorted(elsewhere))} "
                        "less than two minutes ago.", e, name, strange[0])
        agents = [a for a, _ in client.agents.most_common(3)]
        if agents and all(TOOL_AGENT.search(a) for a in agents) and user.sign_ins >= 1:
            self.raise_(name, "tool_agent", 25, f"{name} signed in from {address} with a program, not a browser.", e, name, address)
        if self.hours_known(user, moment) and moment - user.told_hour >= HOURS_AGAIN:
            at = time.gmtime(moment)
            near = sum(user.hours[(at.tm_hour + d) % 24] for d in (-1, 0, 1))
            if near < HOURS_SHARE * user.sign_ins:
                user.told_hour = moment
                self.raise_(name, "odd_hour", 15, f"{name} signed in at {at.tm_hour:02d}:{at.tm_min:02d} UTC. Of its {user.sign_ins} earlier "
                            f"sign-ins, {near} were within an hour of that time of day; it keeps to {usual_hours(user.hours)} UTC.", e, name, address)
        failures = [a for t, a in user.failed if t >= moment - 600 and a == address]
        if len(failures) >= 5 and address not in known:
            self.raise_(name, "guessed", 30, f"{name} signed in from {address} after {len(failures)} failed sign-ins there, an address it never used.",
                        e, name, address)

    @staticmethod
    def hours_known(user: User, now: float) -> bool:
        """Whether enough is known to call an hour unusual for this account: a full day of history and enough sign-ins."""
        return bool(user.began) and now - user.began >= HOURS_AFTER and user.sign_ins >= HOURS_SIGN_INS

    def customer_peak(self) -> int:
        """The most requests in a minute that a typical signed-in customer has sent."""
        peaks = [c.peak for c in self.clients.values() if c.users and len(c.users) == 1 and c.peak]
        return round(statistics.median(peaks)) if peaks else 15

    def raise_(self, entity: str, kind: str, points: int, detail: str, event: dict[str, Any] | None = None, username: str = "",
               address: str = "") -> None:
        now = time.time()
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO anomalies (time, at, entity, kind, points, detail, event, username, address) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                  (event["time"] if event else state.stamp(), now, entity, kind, points, detail[:400], event["id"] if event else None,
                                   username, address))
        self.add_risk(entity, points)
        if username and address and entity != address:
            self.add_risk(address, points // 2)
        if username and points >= ASK_FROM and kind != "alert":
            self.todo.append((username, address, detail, kind))
        elif username and entity == username and (total := self.risk(username)) >= ASK_TOTAL:
            self.todo.append((username, address, f"Several findings about {username} add up to a risk of {round(total)}. The latest: {detail}", "adds_up"))

    # --- Risk that adds up over a long window ---

    def risk(self, name: str) -> float:
        points, at = self.risks.get(name, (0.0, 0.0))
        return min(100.0, points * 0.5 ** ((time.time() - at) / HALF_LIFE)) if points else 0.0

    def risk_from_elsewhere(self, name: str, alert: dict[str, Any]) -> float:
        """The risk of a name without what the finding behind this alert added to it: a cause must not count twice."""
        now, total = time.time(), 0.0
        own, seen = OWN_FINDING.get(alert["rule"]), set(alert.get("evidence") or [])
        for r in state.rows(self.store, "SELECT entity, kind, points, at, event, detail FROM anomalies WHERE at > ? AND (entity = ? OR address = ?)",
                            now - 6 * HALF_LIFE, name, name):
            if r["kind"] == own or r["event"] in seen or r["kind"] == "alert" and (r["detail"] or "").startswith(f"{alert['id']} "):
                continue
            if r["entity"] != name and r["kind"] == "alert":
                continue
            total += (r["points"] if r["entity"] == name else r["points"] // 2) * 0.5 ** ((now - r["at"]) / HALF_LIFE)
        return min(self.risk(name), total)

    def add_risk(self, name: str, points: float, factor: float = 1.0) -> None:
        now = time.time()
        with self.lock:
            value = min(100.0, (self.risk(name) + points) * factor)
            self.risks[name] = (value, now)
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO entity_risk VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET points = excluded.points, at = excluded.at",
                                  (name, value, now))

    def alerts(self) -> None:
        """Every new alert adds to the risk of the address and account it names."""
        found = state.rows(self.store, "SELECT number, id, rule, name, severity, subjects, last_time, status FROM alerts WHERE number > ? ORDER BY number LIMIT 200",
                           self.last_alert)
        for a in found:
            for subject in json.loads(a["subjects"]) if a["status"] != "shadow" else []:  # a rule in shadow adds no risk yet
                kind, _, value = subject.partition(":")
                if kind in ("address", "user"):
                    with self.store.lock, self.store.db:
                        self.store.db.execute("INSERT INTO anomalies (time, at, entity, kind, points, detail, event, username, address) "
                                              "VALUES (?, ?, ?, 'alert', ?, ?, NULL, ?, ?)",
                                              (a["last_time"], time.time(), value, ALERT_POINTS.get(a["severity"], 10), f"{a['id']} {a['rule']} {a['name']}",
                                               value if kind == "user" else "", value if kind == "address" else ""))
                    self.add_risk(value, ALERT_POINTS.get(a["severity"], 10))
            self.last_alert = a["number"]
        if found:
            state.put(self.store, "behavior_last_alert", self.last_alert)

    # --- The force check ---

    def force_check(self, username: str, address: str, why: str, kind: str, alert: str = "", campaign: str = "") -> str | None:
        """Make the account prove itself again, and ask the application's owner. One open check per account and address."""
        recent = state.rows(self.store, "SELECT id, status, at FROM checks WHERE username = ? AND address = ? ORDER BY number DESC LIMIT 1", username, address)
        if recent and (recent[0]["status"] == "waiting" or time.time() - recent[0]["at"] < ANSWER_WITHIN):
            return recent[0]["id"]
        forced = ""
        user = self.users.get(username)
        if self.responder is not None and user is not None:
            try:
                done = self.responder.request("force_recheck", {"target": username, "reason": f"Behavior analytics: {TITLES.get(kind, kind)}"},
                                              "soc behavior", "high", campaign or None, alert or None)
                forced = done["outcome"] if done["outcome"] != "waiting" else f"waiting for a person ({done['request']})"
            except Refused as e:
                forced = f"refused: {e}"
            except Exception:  # noqa: BLE001  the question to the owner still goes out
                forced = "failed"
        # The sign-in in question is already in the profile: it is not one of the account's usual places, nor an earlier sign-in.
        usual = [a for a, _ in user.addresses.most_common(4) if a != address][:3] if user else []
        context = {"why": why, "kind": TITLES.get(kind, kind), "usual_addresses": usual,
                   "sign_ins_before": user.sign_ins - user.addresses.get(address, 0) if user else 0, "risk": round(self.risk(username))}
        question = (f"Was it really {username} who signed in from {address}?" if username and address
                    else f"Is the activity from {address or username} expected?")
        with self.store.lock, self.store.db:
            number = self.store.db.execute("SELECT COALESCE(MAX(number), 0) FROM checks").fetchone()[0] + 1
            ident = f"CHK-{number:05d}"
            self.store.db.execute("""INSERT INTO checks (number, id, created, at, username, address, question, context, asked_of, status, alert,
                                     campaign, forced) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'application owner', 'waiting', ?, ?, ?)""",
                                  (number, ident, state.stamp(), time.time(), username, address, question, json.dumps(context), alert, campaign, forced))
        return ident

    def ask_about_alert(self, a: dict[str, Any], verdict: dict[str, Any]) -> None:
        """The Verifier cannot tell whether an alert is real: the owner is asked about the account or address it names."""
        accounts, clients = state.users(a["subjects"]), state.addresses(a["subjects"])
        account = accounts[0] if accounts else a["key"] if a["rule"] == "DET-006" else ""
        if not account and not clients:
            return
        why = f"{a['id']} {a['name']}: the Verifier rates it {verdict['confidence']} of 100, not clear either way."
        if account and account in self.users:
            self.force_check(account, clients[0] if clients else "", why, "alert", a["id"], a.get("campaign") or "")
        elif a["rule"] in OWNER_KNOWS:  # an address alone, doing what a test or a partner can do: the owner may know it
            self._ask_only(clients[0] if clients else "", why, a["id"], a.get("campaign") or "")

    def _ask_only(self, address: str, why: str, alert: str, campaign: str) -> None:
        if not address or state.rows(self.store, "SELECT 1 FROM checks WHERE address = ? AND username = '' AND (status = 'waiting' OR at > ?)",
                                     address, time.time() - ANSWER_WITHIN):
            return
        if state.rows(self.store, "SELECT COUNT(*) AS n FROM checks WHERE username = '' AND status = 'waiting'")[0]["n"] >= ASK_ADDRESSES:
            return  # the Verifier keeps judging the alert; a person is not asked about every address
        client = self.clients.get(address)
        context = {"why": why, "kind": TITLES["alert"], "usual_addresses": [], "sign_ins_before": sum(client.users.values()) if client else 0,
                   "risk": round(self.risk(address))}
        with self.store.lock, self.store.db:
            number = self.store.db.execute("SELECT COALESCE(MAX(number), 0) FROM checks").fetchone()[0] + 1
            self.store.db.execute("""INSERT INTO checks (number, id, created, at, username, address, question, context, asked_of, status, alert,
                                     campaign, forced) VALUES (?, ?, ?, ?, '', ?, ?, ?, 'application owner', 'waiting', ?, ?, '')""",
                                  (number, f"CHK-{number:05d}", state.stamp(), time.time(), address,
                                   f"Is the activity from {address} expected, such as a test or a partner?", json.dumps(context), alert, campaign))

    def answer(self, ident: str, expected: bool, by: str = "application owner") -> dict[str, Any]:
        """The owner's answer. Expected: the SOC learns it and clears the alert. Not expected: the attack is confirmed and contained."""
        with self.store.lock, self.store.db:
            row = self.store.db.execute("SELECT * FROM checks WHERE id = ?", (ident,)).fetchone()
            if not row or row["status"] != "waiting":
                raise Refused("No such check is waiting.")
            self.store.db.execute("UPDATE checks SET status = 'answered', answer = ?, decided = ? WHERE id = ?",
                                  ("expected" if expected else "not expected", state.stamp(), ident))
        username, address, done = row["username"], row["address"], []
        alerts = [row["alert"]] if row["alert"] else []
        if username or address:  # every recent alert about the same account or address is settled by the same answer
            wanted = [f'%"user:{username}"%' if username else "", f'%"address:{address}"%' if address else ""]
            for like in filter(None, wanted):
                alerts += [r["id"] for r in state.rows(self.store, "SELECT id FROM alerts WHERE subjects LIKE ? AND created > ?", like, time.time() - 3600)]
        if expected:
            if username and address:
                with self.lock:
                    self.trusted.setdefault(username, [])
                    if address not in self.trusted[username]:
                        self.trusted[username].append(address)
                state.put(self.store, "behavior_trusted", self.trusted)
                done.append(f"{address} is now a known address of {username}.")
            for name in filter(None, (username, address)):
                self.add_risk(name, 0, 0.3)
            if username and self.responder is not None and row["forced"] == "done":
                try:
                    self.responder.controls.call("portal", "clear_recheck", {"user": username, "reason": f"{ident}: the owner said it was expected"})
                    self.responder._record(by, "clear_recheck", username, {}, f"{ident}: expected activity", "person", "done",
                                           "The second step is required from this account as from everyone again.", row["campaign"], row["alert"])
                    done.append("The extra sign-in step was lifted.")
                except Exception:  # noqa: BLE001
                    done.append("The extra sign-in step could not be lifted; do it on the Response page.")
        else:
            for name in filter(None, (username, address)):
                self.raise_(name, "not_expected", 50, f"{ident}: the application's owner said the activity was not expected.")
            if self.responder is not None:
                reason = f"{ident}: the application's owner said this was not expected"
                steps = ([("disable_account", username), ("reset_credentials", username)] if username in self.users else []) + \
                        ([("block_indicator", address)] if address else [])
                for action, target in steps:
                    try:
                        result = self.responder.request(action, {"target": target, "reason": reason}, "soc behavior", "critical", row["campaign"] or None,
                                                        row["alert"] or None)
                        done.append(f"{action} {target}: {result['outcome']}")
                    except Exception as e:  # noqa: BLE001
                        done.append(f"{action} {target}: {type(e).__name__}")
        if self.verifier is not None:
            for alert in dict.fromkeys(alerts):
                try:
                    self.verifier.say(alert, not expected, by, ident)
                except KeyError:
                    pass
            if alerts:
                done.append(f"{len(set(alerts))} alert(s) settled as {'expected activity' if expected else 'a real attack'}.")
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE checks SET outcome = ? WHERE id = ?", (" ".join(done)[:600], ident))
        return {"id": ident, "answer": "expected" if expected else "not expected", "done": done}

    def expire(self) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE checks SET status = 'expired', decided = ?, outcome = CASE WHEN forced = 'done' THEN "
                                  "'Nobody answered. The account keeps the second sign-in step, which a stolen password alone does not pass.' ELSE "
                                  "'Nobody answered in time. The Verifier keeps judging the alert as evidence arrives.' END "
                                  "WHERE status = 'waiting' AND at < ?", (state.stamp(), time.time() - ANSWER_WITHIN))

    def proven(self, now: float | None = None) -> list[str]:
        """Accounts that proved themselves: after the forced re-check, the very address in question signed in again and passed the second
        step, which the owner's device alone can do. The question is settled and the extra step is lifted. Not when the code may have been
        relayed or guessed, not from an address in an attack, and never after a person said the activity was not expected."""
        now = time.time() if now is None else now
        if self.responder is None or now - self.proven_at < PROVEN_EVERY:
            return []
        self.proven_at = now
        done = []
        for c in state.rows(self.store, "SELECT * FROM checks WHERE forced = 'done' AND answer IS NULL AND status IN ('waiting', 'expired') AND at > ? "
                            "AND username != '' AND address != '' ORDER BY number", now - PROVEN_WITHIN):
            name, address = c["username"], c["address"]
            signed = state.rows(self.store, "SELECT time FROM events WHERE client_address = ? AND kind = 'login_success' AND username = ? AND time > ? "
                                "AND json_extract(data, '$.second_step') = 1 LIMIT 1", address, name, c["created"])  # a password alone proves nothing
            if not signed or self.detector is not None and address in self.detector.senders():
                continue
            if state.rows(self.store, "SELECT 1 FROM anomalies WHERE entity = ? AND kind IN ('relay', 'second_step', 'stranger', 'not_expected') AND at > ? LIMIT 1",
                          name, c["at"] - 3600) or state.rows(self.store, "SELECT 1 FROM checks WHERE username = ? AND answer = 'not expected' AND at > ? LIMIT 1",
                                                              name, now - PROVEN_WITHIN):
                continue
            try:
                self.responder.controls.call("portal", "clear_recheck", {"user": name, "reason": f"{c['id']}: passed the second step from the address in question"})
            except Exception:  # noqa: BLE001  tried again at the next round
                continue
            text = f"{name} signed in again from {address} and passed the second step, so it was the owner. The extra step was lifted."
            self.responder._record("soc behavior", "clear_recheck", name, {}, f"{c['id']}: the account proved itself", "not needed", "done", text,
                                   c["campaign"], c["alert"])
            with self.store.lock, self.store.db:
                self.store.db.execute("UPDATE checks SET status = 'proven', decided = ?, outcome = ? WHERE id = ?", (state.stamp(now), text, c["id"]))
            self.add_risk(name, 0, 0.3)
            done.append(c["id"])
        return done

    # --- Reading ---

    def entity(self, name: str) -> dict[str, Any] | None:
        """One account or address, for an agent's tool or the page."""
        recent = state.rows(self.store, "SELECT time, kind, points, detail FROM anomalies WHERE entity = ? ORDER BY number DESC LIMIT 15", name)
        for r in recent:
            r["kind"] = TITLES.get(r["kind"], r["kind"])
        with self.lock:
            if name in self.users:
                u = self.users[name]
                return {"type": "account", "name": name, "role": u.role, "risk": round(self.risk(name)), "first_seen": u.first, "last_seen": u.last,
                        "sign_ins": u.sign_ins, "failed_sign_ins": u.failures, "usual_addresses": dict(u.addresses.most_common(5)),
                        "doubtful_addresses": dict(u.doubtful.most_common(5)),
                        "confirmed_by_owner": self.trusted.get(name, []), "actions": dict(u.actions), "unusual": recent,
                        "usual_hours": usual_hours(u.hours), "hours_known": self.hours_known(u, time.time())}
            if name in self.clients:
                c = self.clients[name]
                return {"type": "address", "name": name, "risk": round(self.risk(name)), "first_seen": c.first, "last_seen": c.last, "events": c.events,
                        "most_requests_in_a_minute": c.peak, "customer_peak": self.customer_peak(), "different_pages": len(c.paths),
                        "accounts_signed_in": dict(c.users.most_common(5)), "accounts_failed": len(c.tried),
                        "programs": [a or "(none)" for a, _ in c.agents.most_common(3)], "unusual": recent}
        return None

    def overview(self) -> dict[str, Any]:
        with self.lock:
            campaign = set()
            if self.detector is not None:
                try:
                    campaign = {s.split(":", 1)[1] for c in self.detector.campaigns() for s in c["subjects"] if s.startswith("address:")}
                except Exception:  # noqa: BLE001
                    pass
            users = [{"name": n, "role": u.role, "risk": round(self.risk(n)), "sign_ins": u.sign_ins, "failures": u.failures,
                      "addresses": [a for a, _ in u.addresses.most_common(3)], "address_count": len(u.addresses), "last": u.last,
                      "actions": dict(u.actions)} for n, u in self.users.items()]
            clients = [{"address": a, "risk": round(self.risk(a)), "events": c.events, "peak": c.peak, "pages": len(c.paths),
                        "accounts": [u for u, _ in c.users.most_common(3)], "account_count": len(c.users), "tried": len(c.tried),
                        "errors": round(100 * (c.statuses[4] + c.statuses[5]) / max(1, sum(c.statuses.values()))), "first": c.first, "last": c.last,
                        "program": next((x for x, _ in c.agents.most_common(1)), ""),
                        "kind": "in an attack campaign" if a in campaign else "customer" if len(c.users) == 1 and not c.tried.keys() - c.users.keys()
                        else "unknown"} for a, c in self.clients.items() if a]
            peak = self.customer_peak()
            browsers = [{"browser": b, "addresses": sorted(p, key=lambda a: -self.risk(a))[:6], "count": len(p), "risk": round(max(map(self.risk, p))),
                         "customer": any(self.clients[a].users for a in p if a in self.clients),
                         "in_attack": any(a in campaign for a in p)} for b, p in self.browsers.items() if len(p) > 1]
        anomalies = state.rows(self.store, "SELECT * FROM anomalies WHERE kind != 'alert' ORDER BY number DESC LIMIT 120")
        for r in anomalies:
            r["title"] = TITLES.get(r["kind"], r["kind"])
        checks = state.rows(self.store, "SELECT * FROM checks ORDER BY number DESC LIMIT 60")
        for r in checks:
            r["context"] = json.loads(r["context"])
        return {"ready": self.ready, "users": sorted(users, key=lambda u: (-u["risk"], u["name"])),
                "clients": sorted(clients, key=lambda c: (-c["risk"], -c["events"]))[:200], "anomalies": anomalies,
                "browsers": sorted(browsers, key=lambda b: (b["customer"], -b["risk"], -b["count"]))[:40],
                "checks": checks, "waiting": sum(c["status"] == "waiting" for c in checks),
                "baseline": {"customer_peak_per_minute": peak, "accounts": len(self.users), "addresses": len(self.clients),
                             "half_life_minutes": HALF_LIFE // 60, "ask_from": ASK_FROM, "ask_total": ASK_TOTAL},
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors, "checked_up_to": self.last}
