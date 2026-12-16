"""The live scenario: a team of AI agents attacks the company, and the SOC's agents defend it.

The attacker's behavior follows public reports about ARTEX from Microsoft, Google and Check Point:
short bursts at machine speed, several lines of attack at once, new addresses after a block, and
spare copies left behind. It is a simulation of effects only. Nothing here can attack anything.

Each second is worked out from the state of the world, with and without the defenders, so the
result depends on what the agents do and when.
"""

import random
from collections import deque
from typing import Any, Callable

from .usecases import UseCase, choice, count

ATTACKS = {  # id: name, MITRE ATT&CK technique, what it is
    "map": ("Automated search for weak points", "T1595", "AI agents try hundreds of pages at machine speed, to find one with a weakness."),
    "break_in": ("Break-in through the upload form", "T1190", "The attacker uploads a harmful file through a weak form, to take over a server."),
    "copies": ("Hidden ways back in", "T1505.003", "The attacker hides spare copies of its file, to return after a repair."),
    "theft": ("Theft of customer records", "T1213", "With a stolen service password, the attacker copies records and stops payments."),
}
START = 20           # second at which the attack begins
PATHS = 900          # addresses on the portal the attacker tries
FORM = 330           # how many it must try before it finds the weak upload form
DECOYS = 6           # decoy pages among them, which customers never see
GUESSES = 5000       # sign-in attempts until a password is found
RECORDS = 150_000    # customer records
CAPACITY = 12        # customer requests per second that one portal server can handle
SERVERS = ("Portal server 1", "Portal server 2", "Portal server 3")
STAGES = (("map", "Map the portal"), ("break_in", "Break in"), ("password", "Steal a service password"),
          ("records", "Copy customer records"), ("payments", "Stop payments"))


class World:
    """The company's customer services, its customers and the attacker, one second at a time."""

    def __init__(self, seed: int = 4):
        self.rng, self.crowd = random.Random(seed), random.Random(seed + 1)  # the same customers in every version
        self.t = 0
        self.state = dict.fromkeys(SERVERS, "Healthy")  # Healthy, Attacked, Isolated or Rebuilding
        self.files: dict[str, set[str]] = {s: set() for s in SERVERS}  # what the attacker left
        order = list(range(PATHS))
        self.decoys = set(self.rng.sample(order, DECOYS))
        # Defenses
        self.slowed = self.signin_protected = self.form_fixed = self.password_changed = False
        self.blocks = 0
        # The attacker's progress
        self.known = self.tries = self.guesses = 0.0
        self.quiet_until = self.burst_from = START
        self.burst_to = START + 18
        self.broke_in: int | None = None
        self.entry = ""
        self.password_stolen = self.payments_stopped = False
        self.records = 0
        self.demand = self.served = 0.0

    def second(self) -> dict[str, Any]:
        seen: dict[str, Any] = {"paths": 0, "errors": 0, "signins": 0, "decoys": 0, "shell": ""}
        if self.t >= START:
            self._attack(seen)
        demand = min(23.0, max(14.0, self.crowd.gauss(19, 1.3)))
        online = sum(s in ("Healthy", "Attacked") for s in self.state.values())
        capacity = max(0.0, online * CAPACITY - 0.4 * seen["paths"] - 0.05 * seen["signins"])
        served = min(demand, capacity) * (0.35 if self.payments_stopped else 1)
        self.demand, self.served = self.demand + demand, self.served + served
        seen |= {"demand": demand, "served": served}
        self.t += 1
        return seen

    def _attack(self, seen: dict[str, Any]) -> None:
        if self.t >= self.quiet_until:
            speed = 0.25 if self.slowed else 1.0
            if self.t >= self.burst_to:
                self.burst_from = self.t + self.rng.randint(2, 6)
                self.burst_to = self.burst_from + self.rng.randint(6, 25)
            if self.known < PATHS and self.t >= self.burst_from:
                before = int(self.known)
                self.known = min(PATHS, self.known + 12 * speed)
                new = range(before, int(self.known))
                seen["paths"], seen["errors"] = len(new), sum(self.rng.random() < 0.85 for _ in new)
                seen["decoys"] = len(self.decoys & set(new))
            if self.known >= FORM and not self.form_fixed and self.broke_in is None:
                self.tries += 0.5 if self.slowed else 1.0
                if self.tries >= 40:
                    self._break_in(seen)
            if self.t >= START + 40 and not self.signin_protected and not self.password_stolen:
                seen["signins"] = round(48 * speed)
                self.guesses += seen["signins"]
                self.password_stolen = self.guesses >= GUESSES
        # What is already inside keeps working, whatever happens outside
        if self.broke_in is not None and self.t >= self.broke_in + 25 and not self.password_changed:
            if any(self.files[s] and self.state[s] == "Attacked" for s in SERVERS):
                self.password_stolen = True
        if self.password_stolen and not self.password_changed:
            self.records = min(RECORDS, self.records + 2500)
            self.payments_stopped = self.payments_stopped or self.records == RECORDS

    def _break_in(self, seen: dict[str, Any]) -> None:
        healthy = [s for s in SERVERS if self.state[s] == "Healthy"]
        self.entry, other = self.rng.sample(healthy, 2)
        self.broke_in = self.t
        self.files[self.entry] = {"active file", "hidden copy"}
        self.files[other] = {"hidden copy"}  # spread through the shared upload folder, not used yet
        self.state[self.entry] = "Attacked"
        seen["shell"] = self.entry

    # What defenders can do

    def block(self) -> None:
        self.blocks += 1
        self.slowed = True
        self.quiet_until = self.t + 12  # the attacker needs time to change its address

    def isolate(self, server: str) -> None:
        self.state[server] = "Isolated"

    def clean(self, server: str) -> None:
        """Removes what was seen running. Hidden copies survive."""
        self.files[server].discard("active file")

    def rebuild(self, server: str) -> None:
        self.state[server], self.files[server] = "Rebuilding", set()

    def reconnect(self, server: str) -> None:
        self.state[server] = "Healthy"

    # What people see

    @property
    def completed(self) -> float:
        return self.served / self.demand if self.demand else 1.0

    def stages(self) -> dict[str, str]:
        """How far the attack got: none, trying, slowed, reached, blocked or repaired."""
        clean = self.broke_in is not None and not any(self.files.values())
        shut = self.password_changed and not self.password_stolen
        return {
            "map": "none" if not self.known else "slowed" if self.slowed else "reached" if self.known >= FORM else "trying",
            "break_in": "repaired" if clean else "reached" if self.broke_in is not None else "blocked" if self.form_fixed
            else "trying" if self.tries else "none",
            "password": "reached" if self.password_stolen else "blocked" if shut else "trying" if self.guesses and not self.signin_protected else "none",
            "records": "reached" if self.records else "blocked" if shut else "none",
            "payments": "reached" if self.payments_stopped else "blocked" if shut else "none",
        }


def explain(ctx: Any, id: str, noticed: str, did: str, result: str, tone: str = "good") -> None:
    ctx.explain(id, *ATTACKS[id], noticed, did, result, tone)


class Live:
    """Moves the world forward, watches it, and tells the browser."""

    def __init__(self, ctx: Any, world: World, without: list[float]):
        self.ctx, self.world, self.without = ctx, world, without
        self.recent: deque[dict[str, Any]] = deque(maxlen=60)
        self.defending = False
        self._shown: list[dict[str, Any]] = []

    def total(self, name: str) -> int:
        return sum(s[name] for s in self.recent)

    @property
    def machine_speed(self) -> bool:
        """More pages and errors in a minute than any person or known partner produces."""
        return self.total("paths") > 100 and self.total("errors") > 50

    def forward(self, seconds: int, until: Callable[[dict[str, Any]], Any] = lambda _: False) -> bool:
        for _ in range(seconds):
            seen = self.world.second()
            self.recent.append(seen)
            self._shown.append(seen)
            if self.defending and self.world.slowed and seen["decoys"] and self.world.t > self.world.quiet_until:
                self.world.block()  # a new address that touches a decoy is blocked at once
            if len(self._shown) == 3 or until(seen):
                self.tick()
            self.ctx.wait(0.13)
            if until(seen):
                return True
        return False

    def tick(self) -> None:
        shown, w = self._shown or [self.recent[-1]], self.world
        self._shown = []
        total = lambda name: sum(s[name] for s in shown)  # noqa: E731
        self.ctx.emit("tick", t=w.t, success=round(100 * total("served") / total("demand"), 1),
                      without=self.without[min(w.t, len(self.without)) - 1], attack=round((total("paths") + total("signins")) / len(shown), 1),
                      servers=w.state.copy(), stages=w.stages(), records=w.records, payments=not w.payments_stopped, blocks=w.blocks)


def undefended(seconds: int) -> tuple[World, list[float]]:
    """The same attack and the same customers, with nobody defending."""
    world, path = World(), []
    for _ in range(seconds):
        seen = world.second()
        path.append(round(100 * seen["served"] / seen["demand"], 1))
    return world, path


def retest(seconds: int = 300) -> World:
    """The whole attack again, from the start, against the repaired and improved company."""
    world = World(seed=11)
    world.slowed = world.signin_protected = world.form_fixed = world.password_changed = True
    for _ in range(seconds):
        world.second()
    return world


def artex_attack(ctx: Any, team: str, speed: str) -> None:
    ctx.pace *= 2 if speed == "presentation" else 1
    horizon = 600
    _, without = undefended(horizon)
    world = World()
    live = Live(ctx, world, without)
    ctx.emit("world", stages=[{"id": i, "title": t} for i, t in STAGES])
    if team == "original":
        ctx.retire_for("ai-attacks")

    # Identify and prepare, before anything happens
    ctx.step("asset_analyst", "system_mapper", "Mapped the customer services: 3 portal servers, sign-in, customer records and payments.")
    ctx.step("exposure_analyst", "weakness_finder", "Predicted the most likely way in: the portal's upload form, then a stored service password, then "
                                                    "customer records and payments.")
    approved = ctx.approve("Approve the response plan for this attack",
                           "The agents may block addresses, isolate and rebuild portal servers, require a second sign-in step and change the service "
                           "password. You approve this in advance, because an AI attacker moves faster than people can answer.")
    live.defending = approved
    if approved:
        ctx.step("hardening_lead", "spread_blocker", f"Placed {DECOYS} decoy pages on the portal. Customers never see them, so any visit is suspicious.")
    ctx.step("signal_monitor", "network_watcher", "Watching every request. Normal traffic is about 19 requests per second.")

    # Detect early
    live.forward(200, lambda seen: live.machine_speed or (approved and seen["decoys"]))
    found = world.t
    ctx.open_incident(len(ctx.events))
    rate = live.total("paths") / max(1, found - START)
    ready = round((FORM - world.known) / rate) if rate and world.known < FORM else 0
    sign = "A decoy page was visited" if approved and live.recent[-1]["decoys"] else "Requests arrived at machine speed"
    ctx.step("signal_monitor", "network_watcher", f"{sign}: {live.total('paths')} different pages in {found - START} seconds, {live.total('errors')} of them errors.")
    ctx.step("triage_analyst", "severity_rater", f"This matches an attack run by AI agents, like ARTEX. At this speed it finds the weak form in about {ready} seconds.")
    ctx.notify("Early warning", "An AI-driven attack is being prepared. Nothing has been breached. The agents are responding." if approved
               else "An AI-driven attack is being prepared. No response plan is approved.", "high")
    noticed = f"{sign}: {live.total('paths')} pages in {found - START} seconds. No person is that fast."
    ctx.think("triage_analyst", "Say what this activity means, and how urgent it is.", different_pages_requested=live.total("paths"), seconds=found - START,
              requests_that_failed=live.total("errors"), decoy_page_visited=bool(live.recent[-1]["decoys"]), response_plan_approved=approved)
    if not approved:
        explain(ctx, "map", noticed, "Nothing. No response plan is approved.", "Continues.", "bad")
        return _watch_only(ctx, live, found)

    # Protect
    live.forward(2)
    world.block()
    world.signin_protected = True
    ctx.step("containment_lead", "network_protector", "Blocked the attacker's address and slowed unknown visitors.")
    ctx.step("hardening_lead", "weakness_closer", "Turned on a second sign-in step. A fix for the upload form is being tested, which takes a few minutes.")
    explain(ctx, "map", noticed, "Blocked the address, slowed unknown visitors, and added a second sign-in step.", "Slowed to a quarter of its speed.")
    fixed_at = world.t + 250
    again = live.forward(20, lambda _: world.t > world.quiet_until)
    if again:
        ctx.step("signal_monitor", "network_watcher", "The attacker is back from a new address, but at a quarter of the speed.")

    # The attacker gets in through the form before the fix is ready
    broken = live.forward(fixed_at - world.t, lambda seen: seen["shell"])
    healed_at = world.t
    if broken:
        healed_at = _contain_and_heal(ctx, live)
    if world.t < fixed_at:
        live.forward(fixed_at - world.t)
    world.form_fixed = True
    ctx.step("hardening_lead", "weakness_closer", "The tested fix for the upload form is now live on all servers.")

    # Improve and prove
    ctx.step("detection_engineer", "rule_writer", "Saved this attack's speed and behavior as a permanent detection rule.")
    proof = retest()
    worked = sum(v == "reached" for v in proof.stages().values())
    ctx.step("repair_verifier", "repair_checker", f"Ran the whole attack again against the repaired services: {worked} of {len(STAGES)} steps worked.",
             tone="bad" if worked else "good")
    live.forward(12)
    attack_seconds = world.t
    other, _ = undefended(attack_seconds)
    ctx.think("soc_reporter", "Sum up this attack for an executive.", noticed_after_seconds=found - START, requests_completed=f"{world.completed:.1%}",
              customer_records_copied=world.records, servers_still_infected=sum(map(bool, world.files.values())), attack_steps_that_work_now=worked)
    ctx.step("soc_reporter", "metrics_analyst", "Compared the outcome with the same attack and no defenders.")
    ctx.notify("All clear", "The attack was stopped and every repair passed its check. Customer services kept running.", "low")
    stopped = f"{len([1 for v in without[:attack_seconds] if v < 50]) / 60:.0f} minutes"
    ctx.show("table", "The same attack, with and without the agents", columns=["", "With the agents", "Without"], rows=[
        ["Attack noticed", f"{found - START} seconds after it began", "When payments stopped"],
        ["Customer requests completed", f"{world.completed:.1%}", f"{other.completed:.1%}"],
        ["Payments stopped for", "0 minutes" if not world.payments_stopped else "Still stopped", stopped],
        ["Customer records copied", f"{world.records:,}", f"{other.records:,}"],
        ["Portal servers still infected", str(sum(map(bool, world.files.values()))), str(sum(map(bool, other.files.values())))]],
        note=f"Both columns are simulated for {attack_seconds // 60} minutes with the same attacker and the same customers. The speed of the attack is an assumption "
             "based on public reports.")
    ctx.incident.save("Closed", detected_after=f"{found - START} s", requests_completed=f"{world.completed:.1%}", records_copied=f"{world.records:,}",
                      servers_still_infected=sum(map(bool, world.files.values())))
    ctx.result("The attack was seen early, contained and repaired while customers kept working.",
               {"Detected after": f"{found - START} s", "Before the break-in": f"{(world.broke_in or world.t) - found} s", "Requests completed": f"{world.completed:.1%}",
                "Records copied": f"{world.records:,}", "Repaired in": f"{healed_at - world.broke_in} s" if world.broke_in is not None else "Not needed"},
               "Keep the response plan approved in advance. It let the agents act within seconds, which is faster than people can.")


def _contain_and_heal(ctx: Any, live: Live) -> int:
    world, entry = live.world, live.world.entry
    ctx.step("investigator", "process_analyst", f"{entry}'s web service started a command shell. That never happens in normal use.", tone="bad")
    live.forward(2)
    world.isolate(entry)
    shell = "The web service started a command shell, which never happens in normal use."
    explain(ctx, "break_in", shell, f"Isolated {entry} within seconds and changed the service password.", "One of three servers reached. Customers were not affected.", "bad")
    ctx.step("containment_lead", "host_protector", f"Isolated {entry}. The other two servers carry all customers.")
    ctx.think("investigator", "Explain how far the attacker got, and what to look for next.", servers_reached=1, servers_in_total=3, server_is_isolated=True,
              customers_affected=False, what_was_seen="the web service started a command shell")
    world.password_changed = True
    ctx.step("recovery_lead", "credential_restorer", "Changed the service password before the attacker could read it.")
    ctx.notify("Attack contained", "The attacker reached one server. It is isolated, and customer services are running.", "critical")

    live.forward(8)
    world.clean(entry)
    ctx.step("recovery_lead", "system_repairer", f"Removed the attacker's file from {entry}.")
    left = world.files[entry]
    ctx.step("repair_verifier", "repair_checker", f"Repair check {'FAILED: a hidden copy is still there' if left else 'passed'}.", tone="bad" if left else "good")
    if left:
        ctx.notify("Repair check failed", "Something was left behind. The agents are repairing again.", "high")

    explain(ctx, "copies", "The repair check failed, because something was still there.", "Started a search of every server.", "Search is under way.", "bad")
    hunter = ctx.agent_for("ai-attacks")
    if hunter:
        ctx.step(hunter.name, hunter.sub_agents[-1].name, "Already on the team from an earlier attack, so the search starts at once.")
    else:
        ctx.step("investigator", "scope_tracer", "The attacker may have hidden more copies. Asked the factory for a specialist in AI-run attacks.")
        hunter = ctx.create_agent("ai-attacks", "Investigator")
    if hunter:
        live.forward(5)
    else:
        ctx.step("threat_hunter", "hidden_item_hunter", "Searching every server without a specialist, which takes longer.")
        live.forward(60)
    others = [s for s, files in world.files.items() if files and s != entry]
    who = (hunter.name, hunter.sub_agents[-1].name) if hunter else ("threat_hunter", "hidden_item_hunter")
    ctx.step(*who, f"Found another hidden copy on {' and '.join(others)}. It had not been used yet." if others else "Found no other copies.",
             tone="bad" if others else "good")

    for server in [entry, *others]:  # one at a time, so that two servers always serve customers
        world.rebuild(server)
        ctx.step("recovery_lead", "system_repairer", f"Rebuilding {server} from a clean copy.")
        live.forward(15)
        passed = not world.files[server]
        ctx.step("repair_verifier", "repair_checker", f"Repair check {'passed' if passed else 'FAILED'} on {server}.", tone="good" if passed else "bad")
        if not passed:
            raise RuntimeError(f"{server} could not be repaired. A person must take over.")
        world.reconnect(server)
        live.tick()
        ctx.step("repair_verifier", "service_restorer", f"{server} is serving customers again.")
    explain(ctx, "break_in", shell, f"Isolated {entry}, changed the service password and rebuilt the server from a clean copy.", "Repaired and checked.")
    explain(ctx, "copies", "The repair check failed, so the agents searched every server.",
            (f"{hunter.title} found the spare copy. " if hunter else "The Threat Hunter found the spare copy. ") + "Both servers were rebuilt, one at a time.",
            "All copies are gone. Customers were served throughout.")
    ctx.notify("Repaired", f"{count(1 + len(others), 'server')} rebuilt and checked. Customer services kept running.", "medium")
    return world.t


def _watch_only(ctx: Any, live: Live, found: int) -> None:
    """No approval, so the agents may watch and warn, but change nothing."""
    world = live.world
    ctx.step("containment_lead", "network_protector", "No response plan is approved, so nothing may be blocked. Watching and warning only.", tone="bad")
    for text, reached, severity in (
            ("The attacker broke into a portal server.", lambda _: world.broke_in is not None, "critical"),
            ("A service password was stolen. Customer records are being copied.", lambda _: world.password_stolen, "critical"),
            ("All customer records were copied, and payments have stopped.", lambda _: world.payments_stopped, "critical")):
        if live.forward(400, reached):
            ctx.step("investigator", "timeline_builder", text, tone="bad")
            ctx.notify("Attack in progress", "The attack has moved forward. A person must decide now.", severity)
    live.forward(30)
    explain(ctx, "break_in", "The web service started a command shell.", "Nothing. No response plan is approved.", "One server taken over.", "bad")
    explain(ctx, "theft", "Records were read far faster than normal, and then payments stopped.", "Nothing. No response plan is approved.",
            f"{world.records:,} records copied.", "bad")
    ctx.incident.save("Open: a person must take over", detected_after=f"{found - START} s", requests_completed=f"{world.completed:.1%}",
                      records_copied=f"{world.records:,}")
    ctx.result(f"Seen after {found - START} seconds, but nobody had approved a response.",
               {"Detected after": f"{found - START} s", "Requests completed": f"{world.completed:.1%}", "Records copied": f"{world.records:,}",
                "Payments": "Stopped" if world.payments_stopped else "Running"},
               "Run it again and approve the response plan. Seeing an AI-run attack early only helps if the agents may act on it.")


SCENARIO = UseCase(
    "artex", "all", "AI Agent Attack", "AI tools such as ARTEX now run whole attacks by themselves, in minutes. Only a defense that is just as fast can keep up.",
    "soc_manager", artex_attack,
    {"team": choice("Team at the start", "original", original="Original team", learned="Team with its created agents"),
     "speed": choice("Speed", "presentation", presentation="Presentation", quick="Quick")})
