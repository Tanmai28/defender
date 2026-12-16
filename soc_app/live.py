"""Live Defense: the agents defend against activity that another program sends to this application.

`attacker_console.py` posts batches of activity records to /ingest. They are synthetic telemetry, as a
sensor would report it, so nothing is really attacked. What is real: the timing, the order and the
content come from outside, the agents react to whatever arrives, and a record that a defense stops is refused.

Records are untrusted. Their own severity, description and "predicted" labels are ignored, and none of
their text goes to an AI model or a phone.

Code decides what is blocked, because it must be instant and predictable. With live AI on, the agents also
assess what is going on, from counts and in our own words. Nothing is ever blocked or allowed because of that.
"""

import ipaddress
import re
import threading
import time
from collections import deque
from typing import Any

from .usecases import UseCase, choice, count

MAX_EVENTS, MAX_BATCHES, MAX_WAITING = 50, 2000, 200
WINDOW = 120  # seconds of activity that count as one pattern
QUIET = 15    # seconds without hostile activity before the agents sum up
KNOWN = {"normal_activity": "Normal activity", "port_scan": "Port scan", "failed_login": "Failed sign-in", "exploit_attempt": "Break-in attempt"}
SERVICES = {"perimeter": "Network edge", "login_page": "Sign-in page", "vpn_login": "VPN sign-in", "internal_app": "Internal application",
            "other": "Other system"}
OUTSIDE = {"perimeter", "login_page", "vpn_login"}  # where an address block works


ATTACKS = {
    "port_scan": ("Port scan", "T1595", "The attacker tries many doors of the network, to find one that is open."),
    "failed_login": ("Password guessing", "T1110", "The attacker tries guessed passwords on many accounts."),
    "exploit_attempt": ("Break-in attempt", "T1190", "The attacker uses a weakness to force a way in."),
    "unknown": ("Unknown attack", "", "Activity that matches no known attack, so no rule exists for it yet."),
}


class Full(Exception):
    """More activity than one session can take."""


def read_record(raw: Any) -> dict[str, str]:
    """Only the fields the agents need, checked. Raises ValueError."""
    if not isinstance(raw, dict):
        raise ValueError("Each event must be an object.")
    text = lambda name: v if isinstance(v := raw.get(name), (str, int)) and re.fullmatch(r"[\w.@-]{1,40}", str(v)) else ""  # noqa: E731
    kind, target = str(text("event_type")), str(text("target"))
    if not kind:
        raise ValueError("Each event needs an event_type of letters, digits and _.")
    return {"kind": kind, "ip": str(ipaddress.ip_address(str(raw.get("source_ip")))), "target": target if target in SERVICES else "other",
            "port": str(text("port")), "user": str(text("username")), "pattern": str(text("signature"))}


class Defense:
    """The defenses that are up, and the state of each service. Decides at once what gets through."""

    def __init__(self, ctx: Any, approved: bool):
        self.ctx, self.approved, self.pace = ctx, approved, ctx.pace
        self.lock = threading.RLock()
        self.arrived = threading.Event()
        self.waiting: deque[list[dict[str, str]]] = deque()
        self.recent: deque[tuple[float, dict[str, str]]] = deque(maxlen=5000)
        self.blocked: set[str] = set()
        self.second_step: set[str] = set()   # services that need a second sign-in step
        self.patterns: set[str] = set()      # unknown patterns that have their own rule
        self.state = dict.fromkeys((s for s in SERVICES if s != "other"), "Working")
        self.infected: set[str] = set()
        self.waves: list[dict[str, int]] = []
        self.batches = self.normal = self.repaired = 0
        self.last_hostile = 0.0
        self.open_wave = False
        self.recorded = self.wave_start = 0

    @property
    def hold_unknown(self) -> bool:
        """A specialist for unknown attacks is on the team, also when it joined a moment ago."""
        return self.approved and self.ctx.agent_for("unknown-attacks") is not None

    # --- Called by the web server, for each batch ---

    def receive(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_EVENTS:
            raise ValueError(f"Send {{\"events\": [...]}} with 1 to {MAX_EVENTS} events.")
        records = [read_record(r) for r in raw]
        with self.lock:
            if self.batches >= MAX_BATCHES or len(self.waiting) >= MAX_WAITING:
                raise Full
            self.batches += 1
            for r in records:
                r["stopped"] = self._stopped_by(r)
                self._count(r)
            stopped = [r for r in records if r["stopped"]]
            first = records[0]
            self.ctx.emit("incoming", time=time.strftime("%H:%M:%S"), what=KNOWN.get(first["kind"], "Unknown pattern"), count=len(records),
                          source=first["ip"], target=SERVICES[first["target"]], stopped=len(stopped), by=stopped[0]["stopped"] if stopped else "", wave=len(self.waves), kind=first["kind"] if first["kind"] in KNOWN else "unknown",
                          service=first["target"])
            self.tick()
            self.waiting.append(records)
        self.arrived.set()
        return {"status": "BLOCKED" if len(stopped) == len(records) else "received", "stopped": len(stopped), "received": len(records),
                **({"by": stopped[0]["stopped"]} if stopped else {})}

    def _stopped_by(self, r: dict[str, str]) -> str:
        if r["target"] in OUTSIDE and r["ip"] in self.blocked:
            return "Blocked address"
        if r["kind"] == "normal_activity":
            return ""
        if r["kind"] == "exploit_attempt" and r["target"] in self.second_step:
            return "Second sign-in step"
        if r["kind"] not in KNOWN and (self.hold_unknown or r["pattern"] in self.patterns):
            return "Unknown pattern held"
        if self.state.get(r["target"]) in ("Isolated", "Rebuilding"):
            return "System isolated"
        return ""

    def _count(self, r: dict[str, str]) -> None:
        now = time.monotonic()
        self.recent.append((now, r))
        if r["kind"] == "normal_activity":
            self.normal += 1
            return
        if not self.open_wave:
            self.waves.append({"hostile": 0, "stopped": 0, "affected": 0})
            self.wave_start = len(self.ctx.events)
            self.open_wave = True
        wave = self.waves[-1]
        self.last_hostile = now
        wave["hostile"] += 1
        wave["stopped"] += bool(r["stopped"])
        if not r["stopped"] and r["target"] not in self.infected and (r["kind"] == "exploit_attempt" or r["kind"] not in KNOWN):
            self.infected.add(r["target"])
            self.state[r["target"]] = "Attacked"
            wave["affected"] += 1

    def tick(self) -> None:
        blocked = len(self.blocked)
        guards = [f"{blocked} address{'' if blocked == 1 else 'es'} blocked"] if blocked else []
        guards += [f"Second sign-in step on {SERVICES[s]}" for s in sorted(self.second_step)]
        guards += ["Unknown patterns are held"] if self.hold_unknown else [f"Rule for {p or 'one unknown pattern'}" for p in sorted(self.patterns)]
        total = lambda name: sum(w[name] for w in self.waves)  # noqa: E731
        self.ctx.emit("tick", hostile=total("hostile"), stopped=total("stopped"), affected=total("affected"), repaired=self.repaired, normal=self.normal,
                      states=self.state.copy(), shields=self.shields(), services={SERVICES.get(k, k): v for k, v in self.state.items()}, guards=guards, waves=[dict(w) for w in self.waves])

    def shields(self) -> dict[str, str]:
        """The defense in front of each service, for the picture."""
        edge = f"{len(self.blocked)} address{'' if len(self.blocked) == 1 else 'es'} blocked" if self.blocked else ""
        return {"perimeter": edge, "login_page": edge, "vpn_login": "Second sign-in step" if "vpn_login" in self.second_step else edge,
                "internal_app": "Unknown activity is held" if self.hold_unknown else "Rule for one pattern" if self.patterns else ""}

    def explain(self, kind: str, noticed: str, did: str, result: str, tone: str = "good") -> None:
        attack, code, what = ATTACKS[kind]
        self.ctx.explain(kind, attack, code, what, noticed, did if self.approved else "Nothing. No response plan is approved.", result, tone)

    def record(self, status: str = "") -> None:
        wave = self.waves[-1]
        self.ctx.incident.save(status, hostile_records=wave["hostile"], stopped=wave["stopped"], systems_reached=wave["affected"],
                               systems_still_affected=len(self.infected))

    # --- The agents' work, in the run's own thread ---

    def say(self, agent: str, sub: str, text: str, tone: str = "") -> None:
        self.ctx.pace = 0 if self.waiting else self.pace  # when more is waiting, the agents hurry
        self.ctx.step(agent, sub, text, tone)

    def change(self, **state: str) -> None:
        with self.lock:
            self.state |= state
            self.tick()

    def watch(self) -> None:
        while True:
            self.ctx.wait(0)  # ends the run when the person presses Stop
            if self.waiting:
                self.handle(self.waiting.popleft())
            elif self.open_wave and time.monotonic() - self.last_hostile > QUIET:
                self.sum_up()
            else:
                self.arrived.wait(0.1)
                self.arrived.clear()

    def seen(self, ip: str, kind: str, field: str) -> set[str]:
        since = time.monotonic() - WINDOW
        with self.lock:
            return {r[field] for t, r in self.recent if t >= since and r["ip"] == ip and r["kind"] == kind and r[field]}

    def handle(self, records: list[dict[str, str]]) -> None:
        hostile = [r for r in records if r["kind"] != "normal_activity"]
        if not hostile:
            return self.say("signal_monitor", "identity_watcher", f"{count(len(records), 'normal sign-in')}. Let through.")
        if self.recorded != len(self.waves):
            self.recorded = len(self.waves)
            self.ctx.open_incident(self.wave_start)
        through = [r for r in hostile if not r["stopped"]]
        if not through:
            self.already_stopped(hostile)
            r = hostile[0]  # guessing from a blocked address still says what comes next
            if r["kind"] == "failed_login" and "vpn_login" not in self.second_step and len(users := self.seen(r["ip"], "failed_login", "user")) >= 4:
                self.guessing(r["ip"], len(users))
            return self.record()
        for ip in dict.fromkeys(r["ip"] for r in through):
            mine = {r["kind"] for r in through if r["ip"] == ip}
            if "port_scan" in mine and len(ports := self.seen(ip, "port_scan", "port")) >= 3:
                self.scan(ip, len(ports))
            if "failed_login" in mine and len(users := self.seen(ip, "failed_login", "user")) >= 4:
                self.guessing(ip, len(users))
        for r in {r["target"]: r for r in through if r["kind"] == "exploit_attempt"}.values():
            self.broken_in(r)
        for r in {r["target"]: r for r in through if r["kind"] not in KNOWN}.values():
            self.unknown(r)
        self.record()

    def already_stopped(self, hostile: list[dict[str, str]]) -> None:
        r = hostile[0]
        if r["stopped"] == "Unknown pattern held":
            guard = self.ctx.agent_for("unknown-attacks")
            who = (guard.name, guard.sub_agents[0].name) if guard else ("threat_hunter", "activity_hunter")
            self.say(*who, f"Recognized {r['pattern'] or 'it'} as activity nobody has seen before, and had it held. Nothing was reached.", "good")
            self.explain("unknown", "The specialist agent saw that it is neither normal nor known.", "Held it before it arrived.", "Stopped. Nothing was reached.")
            self.alert("Unknown attack stopped", "A new kind of attack was held before it reached anything.", "medium")
        elif r["kind"] == "exploit_attempt":
            how = "its address was already blocked" if r["stopped"] == "Blocked address" else "the second sign-in step was already on"
            self.say("containment_lead", "account_protector", f"The break-in attempt on the {SERVICES[r['target']]} failed, because {how}.", "good")
            self.explain("exploit_attempt", "It was predicted from the port scan and the password guessing." if r["stopped"] != "Blocked address"
                         else "The same address had attacked before.", "The defense was already up: " + r["stopped"].lower() + ".", "Stopped. Nothing was reached.")
            self.alert("Predicted attack stopped", "The break-in came as predicted, and the defense was ready. Nothing was reached.", "high")
        else:
            self.say("containment_lead", "network_protector", f"Stopped {count(len(hostile), 'more record')} from {r['ip']}. {r['stopped']}.", "good")
            if r["kind"] in ATTACKS:
                self.explain(r["kind"], "The address was already known from an earlier step.", "Refused everything from it.", "Stopped at the edge.")

    def alert(self, title: str, message: str, severity: str) -> None:
        self.ctx.notify(title, message, severity)

    def block(self, ip: str) -> None:
        if self.approved:
            with self.lock:
                self.blocked.add(ip)
                self.tick()

    def scan(self, ip: str, ports: int) -> None:
        self.block(ip)  # act first, explain after
        self.ctx.think("triage_analyst", "Say what this activity means.", pattern="The defense rules treat this as the first step of an attack", different_ports_tried=ports, sources=1,
                       sign_ins_attempted="none", source_is_blocked=self.approved)
        self.say("signal_monitor", "network_watcher", f"{ip} tried {ports} different ports within seconds. Someone is looking for a way in.")
        self.say("triage_analyst", "severity_rater", "Each probe alone is minor. Together they are the first step of an attack. Password guessing usually follows.")
        if self.approved:
            self.say("containment_lead", "network_protector", f"Blocked {ip} at the network edge.", "good")
        self.explain("port_scan", f"One address tried {ports} different ports within seconds. Customers use one.", "Blocked the address at the network edge.",
                     "Blocked before anything was reached." if self.approved else "Continues.", "good" if self.approved else "bad")
        self.alert("Early warning", "Someone is looking for a way in. Nothing has been breached.", "medium")

    def guessing(self, ip: str, users: int) -> None:
        ready = "vpn_login" in self.second_step  # from an earlier attack
        if self.approved:
            with self.lock:
                self.second_step.add("vpn_login")
        self.block(ip)
        self.ctx.think("exposure_analyst", "Predict what the attacker tries next.", accounts_with_failed_sign_ins=users,
                       port_scan_seen_before=any(r["kind"] == "port_scan" for _, r in list(self.recent)), ways_in_from_outside=["sign-in page", "VPN sign-in"],
                       vpn_has_second_sign_in_step=self.approved)
        self.say("signal_monitor", "identity_watcher", f"{ip} failed to sign in to {users} different accounts. That is password guessing.", "bad")
        self.say("exposure_analyst", "weakness_finder", "Prediction: the next step is a break-in through the VPN sign-in, the only way in from outside that accepts these accounts.")
        if self.approved:
            self.say("containment_lead", "account_protector", f"Blocked {ip}.", "good")
            self.say("hardening_lead", "weakness_closer", "The VPN already has a second sign-in step, from the last attack." if ready
                     else "Turned on a second sign-in step for the VPN, before the attack gets there.", "good")
        self.explain("failed_login", f"One address failed to sign in to {users} different accounts.",
                     "Blocked the address and predicted a break-in through the VPN. " + ("A second sign-in step was already on there." if ready
                     else "Added a second sign-in step there."),
                     "No account was opened." if self.approved else "Continues.", "good" if self.approved else "bad")
        self.alert("Attack predicted", "Password guessing was detected. A break-in attempt is expected next"
                   + (", and the defense is ready." if self.approved else ". No response plan is approved."), "high")

    def broken_in(self, r: dict[str, str]) -> None:
        target, name = r["target"], SERVICES[r["target"]]
        self.explain("exploit_attempt", "It got through, and the system then behaved in a way it never does.", f"Isolated the {name}. Its standby copy serves the users.",
                     "One system reached. Repair is under way." if self.approved else "One system breached.", "bad")
        self.ctx.think("investigator", "Explain how serious this break-in is, and what the attacker may try next.", system=name, warning_signs_before_it=False,
                       system_is_isolated=self.approved, users_work_on_standby_copy=self.approved)
        if not self._contain(target, f"A break-in on the {name} succeeded, with no warning signs before it."):
            return
        with self.lock:
            self.second_step.add(target)
        self.block(r["ip"])
        self.say("hardening_lead", "weakness_closer", f"Turned on a second sign-in step for the {name}, so the same attack fails next time.", "good")
        self._heal(target)
        self.explain("exploit_attempt", "It got through, and the system then behaved in a way it never does.",
                     f"Isolated the {name}, rebuilt it from a clean copy, and added a second sign-in step.", "Repaired and checked. The same attack now fails.")

    def unknown(self, r: dict[str, str]) -> None:
        target, pattern = r["target"], r["pattern"] or "an unnamed pattern"
        noticed = "It matched neither normal behavior nor any known attack."
        self.explain("unknown", noticed, f"Isolated the {SERVICES[target]}, and asked the factory to create a specialist agent.",
                     "One system reached. Repair is under way." if self.approved else "One system breached.", "bad")
        if not self._contain(target, f"Activity on the {SERVICES[target]} matches no known attack and no normal behavior: {pattern}."):
            return
        self.ctx.think("investigator", "Explain why this is serious although nobody knows what it is.", system=SERVICES[target],
                       matches_known_attack=False, matches_normal_activity=False, system_is_isolated=True, users_work_on_standby_copy=True)
        self.say("investigator", "scope_tracer", "Nobody on the team covers unknown patterns. Asked the factory for a specialist.")
        self.ctx.pace = self.pace
        guard = self.ctx.create_agent("unknown-attacks", "Investigator")
        with self.lock:
            self.patterns.add(r["pattern"])
            self.tick()
        if guard:
            self.say(guard.name, guard.sub_agents[0].name, "On duty. Anything that is neither normal nor known is now held first and checked after.", "good")
        else:
            self.say("detection_engineer", "rule_writer", f"Wrote a rule for {pattern} only. The next unknown pattern can still get in.")
        self._heal(target)
        self.explain("unknown", noticed, f"Isolated the {SERVICES[target]} and rebuilt it. "
                     + (f"Created a new agent, {guard.title}, to catch the next one." if guard else "Wrote a rule for this one pattern."), "Repaired and checked.")

    def _contain(self, target: str, what: str) -> bool:
        if self.approved:
            self.change(**{target: "Isolated"})
        self.say("investigator", "process_analyst", what, "bad")
        if self.approved:
            self.say("containment_lead", "host_protector", f"Isolated the {SERVICES[target]}. Its standby copy serves the users.", "good")
            self.alert("Attack contained", "One system was reached. It is isolated, and users are working on its standby copy.", "critical")
        else:
            self.say("containment_lead", "host_protector", "No response plan is approved, so nothing may be changed. A person must act.", "bad")
            self.alert("A person is needed", "A system was breached, and the agents may not respond.", "critical")
        return self.approved

    def _heal(self, target: str) -> None:
        name = SERVICES[target]
        self.change(**{target: "Rebuilding"})
        self.say("recovery_lead", "system_repairer", f"Rebuilding the {name} from a clean copy.")
        with self.lock:
            self.infected.discard(target)
        if target in self.infected:
            raise RuntimeError(f"The {name} could not be repaired. A person must take over.")
        self.say("repair_verifier", "repair_checker", f"Repair check passed on the {name}.", "good")
        with self.lock:
            self.repaired += 1
        self.change(**{target: "Working"})
        self.say("repair_verifier", "service_restorer", f"The {name} is back in service.", "good")
        self.alert("Repaired", "The affected system was rebuilt, checked and returned to service.", "medium")

    def sum_up(self) -> None:
        with self.lock:
            self.open_wave = False
            wave, number = self.waves[-1], len(self.waves)
        share = f"{wave['stopped']} of {wave['hostile']} hostile records stopped, {count(wave['affected'], 'system')} reached"
        self.say("soc_reporter", "metrics_analyst", f"Attack {number} has gone quiet: {share}.")
        self.ctx.think("soc_reporter", "Sum up this attack for an executive.", attack_number=number, hostile_records=wave["hostile"],
                       stopped=wave["stopped"], systems_reached=wave["affected"], systems_repaired_so_far=self.repaired, services_still_affected=len(self.infected),
                       previous_attack=self.waves[-2] if number > 1 else "none")
        if number > 1:
            before = self.waves[-2]
            rate = lambda w: round(100 * w["stopped"] / w["hostile"])  # noqa: E731
            self.say("soc_reporter", "lesson_recorder", f"The share stopped went from {rate(before)}% to {rate(wave)}%, with the defenses kept from the last attack.")
        if self.infected:
            self.alert("Still at risk", "The attack went quiet, but a breached system has not been repaired.", "critical")
            return self.record("Open: a person must repair the affected systems")
        self.say("signal_monitor", "network_watcher", "Every service is working. All defenses stay up, and monitoring continues.", "good")
        self.alert("All clear", "The attack has gone quiet and every service is working. Monitoring continues.", "low")
        self.say("soc_reporter", "lesson_recorder", f"The full record is saved as {self.ctx.incident.id}.")
        self.record("Closed")


def live_defense(ctx: Any, team: str) -> None:
    if team == "original":
        ctx.retire_for("unknown-attacks")
    ctx.step("asset_analyst", "system_mapper", "Mapped what can be attacked: the network edge, the sign-in page, the VPN sign-in and the internal application.")
    approved = ctx.approve("Approve the response plan for live attacks",
                           "The agents may block addresses, require a second sign-in step, and isolate and rebuild a system that was reached. You approve this in "
                           "advance, because the attack will not wait for an answer.")
    defense = Defense(ctx, approved)
    defense.tick()
    ctx.step("sensor_manager", "sensor_checker", "The sensors report. Ready to receive activity.")
    ctx.defense = defense  # from now on, /ingest accepts records
    ctx.step("signal_monitor", "network_watcher", "Watching. Start the attack whenever you like." if approved
             else "Watching only. No response plan is approved, so nothing will be stopped.")
    defense.watch()


LIVE = UseCase("live", "all", "Live Defense", "The attack comes from a separate program, in any order and at any time. The agents don't know what is coming.",
               "soc_manager", live_defense,
               {"team": choice("Team at the start", "original", original="Original team", learned="Team with its created agents")})
