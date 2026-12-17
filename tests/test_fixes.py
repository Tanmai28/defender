"""Tests for the second half of the page-by-page fixes (FIXES.md): accounts that prove themselves, questions only an owner can
answer, small findings that add up, one browser at several addresses, interrupted cases, what a case starts from, attacks that
no rule names, reviewed rules that a restart does not lose, a source that stops sending, and what a created agent was worth.
Nothing here calls an AI model or a phone.
"""

import json
import time
from types import SimpleNamespace

from infra.portal import totp
from soc_app.detection import SILENT_RULE, Detector
from soc_app.real import CaseDesk, RealEnvironment
from soc_app.runs import Company as SocCompany, RuleDraft, Run
from soc_app.supervisor import NAMELESS, Supervisor, nameless, shape
from soc_app.ueba import ASK_ADDRESSES, ASK_TOTAL, BROWSER_RISK
from soc_factory.models import Review
from soc_factory.scripted import answer, calls, report, scripted, sub_report
from soc_factory.soc import FEW_TASKS, MAX_CALLS, SOC
from tests.test_brain import Brain, Door, iso
from tests.test_infra import ATTACKER, OTHER, Company

ADDRESSES = ("127.0.0.71", "127.0.0.72", "127.0.0.73", "127.0.0.74")


class Proving(Brain):
    def forced(self) -> tuple[str, str, dict]:
        """A customer who signed in from a new place and was made to prove it."""
        self.approve()
        name, password, home = self.customer()
        for _ in range(3):
            self.browse_in(name, password, home)
        self.think()
        self.browse_in(name, password, ATTACKER)
        self.think()
        check = self.behavior.overview()["checks"][0]
        self.assertEqual((check["status"], check["forced"], check["address"]), ("waiting", "done", ATTACKER))
        return name, password, check

    def test_an_owner_who_passes_the_second_step_settles_the_question_alone(self):
        name, password, check = self.forced()
        cookies: dict = {}
        self.assertEqual(self.browse_in(name, password, ATTACKER, cookies), "/second-step")
        self.detect()
        self.assertEqual(self.behavior.proven(), [])  # the password alone is what a thief has too
        self.ask("POST", "/second-step", {"code": totp(self.secrets["customers"][name]["totp"])}, cookies=cookies)
        self.detect()
        self.behavior.proven_at = 0.0
        self.assertEqual(self.behavior.proven(), [check["id"]])
        settled = self.behavior.overview()["checks"][0]
        self.assertEqual(settled["status"], "proven")
        self.assertIn("passed the second step", settled["outcome"])
        self.assertEqual(self.browse_in(name, password, ATTACKER), "/account")  # the extra step is lifted
        self.assertEqual([a["outcome"] for a in self.actions() if a["action"] == "clear_recheck"], ["done"])

    def test_a_password_proves_nothing_after_the_step_was_lifted_for_another_reason(self):
        name, password, _ = self.forced()
        self.controls.call("portal", "clear_recheck", {"user": name, "reason": "test"})
        self.assertEqual(self.browse_in(name, password, ATTACKER), "/account")
        self.detect()
        self.assertEqual(self.behavior.proven(), [])
        self.assertEqual(self.behavior.overview()["checks"][0]["status"], "waiting")

    def test_an_address_in_an_attack_never_settles_its_own_question(self):
        name, password, _ = self.forced()
        cookies: dict = {}
        self.browse_in(name, password, ATTACKER, cookies)
        self.ask("POST", "/second-step", {"code": totp(self.secrets["customers"][name]["totp"])}, cookies=cookies)
        self.ask("GET", "/admin-backup/")  # a decoy: the address is in a campaign now
        self.detect()
        self.assertEqual(self.behavior.proven(), [])


class Noticing(Brain):
    def test_a_person_is_asked_about_an_address_only_where_an_owner_can_know(self):
        def ask(rule: str, address: str) -> int:
            self.behavior.ask_about_alert({"id": f"ALR-{rule}-{address}", "rule": rule, "name": "x", "key": address, "subjects": [f"address:{address}"]},
                                          {"confidence": 50})
            return len(self.behavior.overview()["checks"])
        self.assertEqual(ask("DET-109", ADDRESSES[0]), 0)  # what the shield saw is the SOC's to judge
        for n in range(ASK_ADDRESSES):
            self.assertEqual(ask("DET-003", ADDRESSES[n]), n + 1)
        self.assertEqual(ask("DET-003", ADDRESSES[ASK_ADDRESSES]), ASK_ADDRESSES)  # not a question about every address

    def test_small_findings_about_an_account_add_up_to_a_check(self):
        name, password, home = self.customer()
        self.browse_in(name, password, home)
        self.think()
        for n in range(3):
            self.assertEqual(self.behavior.overview()["checks"], [])
            self.behavior.raise_(name, "rare_action", 22, f"finding {n}", username=name, address=home)
        self.assertGreaterEqual(self.behavior.risk(name), ASK_TOTAL)
        self.behavior.step()
        checks = self.behavior.overview()["checks"]
        self.assertEqual([c["username"] for c in checks], [name])
        self.assertIn("add up", checks[0]["context"]["why"])

    def test_a_risky_browser_does_not_start_clean_at_its_next_address(self):
        def seen(n: int, address: str, browser: str) -> None:
            self.behavior.learn({"id": 900000 + n, "time": iso(time.time()), "client_address": address, "client_id": browser, "username": "", "kind": "request",
                                 "component": "gateway", "path": "/", "status": 200, "data": {"user_agent": "x"}})
        seen(1, ADDRESSES[0], "b" * 32)
        seen(2, ADDRESSES[1], "c" * 32)
        self.behavior.add_risk(ADDRESSES[0], BROWSER_RISK + 10)
        seen(3, ADDRESSES[2], "b" * 32)
        seen(4, ADDRESSES[3], "c" * 32)
        found = [(a["entity"], a["kind"]) for a in self.behavior.overview()["anomalies"]]
        self.assertEqual(found, [(ADDRESSES[2], "same_browser")])  # not the browser whose earlier address was no risk
        self.assertGreaterEqual(self.behavior.risk(ADDRESSES[2]), 19)
        self.assertEqual({b["browser"][0]: b["count"] for b in self.behavior.overview()["browsers"]}, {"b": 2, "c": 2})


class Volume(Brain):
    def history(self, quiet_now: bool) -> None:
        """Two and a half hours of a source that always sends, written as the collector would have received it."""
        now = time.time()
        rows = [{"time": iso(now - 600 * piece - 30 - n), "component": "records", "kind": "request", "uid": f"v-{piece}-{n}", "path": "/customers"}
                for piece in range(1 if quiet_now else 0, 15) for n in range(30)]
        self.store.add(rows)
        with self.store.lock, self.store.db:
            for row in rows:
                _, piece, n = row["uid"].split("-")
                self.store.db.execute("UPDATE events SET received = ? WHERE uid = ?", (now - 600 * int(piece) - 30 - int(n), row["uid"]))

    def test_a_source_that_is_alive_but_stopped_sending_is_an_alert_and_is_over_when_it_sends_again(self):
        self.history(quiet_now=True)
        self.assertEqual(self.detector.check_volumes(), [])  # this SOC only just began to listen itself
        self.detector.watching_since -= 3600
        for kind, path in (("heartbeat", ""), ("request", "/_control/status")):  # alive, and it answers the SOC: still nothing said
            self.store.add([{"time": iso(time.time()), "component": "records", "kind": kind, "uid": f"alive-{kind}", "path": path}])
        self.assertEqual(self.detector.check_volumes(), ["records"])
        found = [a for a in self.detector.alerts() if a["rule"] == SILENT_RULE["id"]]
        self.assertEqual([a["key"] for a in found], ["records"])
        self.assertIn("usually sends about 30", found[0]["explanation"])
        self.store.add([{"time": iso(time.time()), "component": "records", "kind": "request", "uid": "again", "path": "/customers"}])
        self.detector.volumes_at = 0.0
        self.assertEqual(self.detector.check_volumes(), [])
        self.detector.check_sensors()
        self.assertEqual([a["status"] for a in self.detector.alerts() if a["rule"] == SILENT_RULE["id"]], ["over"])

    def test_a_steady_or_unknown_source_raises_nothing(self):
        self.history(quiet_now=False)
        self.detector.watching_since -= 3600
        self.assertEqual(self.detector.check_volumes(), [])
        self.assertFalse(self.store.volumes()["portal"]["steady"])


class Nameless(Brain):
    """Attacks that only behavior analytics noticed become a gap, and the rule for it passes a person, whenever they come."""

    def strangers(self) -> None:
        for address in ADDRESSES:
            for n in range(6):
                self.ask("GET", f"/nothing/{n}", source=address)
        name, password, home = self.customer()
        self.browse_in(name, password, home)
        self.detect()
        for address in ADDRESSES:
            self.detector.unlike_customers(address, {}, [], 6, 0)

    def draft(self, **changes) -> RuleDraft:
        return RuleDraft(**{"name": "Pages that do not exist, one after another", "kind": "threshold", "component": "gateway", "event_kind": "request",
                            "key": "client_address", "at_least": 5, "within": 120, "distinct": "", "statuses": [404], "flag": "", "severity": "medium",
                            "technique": "T1595.003", "stage": "reconnaissance", "why": "Customers follow links.", **changes})

    def run_rule(self, *replies) -> Run:
        company = SocCompany(self.settings.state / "created.json")
        run = Run(company, "rule", "a rule", True, {"component": "gateway", "kind": "request", "gap": NAMELESS, "requested_by": "A person"}, 0, None)
        run.real = {"store": self.store, "detector": self.detector, "responder": self.responder, "metrics": self.metrics,
                    "llm": scripted(list(replies)), "reviewer": scripted([answer(Review(approved=True, issues=[]))])}
        run.start()
        return run

    def test_attackers_no_rule_names_are_a_gap_described_in_numbers_only(self):
        supervisor = Supervisor(self.store, self.detector, SocCompany(self.settings.state / "created.json"), lambda *_: None, lambda: [], self.activity, self.metrics)
        self.assertNotIn(NAMELESS, [g["id"] for g in supervisor.gaps()])
        self.strangers()
        self.store.add([{"time": iso(time.time()), "component": "gateway", "kind": "shield", "client_address": ADDRESSES[0], "uid": "shield-1"}])
        self.assertNotIn("kind:gateway/shield", [g["id"] for g in supervisor.gaps()])  # DET-109 watches it in code
        self.assertEqual(nameless(self.store), set(ADDRESSES))
        self.assertIn(NAMELESS, [g["id"] for g in supervisor.gaps()])
        facts = shape(self.store, "gateway", "request", nameless(self.store))
        self.assertEqual((facts["addresses"], facts["refusing_answers"]), (4, {404: 24}))
        self.assertNotIn(404, facts["everyone_else"]["refusing_answers"])
        self.assertNotIn("/nothing", json.dumps(facts))  # never a value the sender chose

    def test_a_reviewed_rule_waits_for_a_person_and_a_restart_does_not_lose_it(self):
        self.strangers()
        bad = self.draft(kind="match", statuses=[], at_least=1, within=0)  # every request: code refuses it before any replay
        run = self.run_rule(answer(bad), answer(self.draft()))
        self.assertTrue(self.until(lambda: run.status == "waiting", 20), run.events[-3:])
        replay = next(e for e in run.events if e["type"] == "replay")["figures"]
        self.assertGreaterEqual(replay["on_addresses_in_an_attack"], 4)
        self.assertEqual((replay["on_customers"], replay["on_unknown_senders"]), (0, 0))
        run.stop()  # the application is closed while the question is open
        self.assertTrue(self.until(lambda: not run.active))
        again = Detector(self.store)
        kept = again.reviewed()
        self.assertEqual([(r["id"], r["gap"], r["status"]) for r in kept], [("DET-S01", NAMELESS, "waiting")])
        self.assertEqual(kept[0]["rule"]["where"], {"component": "gateway", "kind": "request", "status": [404]})
        self.assertFalse(any(r.id == "DET-S01" for r in again.rules))  # kept is not turned on

    def test_a_no_in_time_is_final(self):
        self.strangers()
        run = self.run_rule(answer(self.draft()))
        self.assertTrue(self.until(lambda: run.status == "waiting", 20))
        self.assertTrue(run.answer(run.asks_about("DET-S01:"), False))
        self.assertTrue(self.until(lambda: not run.active))
        self.assertEqual(self.detector.reviewed(), [])
        self.assertEqual(self.detector.reviewed("DET-S01")["status"], "denied")


class Deciding(Door):
    def test_a_kept_rule_is_decided_on_the_detection_page_by_a_signed_in_person(self):
        rule = next(r for r in self.detector.rules if r.id == "DET-003")
        for ident in ("DET-S01", "DET-S02"):
            self.detector.keep_reviewed(type(rule)(**{**{k: getattr(rule, k) for k in type(rule).__dataclass_fields__}, "id": ident, "name": "Kept rule"}),
                                        "kind:portal/x", "detail", "Written by a, reviewed by b")
        path = "/api/detection/rules/DET-S01"
        self.assertEqual(self.call("POST", path, {"approve": True})[0], 401)
        self.assertEqual(self.call("POST", path, {"approve": "yes"}, self.cookie)[0], 400)
        self.assertEqual([r["id"] for r in self.call("GET", "/api/detection", None, self.cookie)[1]["reviewed"]], ["DET-S01", "DET-S02"])
        status, said = self.call("POST", path, {"approve": True}, self.cookie)
        self.assertEqual(status, 200, said)
        self.assertIn("shadow", said["text"])
        self.assertEqual(next(r for r in self.detector.rules if r.id == "DET-S01").status, "shadow")  # never active at once
        self.assertEqual(self.call("POST", path, {"approve": True}, self.cookie)[0], 400)  # once
        self.assertEqual(self.call("POST", "/api/detection/rules/DET-S02", {"approve": False}, self.cookie)[0], 200)
        self.assertFalse(any(r.id == "DET-S02" for r in self.detector.rules))
        self.assertEqual(self.detector.reviewed(), [])
        deployed = [a for a in self.actions() if a["action"] == "deploy_detection_rule"]
        self.assertEqual([(a["target"], a["approved_by"]) for a in deployed], [("DET-S01", "person")])


class Working(Brain):
    def campaign(self) -> str:
        self.ask("GET", "/admin-backup/")
        self.spray()
        self.think()
        return self.detector.campaigns()[0]["id"]

    def test_a_case_cut_off_by_a_stop_is_marked_and_taken_up_once(self):
        campaign = self.campaign()
        opened: list[str] = []

        def open_case(ident: str) -> SimpleNamespace:
            opened.append(ident)
            return SimpleNamespace(id=f"run-{len(opened)}", active=True, status="running", kind="realcase", target=ident, stop=lambda: None)
        self.detector.set_campaign(campaign, "investigating", "run-0")
        desk = CaseDesk(self.store, self.detector, self.responder, open_case)  # the SOC starts again
        self.assertEqual(desk.interrupted(), [campaign])
        self.assertEqual(self.detector.campaign(campaign)["status"], "interrupted")
        self.assertEqual(opened, [])  # automatic cases are off: marking it opens nothing
        desk.set_auto(True)
        self.assertEqual(desk.auto(), [campaign])
        self.assertEqual(desk.interrupted(), [])  # it is being worked
        self.detector.set_campaign(campaign, "interrupted", "run-1")
        desk.cases.clear()
        self.assertEqual(desk.auto(), [])  # only once: after that a person opens it

    def test_agents_take_alerts_that_stay_unclear_only_when_a_person_says_so(self):
        self.detector.unlike_customers(OTHER, {}, [], 5, 0)  # medium, and rated not clear
        ident = self.detector.campaigns()[0]["id"]
        with self.store.lock, self.store.db:
            number = self.store.db.execute("SELECT id FROM alerts").fetchone()[0]
            self.store.db.execute("INSERT INTO verdicts (alert, number, time, verdict, confidence, risk, reasons, updated) VALUES (?, 1, '', 'unsure', 50, 10, '[]', 0)",
                                  (number,))
        opened: list[str] = []
        desk = CaseDesk(self.store, self.detector, self.responder,
                        lambda c: opened.append(c) or SimpleNamespace(id="r", active=True, status="running", kind="realcase", target=c, stop=lambda: None))
        desk.set_auto(True)
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE alerts SET created = created - 3600")
        self.assertEqual(desk.auto(), [])  # below high severity, and nobody asked for more
        self.assertTrue(desk.set_auto(True, True)["unclear"])
        self.assertEqual(desk.auto(), [ident])
        self.assertTrue(desk.set_auto(True)["unclear"])  # the choice stays when it is not named

    def case(self, main: list, lookup: list) -> tuple:
        campaign = self.campaign()
        env = RealEnvironment(campaign, self.store, self.detector, self.responder, SimpleNamespace(is_set=lambda: False, wait=lambda *_: False), parts={})
        company = SocCompany(self.settings.state / "created.json")
        big, small = scripted(main), scripted(lookup)
        return SOC(big, company.charter, company.specs, env, lambda *_: False, log=lambda _: None, lookup=small).handle(campaign), big, small

    def test_lookups_go_to_the_small_model_and_each_phase_has_a_cap(self):
        ask = ("system_mapper", {"task": "Describe the Portal."})
        look = ("get_asset", {"name": "portal"})
        lookups = [calls(*[look] * (MAX_CALLS + 2)), sub_report("Seen.", ["E1"])] + [sub_report("Again.", ["E1"])] * (FEW_TASKS - 1)
        case, big, small = self.case([calls(*[ask] * (FEW_TASKS + 1)), report("undetermined", "high", "Not sure.", ["E1"], "human")], lookups)
        self.assertEqual(case.status, "needs_human")
        self.assertEqual((len(case.reports[0]["sub_agents"]), len(case.evidence)), (FEW_TASKS, MAX_CALLS))
        self.assertEqual((len(big.models[0].client.requests), len(small.models[0].client.requests)), (2, FEW_TASKS + 1))
        refused = [e["reason"] for e in case.audit if e["event"] == "tool_refused"]
        self.assertEqual(len(refused), 2)
        self.assertIn("No more tool calls", refused[0])

    def test_a_case_starts_from_what_the_soc_already_worked_out(self):
        campaign = self.campaign()
        parts = {"verifier": self.verifier, "behavior": self.behavior, "predictor": self.predictor}
        env = RealEnvironment(campaign, self.store, self.detector, self.responder, SimpleNamespace(is_set=lambda: False, wait=lambda *_: False), parts=parts)
        alert = env.alerts[campaign]
        self.assertIn("DET-001", [v["rule"] for v in alert["verdicts"]])
        self.assertGreater(alert["risk_now"][ATTACKER], 0)
        self.assertTrue(alert["steps_seen"] and alert["likely_next"])
        self.assertIn("W-WEAK-PASSWORD", alert["open_weak_points"])
        bare = RealEnvironment(campaign, self.store, self.detector, self.responder, SimpleNamespace(is_set=lambda: False, wait=lambda *_: False), parts={})
        self.assertNotIn("verdicts", bare.alerts[campaign])  # a case opens without them too

    def test_what_a_created_agent_was_worth_is_counted_from_the_record(self):
        since = iso(time.time() - 60)
        self.assertIn("No case", self.activity.worth("Upload Specialist", since)["advice"])
        for n in range(5):
            self.activity.record("Triage Analyst", "took_over", campaign=f"CMP-{n}")
        unused = self.activity.worth("Upload Specialist", since)
        self.assertTrue(unused["unused"])
        self.assertIn("Not used in any of the 5", unused["advice"])
        self.activity.record("Upload Specialist", "took_over", campaign="CMP-1")
        self.activity.record("Upload Specialist", "tool", campaign="CMP-1", tool="search_logs")
        used = self.activity.worth("Upload Specialist", since)
        self.assertEqual((used["cases"], used["tools"], used["unused"]), (1, 1, False))

    def test_techniques_tried_in_rounds_are_counted_caught_or_missed(self):
        ident = self.arena.start("Round")["id"]
        truth = [{"time": iso(time.time()), "action": "a1", "stage": "reconnaissance", "technique": "T1595.003", "source_address": ATTACKER,
                  "target": "/admin-backup/", "result": "success"},
                 {"time": iso(time.time()), "action": "a2", "stage": "discovery", "technique": "T1046", "source_address": OTHER, "target": "no sensor", "result": "success"}]
        self.ask("GET", "/admin-backup/")
        self.think()
        self.arena.end(ident)
        self.assertEqual(self.arena.techniques(), {})  # nothing is claimed before the attacker's log is there
        self.arena.upload(ident, "\n".join(map(json.dumps, truth)))
        found = self.arena.techniques()
        self.assertEqual({k: (v["actions"], v["caught"]) for k, v in found.items()}, {"T1595.003": (1, 1), "T1046": (1, 0)})
        with self.store.lock, self.store.db:  # a round scored before techniques were counted, whose list of actions was cut
            score = json.loads(self.store.db.execute("SELECT score FROM rounds").fetchone()[0])
            del score["by_technique"]
            self.store.db.execute("UPDATE rounds SET score = ?", (json.dumps({**score, "actions": score["actions"][:1]}),))
        self.assertEqual(self.arena.techniques(), found)
        self.assertEqual(self.arena.overview()["rounds"][0]["score"]["caught"], 1)  # the rest of the score is as it was


class Polls(Company):
    def test_the_socs_own_status_questions_are_not_logged_and_everyone_elses_are(self):
        self.assertEqual(self.control("portal", "status")[0], 200)
        self.assertEqual(self.control("gateway", "status")[0], 200)
        self.assertEqual(self.control("portal", "status", token="wrong")[0], 403)
        self.assertTrue(self.eventually("portal", "request"))
        self.assertEqual([e["status"] for e in self.log("portal", "request") if e["path"] == "/_control/status"], [403])
        self.assertEqual([e for e in self.log("gateway_admin") if e.get("path") == "/status"], [])
