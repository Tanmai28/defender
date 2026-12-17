"""Tests for cases on the real infrastructure: the hand-written agent team, worked by the real runtime, with real tools on
the real infrastructure. The model's replies are scripted, so nothing here calls Azure or a phone. The script decides
what the agents ask for; everything they get back, and everything that happens, is real.
"""

import http.client
import json
import threading
import time
import unittest
from pathlib import Path

from infra.host_sensor import HostSensor
from infra.setup import WEAK_PASSWORD
from soc_factory.scripted import Script, scripted
from soc_app.real import CaseDesk
from soc_app.runs import Company as SocCompany
from soc_app.server import App, Server
from soc_app.telemetry import Telemetry
from tests.test_infra import ATTACKER, OTHER
from tests.test_response import Responding

RULE = "Upload name that climbs out of the upload folder"


def attack_script() -> list:
    """The team works the campaign. The first repair misses the planted file, so the check fails and a second round follows."""
    s = Script()
    s.agent("undetermined", "high", "The Portal faces customers and holds the password to the critical Records/Payments API.", "exposure_analyst",
            ("system_mapper", "Describe the Portal and the Payments systems.", "Portal is high, Records/Payments API critical.",
             [("get_asset", {"name": "portal"}), ("list_assets", {"department": "Payments"})]),
            ("identity_mapper", "Describe j.doe.", "A staff account.", [("get_asset", {"name": "j.doe"})]))
    s.agent("undetermined", "high", "Several planted weak points are open on the Portal.", "sensor_manager",
            ("weakness_finder", "List weak points on the Portal.", "Upload, diagnostics and sign-in weaknesses are open.",
             [("list_weaknesses", {"target": "portal"})]),
            ("lesson_reviewer", "Report earlier lessons.", "None yet.", [("get_lessons", {})]))
    s.agent("undetermined", "high", "Every sensor is reporting.", "signal_monitor",
            ("sensor_checker", "Which sensors are silent?", "None.", [("check_sensors", {})]))
    s.agent("suspicious", "high", "One address sent far more than customers do.", "triage_analyst",
            ("network_watcher", f"Compare {ATTACKER} with normal Portal use.", "Far above the baseline.",
             [("search_logs", {"query": ATTACKER}), ("get_baseline", {"name": "portal"})]),
            ("identity_watcher", "Compare j.doe with normal.", "Signed in from the attacker's address.", [("get_baseline", {"name": "j.doe"})]))
    s.agent("malicious", "critical", "Password spraying, then a sign-in as j.doe from the same address.", "investigator",
            ("alert_checker", "Find the sign-in failures and the success.", "Failures on several accounts, then j.doe.",
             [("search_logs", {"query": f"login_failure {ATTACKER}"})]))
    s.agent("malicious", "critical", "A script was uploaded and one file landed among the Portal's own files.", "threat_hunter",
            ("timeline_builder", "Find the uploads.", "Two uploads by j.doe.", [("search_logs", {"query": "file_uploaded"})]),
            ("process_analyst", "What was planted on the Portal?", "No process monitoring; the planted files are listed.",
             [("get_process_tree", {"host": "portal"}), ("list_persistence", {"target": "portal"})]))
    s.agent("malicious", "critical", "Only this SOC has seen the address; the planted file is found.", "containment_lead",
            ("intelligence_analyst", f"What is known about {ATTACKER}?", "Seen only in this campaign.", [("lookup_indicator", {"value": ATTACKER})]),
            ("hidden_item_hunter", "Find helper files.", "One, among the served files.", [("find_persistence", {"name": "helper"})]))
    s.agent("malicious", "critical", "The address is blocked and the taken-over account is locked.", "hardening_lead",
            ("network_protector", f"Block {ATTACKER}.", "Blocked.", [("block_indicator", {"target": ATTACKER, "reason": "Attacker address"})]),
            ("account_protector", "Lock j.doe.", "Locked.", [("disable_account", {"target": "j.doe", "reason": "Taken over"})]))
    s.agent("malicious", "critical", "The weak points this attack used are closed.", "recovery_lead",
            ("weakness_closer", "Close the weak points the attack used.", "Five closed.",
             [("close_weakness", {"target": "portal", "weakness_id": w, "reason": "Used by the attack"})
              for w in ("W-UPLOAD-NAME", "W-UPLOAD-TYPE", "W-DEBUG-PAGE", "W-NO-LOCKOUT", "W-WEAK-PASSWORD")]))
    s.agent("malicious", "critical", "The uploaded script is in quarantine and both passwords are new.", "repair_verifier",
            ("system_repairer", "Remove the uploaded script.", "Quarantined.",
             [("remove_persistence", {"target": "portal", "item": "uploads/shell.php", "reason": "Uploaded script"})]),
            ("credential_restorer", "Reset the service password and j.doe.", "Both reset.",
             [("reset_credentials", {"target": "records-service", "reason": "Shown on the diagnostics page"}),
              ("reset_credentials", {"target": "j.doe", "reason": "Guessed"})]))
    s.agent("malicious", "critical", "The Portal failed its check: a planted file is still served. Back to Detect.", "investigator",
            ("repair_checker", "Check the Portal, the service password and j.doe.", "Portal failed; the others passed.",
             [("verify_repair", {"target": "portal"}), ("verify_repair", {"target": "records-service"}), ("verify_repair", {"target": "j.doe"})]))
    # Round 2
    s.agent("malicious", "critical", "The file placed among the served files was missed.", "containment_lead",
            ("process_analyst", "What is still planted on the Portal?", "One served file.", [("list_persistence", {"target": "portal"})]))
    s.agent("malicious", "critical", "Containment still holds.", "hardening_lead",
            ("host_protector", "Describe the Portal again.", "Unchanged.", [("get_asset", {"name": "portal"})]))
    s.agent("malicious", "critical", "No weak point used by the attack is still open.", "recovery_lead",
            ("weakness_closer", "List open weak points.", "Only the second sign-in step is missing.", [("list_weaknesses", {"target": "portal"})]))
    s.agent("malicious", "critical", "The served files were rebuilt from the approved copy.", "repair_verifier",
            ("system_repairer", "Rebuild the Portal's served files.", "Rebuilt; the extra file is in quarantine.",
             [("clean_host", {"target": "portal", "reason": "A planted file is still served"})]))
    s.agent("malicious", "critical", "The Portal passed its check.", "detection_engineer",
            ("repair_checker", "Check the Portal again.", "Passed.", [("verify_repair", {"target": "portal"})]))
    s.agent("malicious", "critical", "A tested rule now catches upload names that climb out of the folder.", "soc_reporter",
            ("gap_finder", "Is T1505.003 covered?", "Yes, by name checks; a word rule adds the raw name.", [("list_detections", {"technique": "T1505.003"})]),
            ("rule_writer", "Draft the rule.", "Saved.",
             [("draft_detection_rule", {"name": RULE, "technique": "T1505.003", "source": "portal", "match": "file_uploaded | ../"})]),
            ("rule_tester", "Replay and deploy it.", "It matched the attack only, and a person approved it.",
             [("replay_rule", {"name": RULE}), ("deploy_detection_rule", {"target": RULE, "reason": "Matches the attack and nothing else"})]))
    s.agent("malicious", "critical", "Figures gathered and a lesson recorded.", "soc_manager",
            ("metrics_analyst", "Get the figures.", "Nothing unresolved.", [("get_soc_metrics", {})]),
            ("lesson_recorder", "Record a lesson.", "Recorded.",
             [("record_lesson", {"target": "Identify", "lesson": "Check the served files, not only the uploads, after an upload attack.",
                                 "reason": "The first repair missed a served file"})]))
    s.agent("malicious", "critical", "Repaired and proven. Case closed.", "close",
            ("evidence_auditor", "Confirm the last Portal check.", "It passed.", [("read_evidence", {"evidence_id": "E32"})]))
    return s.replies


class Cases(Responding):
    def setUp(self):
        super().setUp()
        self.desk = CaseDesk(self.store, self.detector, self.responder, lambda campaign: self.app.start_real_case(campaign))
        self.app = App(pace=0, company=SocCompany(Path(self.folder.name) / "created.json"), phone_file=Path(self.folder.name) / "phone.json",
                       telemetry=Telemetry(self.store, detector=self.detector, responder=self.responder, desk=self.desk))
        self.app.real_case_parts = {"store": self.store, "detector": self.detector, "responder": self.responder,
                                    "folder": Path(self.folder.name) / "real_cases", "finished": self.desk.finished}
        self.answers: list = []
        self.person = threading.Event()

    def tearDown(self):
        self.person.set()
        self.desk.stop()
        super().tearDown()

    def attack(self) -> str:
        sensor = HostSensor(self.settings)
        self.spray()
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "shell.php")
        self.upload(cookies, "../site/static/helper.php")
        sensor.check()
        self.stolen = json.loads(self.ask("GET", "/debug")[2])["records_api_key"]
        for page in range(3):
            self.ask("GET", f"/records-api/customers?size=100&page={page}", Authorization=f"Bearer {self.stolen}")
        self.respond()  # the playbook blocks the address and locks j.doe at once
        return self.detector.campaigns()[0]["id"]

    def answer_as_a_person(self, yes: bool) -> None:
        """A person on the Response page, answering what the agents wait for."""
        def work() -> None:
            while not self.person.wait(0.1):
                for w in self.responder.overview()["waiting"]:
                    if w["waits"]:
                        self.answers.append((w["action"], w["why"]))
                        self.responder.decide(w["id"], yes)
        threading.Thread(target=work, daemon=True).start()

    def work(self, campaign: str, replies: list) -> object:
        self.app.real_case_parts["llm"] = scripted(replies)
        run = self.desk.open(campaign, "person")
        deadline = time.time() + 120
        while run.active and time.time() < deadline:
            time.sleep(0.1)
        errors = [e for e in run.events if e["type"] == "error"]
        self.assertEqual(errors, [])
        return run


class RealCase(Cases):
    def test_the_team_contains_repairs_proves_and_closes_a_real_attack(self):
        self.approve()
        campaign = self.attack()
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertTrue(self.responder.last_check("portal"))  # the defense by attack type already repaired and proved the Portal
        # The planted file comes back afterwards, as persistence that survived the first repair. The agents must find it themselves.
        (self.settings.state / "portal" / "site" / "static" / "helper.php").write_bytes(b"<?php echo 'marker'; ?>")
        HostSensor(self.settings).check()
        self.detect()
        self.answer_as_a_person(True)
        run = self.work(campaign, attack_script())

        result = next(e for e in run.events if e["type"] == "result")
        self.assertIn("The case is closed", result["headline"])
        self.assertEqual(self.detector.campaign(campaign)["status"], "closed")
        self.assertEqual(self.detector.campaign(campaign)["cases"], [run.id])
        # The repair is real.
        status = self.controls.call("portal", "status")
        self.assertEqual(status["site"], {"added": [], "changed": [], "missing": []})
        self.assertEqual(status["uploads"], {})
        self.assertEqual(status["locked"], [])
        self.assertEqual({w["id"] for w in status["weaknesses"] if w["open"]}, {"W-NO-SECOND-STEP"})
        self.assertEqual(self.ask("GET", "/records-api/customers", source=OTHER, Authorization=f"Bearer {self.stolen}")[0], 401)
        name, own = next(iter(self.secrets["customers"].items()))
        self.assertIn(b"orders", self.ask("GET", "/account", source=OTHER, cookies=self.sign_in(name, own["password"], source=OTHER))[2])
        # Self-healing: the first check failed for a real reason, the second passed.
        checks = [e for e in run.events if e["type"] == "tool" and e["tool"] == "verify_repair" and e["args"] == ["portal"]]
        self.assertEqual([c["failed_check"] for c in checks], [True, False])
        self.assertIn("site/static/helper.php is not in the approved copy", checks[0]["result"])
        # Inside the plan nobody was asked; a new rule and a lesson were asked of a person.
        self.assertEqual([a for a, _ in self.answers], ["deploy_detection_rule", "record_lesson"])
        self.assertTrue(all("always need a person" in why for _, why in self.answers))
        deployed = next(r for r in self.detector.rules if r.name == RULE)
        self.assertEqual(deployed.status, "shadow")  # proven on live traffic first; it becomes active by itself after SHADOW_SECONDS
        actions = self.responder.overview()["actions"]
        block = next(a for a in actions if a["action"] == "block_indicator" and a["actor"] == "Network Protector (Containment Lead)")
        self.assertEqual((block["approved_by"], block["campaign"]), ("plan", campaign))
        self.assertEqual(next(a for a in actions if a["action"] == "deploy_detection_rule")["approved_by"], "person")
        saved = list((Path(self.folder.name) / "real_cases").glob(f"{campaign}-*.json"))
        self.assertEqual(len(saved), 1)
        self.assertNotIn(json.loads((self.settings.state / "records" / "service.json").read_text())["credential"], saved[0].read_text())

    def test_a_person_saying_no_keeps_the_case_open_for_a_person(self):
        self.approve()
        campaign = self.attack()
        self.answer_as_a_person(False)
        run = self.work(campaign, attack_script())
        result = next(e for e in run.events if e["type"] == "result")
        self.assertIn("A person must take over", result["headline"])
        self.assertIn("a person denied an action", result["advice"])
        self.assertEqual(self.detector.campaign(campaign)["status"], "needs_person")
        self.assertFalse(any(r.name == RULE for r in self.detector.rules))
        self.assertEqual(next(a for a in self.responder.overview()["actions"] if a["action"] == "deploy_detection_rule")["outcome"], "denied")


class Desk(Cases):
    def short_script(self) -> list:
        s = Script()
        s.agent("undetermined", "high", "Not sure: handing to a person.", "human",
                ("system_mapper", "Describe the Portal.", "High.", [("get_asset", {"name": "portal"})]))
        return s.replies

    def test_automatic_cases_are_off_until_a_person_turns_them_on(self):
        self.ask("GET", "/admin-backup/")
        self.respond()
        self.assertEqual(self.desk.auto(), [])
        self.app.real_case_parts["llm"] = scripted(self.short_script())
        self.desk.set_auto(True)
        opened = self.desk.auto()
        self.assertEqual(len(opened), 1)
        self.assertEqual(self.desk.auto(), [])  # one case per campaign
        run = self.desk.cases[opened[0]]
        deadline = time.time() + 30
        while run.active and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.detector.campaign(opened[0])["status"], "needs_person")
        with self.assertRaises(Exception):
            self.desk.open("CMP-9999", "person")

    def test_without_an_approved_plan_every_change_waits_for_a_person(self):
        campaign = self.attack()  # plan not approved: the playbook only asked
        self.answer_as_a_person(True)
        self.work(campaign, attack_script())
        asked = [a for a, _ in self.answers]
        self.assertIn("block_indicator", asked)
        self.assertIn("clean_host", asked)
        self.assertTrue(all("not approved" in why or "always need a person" in why for _, why in self.answers))


class Page(Cases):
    def test_cases_need_a_signed_in_person_on_the_page(self):
        server = Server(0, self.app)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def call(method: str, path: str, body: dict | None = None, cookie: str = "") -> tuple[int, dict]:
            link = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            headers = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{server.server_port}", **({"Cookie": cookie} if cookie else {})}
            link.request(method, path, json.dumps(body) if body is not None else None, headers)
            reply = link.getresponse()
            value = json.loads(reply.read())
            link.close()
            return reply.status, value
        self.assertEqual(call("GET", "/api/cases")[0], 401)
        self.assertEqual(call("POST", "/api/cases/open", {"campaign": "CMP-0001"})[0], 401)
        cookie = f"soc_session={server.new_session()}"
        status, desk = call("GET", "/api/cases", None, cookie)
        self.assertEqual((status, desk["enabled"], desk["settings"]["auto"]), (200, True, False))
        self.assertEqual(call("POST", "/api/cases/open", {"campaign": "../x"}, cookie)[0], 400)
        self.assertEqual(call("POST", "/api/cases/open", {"campaign": "CMP-0042"}, cookie)[0], 400)  # no such campaign
        self.assertEqual(call("POST", "/api/cases/auto", {"auto": "yes"}, cookie)[0], 400)
        self.assertEqual(call("POST", "/api/cases/auto", {"auto": True}, cookie)[1]["auto"], True)


if __name__ == "__main__":
    unittest.main()
