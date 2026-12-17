"""Tests for response: real actions on the real infrastructure, limited by the response plan, and the playbook that
contains an attack as soon as detection raises an alert. Nothing here calls Azure or a phone.
"""

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from infra.host_sensor import HostSensor
from infra.setup import WEAK_PASSWORD
from soc_app.response import PLAN_FILE, Controls, Plan, Responder
from soc_app.runs import Company as SocCompany
from soc_app.server import App, Server
from soc_app.telemetry import Store, Telemetry
from tests.test_detection import Detecting
from tests.test_infra import ATTACKER, OTHER


class Responding(Detecting):
    def setUp(self):
        super().setUp()
        self.controls = Controls(self.settings.ports, self.secrets["control"])
        self.responder = Responder(self.store, self.controls, detector=self.detector)

    def approve(self) -> None:
        self.responder.approve_plan(self.responder.plan.sha256)

    def respond(self) -> None:
        self.detect()
        self.responder.react()

    def blocks(self) -> set:
        return set(self.controls.call("gateway", "status")["blocks"])

    def actions(self) -> list[dict]:
        return self.responder.overview()["actions"]


class Playbook(Responding):
    def test_without_an_approved_plan_a_person_decides(self):
        self.ask("GET", "/admin-backup/")
        self.respond()
        waiting = self.responder.overview()["waiting"]
        self.assertEqual([(w["action"], w["target"], w["actor"]) for w in waiting], [("block_indicator", ATTACKER, "soc playbook")])
        self.assertIn("not approved", waiting[0]["why"])
        self.assertEqual(self.ask("GET", "/")[0], 200)  # nothing was done
        self.assertEqual(self.responder.decide(waiting[0]["id"], True)["outcome"], "done")
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.actions()[0]["approved_by"], "person")

    def test_many_alerts_about_one_address_ask_a_person_once(self):
        self.ask("GET", "/admin-backup/")
        self.respond()
        self.ask("GET", "/debug")
        self.ask("GET", "/.env")
        self.respond()
        self.assertGreater(len(self.detector.alerts(size=50)), 1)
        waiting = [(w["action"], w["target"]) for w in self.responder.overview()["waiting"]]
        self.assertEqual(waiting.count(("block_indicator", ATTACKER)), 1)
        self.assertEqual(len(waiting), len(set(waiting)))  # nothing is asked twice

    def test_a_person_can_say_no(self):
        self.ask("GET", "/admin-backup/")
        self.respond()
        ident = self.responder.overview()["waiting"][0]["id"]
        self.assertEqual(self.responder.decide(ident, False)["outcome"], "denied")
        self.assertEqual(self.ask("GET", "/")[0], 200)
        with self.assertRaises(Exception):
            self.responder.decide(ident, True)  # decided once only

    def test_an_approved_plan_blocks_the_attacker_at_once_and_no_one_else(self):
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.respond()
        self.assertEqual(self.blocks(), {f"address:{ATTACKER}"})
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.ask("GET", "/", source=OTHER)[0], 200)
        done = self.actions()[0]
        self.assertEqual((done["action"], done["approved_by"], done["outcome"], done["actor"]), ("block_indicator", "plan", "done", "soc playbook"))
        self.assertTrue(done["alert"].startswith("AL-"))
        self.ask("GET", "/old-portal/")  # refused at the gateway now, so no new alert and no second block
        self.respond()
        self.assertEqual(sum(a["action"] == "block_indicator" for a in self.actions()), 1)

    def test_a_medium_alert_is_not_enough_to_block(self):
        self.approve()
        for _ in range(150):
            self.ask("GET", "/")
        self.respond()
        self.assertEqual(self.blocks(), set())
        self.assertIn("only for high severity or above; this is medium", self.responder.why_ask("block_indicator", ATTACKER, "medium"))
        # Not left waiting for a person: the plan allows a speed limit at medium, so the sender is slowed now, not blocked.
        slowed = [a for a in self.actions() if a["action"] == "block_behavior"]
        self.assertEqual([(a["target"], a["outcome"], a["approved_by"]) for a in slowed], [(ATTACKER, "done", "plan")])
        self.assertNotIn(("block_indicator", ATTACKER), [(w["action"], w["target"]) for w in self.responder.overview()["waiting"]])

    def test_a_taken_over_account_is_locked_and_signed_out(self):
        self.approve()
        cookies = self.sign_in("j.doe", WEAK_PASSWORD, source=OTHER)
        self.spray()
        taken = self.sign_in("j.doe", WEAK_PASSWORD)  # DET-009: the account is taken over from the attacker's address
        self.upload(taken, "shell.php")              # DET-010 names the account too
        self.respond()
        done = [(a["action"], a["target"]) for a in reversed(self.actions()) if a["outcome"] == "done"]
        self.assertEqual(done.count(("disable_account", "j.doe")), 1)  # locked once, not once per alert
        self.assertEqual(done.count(("reset_credentials", "j.doe")), 1)  # then a new password, which lifts the lock
        self.assertLess(done.index(("disable_account", "j.doe")), done.index(("reset_credentials", "j.doe")))
        self.assertEqual(self.ask("GET", "/account", source=OTHER, cookies=cookies)[1]["Location"], "/login")  # its sessions ended too
        self.assertNotIn("portal_session", self.sign_in("j.doe", WEAK_PASSWORD, source=OTHER))  # the guessed password is gone
        self.assertEqual(self.responder.unresolved(), [])

    def test_the_plan_never_list_is_respected(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        file = Path(folder.name) / "plan.yaml"
        file.write_text(PLAN_FILE.read_text(encoding="utf-8").replace("never: []                   # addresses", f"never: ['{ATTACKER}']  # addresses"),
                        encoding="utf-8")
        self.responder = Responder(self.store, self.controls, Plan(file), self.detector)
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.respond()
        self.assertEqual(self.blocks(), set())
        self.assertIn("never", self.responder.overview()["waiting"][0]["why"])
        self.assertFalse(any(a["action"] == "block_behavior" for a in self.actions()))  # asked, not slowed in its place


class Plans(Responding):
    def test_a_changed_plan_cancels_the_approval(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        file = Path(folder.name) / "plan.yaml"
        file.write_text(PLAN_FILE.read_text(encoding="utf-8"), encoding="utf-8")
        self.responder = Responder(self.store, self.controls, Plan(file))
        self.approve()
        self.assertIsNotNone(self.responder.approval())
        file.write_text(PLAN_FILE.read_text(encoding="utf-8").replace("minutes: 60", "minutes: 1440"), encoding="utf-8")
        self.responder = Responder(self.store, self.controls, Plan(file))
        self.assertIsNone(self.responder.approval())
        with self.assertRaises(Exception):
            self.responder.approve_plan("0" * 64)  # only the version that was shown

    def test_some_actions_always_need_a_person(self):
        self.approve()
        ask = self.responder.request
        for action, args in (("isolate_host", {"target": "records", "reason": "r"}), ("unblock_indicator", {"target": ATTACKER, "reason": "r"})):
            self.assertEqual(ask(action, args, "agent")["outcome"], "waiting", action)
        self.assertEqual(self.controls.call("records", "status")["isolated"], False)
        self.assertEqual(ask("isolate_host", {"target": "portal", "reason": "r"}, "agent")["outcome"], "done")
        self.assertEqual(self.ask("GET", "/")[0], 503)

    def test_bad_requests_are_refused(self):
        self.approve()
        for action, args in (("delete_everything", {}), ("block_indicator", {"target": ATTACKER}), ("block_indicator", {"target": 1, "reason": "r"}),
                             ("disable_account", {"target": "x", "reason": "r", "extra": "y"})):
            with self.assertRaises(Exception, msg=action):
                self.responder.request(action, args, "agent", "critical")
        self.assertEqual(self.responder.request("block_indicator", {"target": "everyone", "reason": "r"}, "agent", "critical")["outcome"], "refused")
        self.assertEqual(self.responder.request("disable_account", {"target": "nobody", "reason": "r"}, "agent", "critical")["outcome"], "refused")


class Healing(Responding):
    def plant(self) -> None:
        sensor = HostSensor(self.settings)
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "shell.php")
        self.upload(cookies, "../site/static/helper.php")
        self.upload(cookies, "../site/static/app.js", b"/* changed */")
        sensor.check()

    def test_a_system_returns_only_after_its_repair_is_proven(self):
        self.approve()
        self.plant()
        ask = self.responder.request
        self.assertEqual(ask("isolate_host", {"target": "portal", "reason": "r"}, "agent")["outcome"], "done")
        self.assertEqual(ask("reconnect_host", {"target": "portal", "reason": "r"}, "agent")["outcome"], "refused")
        check = ask("verify_repair", {"target": "portal"}, "agent")["result"]
        self.assertFalse(check["passed"])
        self.assertEqual(set(check["problems"]), {"site/static/helper.php is not in the approved copy", "site/static/app.js differs from the approved copy",
                                                  "uploads/shell.php is a script and still served for download"})
        self.assertEqual(ask("clean_host", {"target": "portal", "reason": "r"}, "agent")["result"]["quarantined"], ["static/helper.php"])
        self.assertEqual(ask("remove_persistence", {"target": "portal", "item": "uploads/shell.php", "reason": "r"}, "agent")["outcome"], "done")
        self.assertTrue(ask("verify_repair", {"target": "portal"}, "agent")["result"]["passed"])
        self.assertEqual(ask("reconnect_host", {"target": "portal", "reason": "r"}, "agent")["outcome"], "done")
        self.assertEqual(self.ask("GET", "/")[0], 200)
        self.assertEqual(len(list((self.settings.state / "quarantine").iterdir())), 2)  # kept as evidence

    def test_after_three_failed_checks_a_person_must_look(self):
        self.approve()
        self.plant()
        for _ in range(3):
            self.assertFalse(self.responder.request("verify_repair", {"target": "portal"}, "agent")["result"]["passed"])
        asked = self.responder.request("clean_host", {"target": "portal", "reason": "r"}, "agent")
        self.assertEqual(asked["outcome"], "waiting")
        self.assertIn("failed 3 times", asked["why"])
        self.assertEqual(self.responder.act("clean_host", {"target": "portal", "reason": "r"})["outcome"], "done")  # a person may

    def test_a_new_service_password_shuts_the_attacker_out_and_is_never_kept(self):
        self.approve()
        stolen = json.loads(self.ask("GET", "/debug")[2])["records_api_key"]
        self.assertFalse(self.responder.request("verify_repair", {"target": "records-service"}, "agent")["result"]["passed"])
        self.assertEqual(self.responder.request("reset_credentials", {"target": "records-service", "reason": "r"}, "agent")["outcome"], "done")
        self.assertEqual(self.ask("GET", "/records-api/customers", Authorization=f"Bearer {stolen}")[0], 401)
        name, own = next(iter(self.secrets["customers"].items()))
        self.assertIn(b"orders", self.ask("GET", "/account", source=OTHER, cookies=self.sign_in(name, own["password"], source=OTHER))[2])
        self.assertTrue(self.responder.request("verify_repair", {"target": "records-service"}, "agent")["result"]["passed"])
        new = json.loads((self.settings.state / "records" / "service.json").read_text())["credential"]
        with self.store.lock:
            everything = json.dumps([list(r) for t in ("actions", "requests", "response_state") for r in self.store.db.execute(f"SELECT * FROM {t}")])
        self.assertNotIn(new, everything + json.dumps(self.responder.overview()))

    def test_an_account_is_proven_safe_only_after_its_password_is_reset(self):
        self.approve()
        self.assertFalse(self.responder.request("verify_repair", {"target": "j.doe"}, "agent")["result"]["passed"])
        self.responder.request("reset_credentials", {"target": "j.doe", "reason": "r"}, "agent")
        self.assertNotIn("portal_session", self.sign_in("j.doe", WEAK_PASSWORD))
        self.assertTrue(self.responder.request("verify_repair", {"target": "j.doe"}, "agent")["result"]["passed"])


class Defending(Responding):
    """Defense by attack type: in code, at once, each step inside the plan, then proven by the real repair checks."""

    def done(self) -> list[tuple[str, str]]:
        return [(a["action"], a["args"].get("weakness_id") or a["args"].get("item") or a["target"]) for a in reversed(self.actions())
                if a["outcome"] == "done"]

    def types(self) -> set[str]:
        return {t["id"] for c in self.responder.attack_types() for t in c["types"]}

    def web_shell(self) -> None:
        sensor = HostSensor(self.settings)
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "shell.php")
        self.upload(cookies, "../site/static/helper.php")
        sensor.check()
        self.ask("GET", "/uploads/shell.php?cmd=whoami")

    def test_a_web_shell_is_removed_the_portal_rebuilt_and_the_hole_closed(self):
        self.approve()
        self.web_shell()
        self.respond()
        self.assertIn("web_shell", self.types())
        status = self.controls.call("portal", "status")
        self.assertEqual(status["uploads"], {})
        self.assertEqual(status["site"], {"added": [], "changed": [], "missing": []})
        self.assertFalse({"W-UPLOAD-TYPE", "W-UPLOAD-NAME"} & {w["id"] for w in status["weaknesses"] if w["open"]})
        done = self.done()
        self.assertIn(("remove_persistence", "uploads/shell.php"), done)
        self.assertIn(("clean_host", "portal"), done)
        self.assertIn(("reset_credentials", "j.doe"), done)  # the account that uploaded it
        self.assertTrue(self.responder.last_check("portal"))  # proven, not assumed
        self.assertTrue(self.responder.last_check("j.doe"))
        self.assertEqual(self.responder.unresolved(), [])
        self.assertTrue(all(a["approved_by"] == "plan" for a in self.actions() if a["action"] != "approve_response_plan"))
        self.assertTrue(all(w["actor"] != "soc defense" for w in self.responder.overview()["waiting"]))
        # The hole is closed: a second try is refused, and the attacker cannot even get there
        again = self.sign_in("j.doe", WEAK_PASSWORD, source=OTHER)
        self.assertNotIn("portal_session", again)

    def test_a_stolen_service_password_stops_working_and_its_source_is_closed(self):
        self.approve()
        stolen = json.loads(self.ask("GET", "/debug")[2])["records_api_key"]
        for page in range(3):
            self.ask("GET", f"/records-api/customers?size=100&page={page}", Authorization=f"Bearer {stolen}")
        self.respond()
        self.assertTrue({"secret_exposure", "data_theft"} <= self.types())
        self.assertEqual(self.done().count(("reset_credentials", "records-service")), 1)  # once, however many alerts
        self.assertIn(("close_weakness", "W-DEBUG-PAGE"), self.done())
        self.assertEqual(self.ask("GET", "/records-api/customers", source=OTHER, Authorization=f"Bearer {stolen}")[0], 401)
        self.assertEqual(self.ask("GET", "/debug", source=OTHER)[0], 404)
        self.assertTrue(self.responder.last_check("records-service"))

    def test_a_password_attack_turns_on_lockout_and_frees_the_taken_account(self):
        self.approve()
        self.spray()
        self.sign_in("j.doe", WEAK_PASSWORD)
        self.respond()
        self.assertIn("credential_attack", self.types())
        weak = {w["id"]: w["open"] for w in self.controls.call("portal", "status")["weaknesses"]}
        self.assertFalse(weak["W-NO-LOCKOUT"])
        self.assertFalse(weak["W-WEAK-PASSWORD"])
        self.assertTrue(weak["W-NO-SECOND-STEP"])  # left for a person: it changes sign-in for every customer
        self.assertTrue(self.responder.last_check("j.doe"))

    def test_without_the_plan_the_defense_waits_and_runs_when_the_plan_is_approved(self):
        self.web_shell()
        self.respond()
        status = self.controls.call("portal", "status")
        self.assertIn("shell.php", status["uploads"])  # nothing was done
        waiting = {(w["action"], w["args"].get("weakness_id") or w["args"].get("item") or w["target"]) for w in self.responder.overview()["waiting"]}
        self.assertTrue({("block_indicator", ATTACKER), ("close_weakness", "W-UPLOAD-TYPE"), ("remove_persistence", "uploads/shell.php")} <= waiting)
        self.approve()  # the person's yes to the plan releases what the plan now covers, and the defense is finished and proven
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.controls.call("portal", "status")["uploads"], {})
        self.assertTrue(self.responder.last_check("portal"))
        self.assertEqual([w for w in self.responder.overview()["waiting"] if w["actor"] in ("soc playbook", "soc defense")], [])

    def test_old_requests_are_not_released_by_a_later_approval(self):
        self.ask("GET", "/admin-backup/")
        self.respond()
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE requests SET created = '2026-01-01T00:00:00.000+00:00'")
        self.approve()
        self.assertEqual(self.blocks(), set())
        self.assertEqual(len(self.responder.overview()["waiting"]), 1)  # a person decides it

    def test_attack_types_come_from_the_rule_or_its_stage(self):
        from soc_app.defense import attack_type
        self.assertEqual(attack_type({"rule": "DET-010"}).id, "web_shell")
        self.assertEqual(attack_type({"rule": "DET-A01-CMP-0001", "stage": "persistence"}).id, "web_shell")  # a rule the agents deployed
        self.assertIsNone(attack_type({"rule": "DET-100", "stage": "sensor_health"}))  # a silent sensor is not an attack


class Page(Responding):
    def test_decisions_need_a_signed_in_person_on_the_page(self):
        app = App(pace=0, company=SocCompany(Path(self.folder.name) / "created.json"), phone_file=Path(self.folder.name) / "phone.json",
                  telemetry=Telemetry(self.store, detector=self.detector, responder=self.responder))
        server = Server(0, app)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"

        def call(method: str, path: str, body: dict | None = None, cookie: str = "", with_origin: bool = True) -> tuple[int, dict]:
            link = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            headers = {"Content-Type": "application/json", **({"Cookie": cookie} if cookie else {}), **({"Origin": origin} if with_origin else {})}
            link.request(method, path, json.dumps(body) if body is not None else None, headers)
            reply = link.getresponse()
            value = json.loads(reply.read())
            link.close()
            return reply.status, value
        sha = self.responder.plan.sha256
        self.assertEqual(call("GET", "/api/response")[0], 401)
        self.assertEqual(call("POST", "/api/response/plan/approve", {"sha256": sha})[0], 401)
        cookie = f"soc_session={server.new_session()}"
        self.assertEqual(call("POST", "/api/response/plan/approve", {"sha256": sha}, cookie, with_origin=False)[0], 403)
        self.assertEqual(call("POST", "/api/response/plan/approve", {"sha256": "x"}, cookie)[0], 400)
        self.assertEqual(call("POST", "/api/response/plan/approve", {"sha256": sha}, cookie)[0], 200)
        status, overview = call("GET", "/api/response", None, cookie)
        self.assertEqual(status, 200, overview)
        self.assertEqual(overview["plan"]["approval"]["sha256"], sha)
        status, done = call("POST", "/api/response/act", {"action": "block_indicator", "args": {"target": OTHER, "reason": "test"}}, cookie)
        self.assertEqual((status, done["outcome"]), (200, "done"))
        self.assertEqual(call("POST", "/api/response/act", {"action": "nothing", "args": {}}, cookie)[0], 400)
        self.assertEqual(call("POST", "/api/response/requests/REQ-00001", {"approve": True}, cookie)[0], 400)  # none waiting


if __name__ == "__main__":
    unittest.main()
