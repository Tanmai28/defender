"""Tests for detection: real requests to the real infrastructure, logs sent by the real shipper to the real
collector, and the rules applied by the detector. Nothing here calls Azure or a phone.
"""

import http.client
import json
import random
import tempfile
import threading
import time
import unittest
from pathlib import Path

from infra.host_sensor import HostSensor
from infra.setup import WEAK_PASSWORD
from infra.traffic import Customer
from soc_app.detection import Detector, Engine, check_rule, load_rules
from soc_app.runs import Company as SocCompany
from soc_app.server import App, Server
from soc_app.telemetry import Store, Telemetry
from tests.test_infra import ATTACKER, OTHER
from tests.test_telemetry import Pipeline


class Detecting(Pipeline):
    def setUp(self):
        super().setUp()
        self.detector = Detector(self.store)

    def detect(self) -> list[dict]:
        while self.shipper.once():
            pass
        while self.detector.step():
            pass
        return self.detector.alerts()

    def rules(self) -> dict[str, dict]:
        return {a["rule"]: a for a in self.detect()}

    def spray(self, source: str = ATTACKER, count: int = 5) -> None:
        for name in list(self.secrets["customers"])[:count]:
            self.ask("POST", "/login", {"username": name, "password": "Winter2026!"}, source=source)


class Chain(Detecting):
    def test_an_attack_from_start_to_data_theft_is_one_campaign(self):
        sensor = HostSensor(self.settings)
        self.ask("GET", "/robots.txt")
        self.ask("GET", "/admin-backup/")
        self.ask("POST", "/login", {"username": "qa.tester", "password": "Spring2026!"})
        self.spray()
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "shell.php")
        self.upload(cookies, "../site/static/helper.php")
        sensor.check()
        self.ask("GET", "/uploads/shell.php?cmd=whoami")
        credential = json.loads(self.ask("GET", "/debug")[2])["records_api_key"]
        for page in range(3):
            self.ask("GET", f"/records-api/customers?size=100&page={page}", Authorization=f"Bearer {credential}")
        self.ask("GET", "/.env")
        self.ask("GET", "/records-api/customers", Authorization=f"Bearer {self.secrets['decoy_api_key']}")

        found = self.rules()
        self.assertEqual(set(found), {"DET-001", "DET-005", "DET-007", "DET-008", "DET-009", "DET-010", "DET-011", "DET-012", "DET-013",
                                      "DET-015", "DET-016", "DET-017"})
        self.assertIn("j.doe", found["DET-009"]["explanation"])
        self.assertEqual(found["DET-017"]["explanation"], f"{ATTACKER} read 300 customer records within 60 seconds. A customer reads their own.")
        self.assertEqual(found["DET-001"]["hits"], 2)  # /admin-backup/ and /.env: one alert, seen twice
        campaigns = self.detector.campaigns()
        self.assertEqual(len(campaigns), 1)  # the file the host sensor saw links to the upload that put it there
        self.assertEqual({a["campaign"] for a in found.values()}, {campaigns[0]["id"]})
        self.assertEqual(campaigns[0]["stages"], ["reconnaissance", "credential_access", "initial_access", "persistence", "lateral_movement",
                                                  "collection"])
        self.assertEqual(campaigns[0]["severity"], "critical")
        self.assertIn(f"address:{ATTACKER}", campaigns[0]["subjects"])
        self.assertIn("user:j.doe", campaigns[0]["subjects"])

    def test_evidence_is_the_events_that_set_the_rule_off(self):
        self.spray()
        alert = self.rules()["DET-005"]
        events = self.detector.evidence(alert["evidence"])
        self.assertEqual(len(events), 5)
        self.assertEqual({e["kind"] for e in events}, {"login_failure"})
        self.assertEqual(len({e["username"] for e in events}), 5)


class NoFalseAlarms(Detecting):
    def test_ordinary_customers_raise_nothing(self):
        rng = random.Random(7)
        for _ in range(3):
            for name, own in self.secrets["customers"].items():
                Customer(self.settings, name, own).visit(rng, 0)
        self.shipper.round()
        self.assertGreater(len(self.stored(kind="login_success")), 50)
        self.assertEqual(self.detect(), [])


class Rules(Detecting):
    def test_machine_speed_exploration_is_one_alert_however_long_it_goes_on(self):
        for i in range(40):
            self.ask("GET", f"/page-{i}")
        alerts = self.detect()
        self.assertEqual([a["rule"] for a in alerts], ["DET-003"])
        self.assertEqual(alerts[0]["hits"], 16)  # it reached 25 different pages at the 25th, and grew with each one after
        self.assertEqual(len(alerts[0]["evidence"]), 20)

    def test_guessing_one_password_is_not_spraying(self):
        name = next(iter(self.secrets["customers"]))
        for _ in range(8):
            self.ask("POST", "/login", {"username": name, "password": "wrong"}, source=OTHER)
        self.assertEqual(set(self.rules()), {"DET-006"})

    def test_going_around_the_gateway_and_its_controls_is_seen(self):
        self.ask("GET", "/", port="portal")
        self.ask("GET", "/customers", port="records")
        self.control("gateway", "block", {"target": f"address:{OTHER}"}, token="guess")
        self.control("portal", "status", token="guess")
        found = {(a["rule"], a["key"]) for a in self.detect()}
        self.assertEqual(found, {("DET-019", ATTACKER), ("DET-020", "127.0.0.1")})
        bypass = next(a for a in self.detector.alerts() if a["rule"] == "DET-019")
        self.assertEqual(bypass["hits"], 2)  # the Portal, then the Records API: one alert, with the latest explained
        self.assertEqual(bypass["explanation"], f"{ATTACKER} called the records directly on /customers, around the gateway that logs and filters.")

    def test_two_attackers_are_two_campaigns(self):
        self.ask("GET", "/admin-backup/")
        self.ask("GET", "/old-portal/", source=OTHER)
        self.detect()
        self.assertEqual(len(self.detector.campaigns()), 2)

    def test_a_silent_sensor_is_an_alert_once(self):
        self.shipper.round()
        self.shipper.round()
        self.detect()
        later = time.time() + 60
        self.detector.check_sensors(later)
        self.detector.check_sensors(later)
        silent = [a for a in self.detector.alerts() if a["rule"] == "DET-100"]
        self.assertEqual(sorted(a["key"] for a in silent), ["decoys", "gateway", "portal", "records", "shipper"])
        self.assertIsNone(silent[0]["campaign"])

    def test_a_restart_neither_repeats_alerts_nor_forgets_an_attack_under_way(self):
        self.spray(count=3)
        self.assertEqual(self.detect(), [])
        self.detector = Detector(self.store)
        names = list(self.secrets["customers"])[3:5]
        for name in names:
            self.ask("POST", "/login", {"username": name, "password": "x"})
        self.assertEqual([a["rule"] for a in self.detect()], ["DET-005"])  # three before the restart, two after
        self.detector = Detector(self.store)
        self.assertEqual(len(self.detect()), 1)


class Drafts(Detecting):
    def test_a_draft_rule_is_only_replayed(self):
        draft = check_rule({"id": "DET-900", "name": "Help page read", "kind": "match", "where": {"component": "portal", "kind": "request",
                            "path": "/help"}, "key": "client_address", "severity": "low", "technique": "T1592", "stage": "reconnaissance",
                            "explain": "{client_address} read the help page.", "status": "draft"})
        self.detector = Detector(self.store, [*load_rules(), draft])
        self.ask("GET", "/help")
        self.ask("GET", "/help", source=OTHER)
        self.assertEqual(self.detect(), [])
        replay = self.detector.replay("DET-900")
        self.assertEqual((replay["hits"], set(replay["keys"])), (2, {ATTACKER, OTHER}))
        self.assertEqual(self.detector.alerts(), [])
        with self.assertRaises(KeyError):
            self.detector.replay("DET-999")


class Checking(unittest.TestCase):
    def test_the_rules_file_is_valid(self):
        rules = load_rules()
        self.assertEqual(len(rules), 32)
        self.assertTrue(all(r.status == "active" for r in rules))

    def test_bad_rules_are_refused(self):
        good = {"id": "X", "name": "x", "kind": "match", "where": {"kind": "a"}, "key": "client_address", "severity": "low",
                "technique": "T1", "stage": "reconnaissance", "explain": "x"}
        for change in ({"kind": "guess"}, {"severity": "urgent"}, {"stage": "anywhere"}, {"where": {}}, {"at_least": True}, {"at_least": 0},
                       {"kind": "threshold"}, {"kind": "sequence"}, {"run": "code"}, {"status": "on"}, {"distinct": "a", "sum": "b"}):
            with self.assertRaises(ValueError, msg=change):
                check_rule({**good, **change})
        check_rule(good)

    def test_true_never_matches_one(self):
        rule = check_rule({"id": "X", "name": "x", "kind": "match", "where": {"script_like": True}, "key": "k", "severity": "low",
                           "technique": "T1", "stage": "persistence", "explain": "x"})
        engine = Engine([rule])
        moment = "2026-12-16T10:00:00+00:00"
        self.assertEqual(engine.feed({"id": 1, "time": moment, "k": "a", "script_like": 1}), [])
        self.assertEqual(len(engine.feed({"id": 2, "time": moment, "k": "a", "script_like": True})), 1)

    def test_attacker_text_cannot_break_an_explanation(self):
        rule = check_rule({"id": "X", "name": "x", "kind": "match", "where": {"kind": "a"}, "key": "client_address", "severity": "low",
                           "technique": "T1", "stage": "reconnaissance", "explain": "{client_address} opened {decoy}"})
        hit = Engine([rule]).feed({"id": 1, "time": "2026-12-16T10:00:00+00:00", "kind": "a", "client_address": "1.2.3.4",
                                   "decoy": "{client_address.__class__}" + "x" * 500})[0]
        self.assertEqual(hit.text(), "1.2.3.4 opened {client_address.__class__}" + "x" * 54)  # shown as text, cut to 80 characters


class Page(unittest.TestCase):
    def test_detection_needs_a_session(self):
        folder = tempfile.TemporaryDirectory()
        store = Store(Path(folder.name) / "soc.db")
        detector = Detector(store)
        app = App(pace=0, company=SocCompany(Path(folder.name) / "created.json"), phone_file=Path(folder.name) / "phone.json",
                  telemetry=Telemetry(store, detector=detector))
        server = Server(0, app)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            def get(path: str, cookie: str = "") -> tuple[int, dict]:
                link = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                link.request("GET", path, headers={"Cookie": cookie} if cookie else {})
                reply = link.getresponse()
                value = json.loads(reply.read())
                link.close()
                return reply.status, value
            for path in ("/api/detection", "/api/detection/alerts", "/api/detection/replay?rule=DET-001"):
                self.assertEqual(get(path)[0], 401, path)
            cookie = f"soc_session={server.new_session()}"
            status, overview = get("/api/detection", cookie)
            self.assertEqual((status, overview["enabled"], len(overview["rules"])), (200, True, 59))  # 32 rules, and 27 raised in code (DET-100 to DET-127)
            self.assertEqual(get("/api/detection/alerts?campaign=x'--", cookie)[0], 400)
            self.assertEqual(get("/api/detection/replay?rule=DET-999", cookie)[0], 400)
            self.assertEqual(get("/api/detection/replay?rule=DET-001", cookie)[1]["hits"], 0)
        finally:
            server.shutdown()
            server.server_close()
            store.close()
            folder.cleanup()


if __name__ == "__main__":
    unittest.main()
