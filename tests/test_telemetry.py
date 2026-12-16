"""Tests for telemetry: real infrastructure logs, sent by the real shipper to the real collector, stored in SQLite.
Nothing here calls Azure or a phone.
"""

import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from infra.shipper import Delivery, Shipper
from soc_app.runs import Company as SocCompany
from soc_app.server import App, Server
from soc_app.telemetry import Collector, Store, Telemetry, clean
from tests.test_infra import ATTACKER, Company, free_port


class Pipeline(Company):
    def setUp(self):
        super().setUp()
        self.store = Store(Path(self.folder.name) / "soc.db")
        self.refused: list = []
        self.collector = Collector(0, self.store, self.secrets["ingest"], refused=lambda address, reason: self.refused.append((address, reason)))
        threading.Thread(target=self.collector.serve_forever, daemon=True).start()
        self.settings.ports["collector"] = self.collector.server_port
        self.shipper = Shipper(self.settings)

    def tearDown(self):
        self.collector.shutdown()
        self.collector.server_close()
        self.store.close()
        super().tearDown()

    def stored(self, **filters: str) -> list[dict]:
        return self.store.search(**filters, size=1000)["events"]

    def post(self, body: dict, token: str) -> tuple[int, dict]:
        link = http.client.HTTPConnection("127.0.0.1", self.collector.server_port, timeout=10)
        link.request("POST", "/collect", json.dumps(body), {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        reply = link.getresponse()
        value = json.loads(reply.read())
        link.close()
        return reply.status, value


class Shipping(Pipeline):
    def test_logs_reach_the_soc_once(self):
        self.ask("GET", "/admin-backup/")
        sent = self.shipper.once()
        self.assertGreater(sent, 0)
        decoy = self.stored(kind="decoy_touched")
        self.assertEqual((len(decoy), decoy[0]["client_address"], decoy[0]["component"]), (1, ATTACKER, "portal"))
        self.assertEqual(self.stored(words="admin-backup", component="gateway")[0]["status"], 200)
        total = self.store.summary()["total"]
        self.assertEqual(self.shipper.once(), 0)  # nothing new
        self.shipper.offsets.clear()              # as if every confirmation had been lost
        self.shipper.once()
        self.assertEqual(self.store.summary()["total"], total)  # sent again, stored once

    def test_nothing_is_lost_while_the_soc_is_down(self):
        self.shipper.port = free_port()  # nobody listens there
        self.ask("GET", "/robots.txt")
        with self.assertRaises(Delivery):
            self.shipper.once()
        self.assertEqual(self.store.summary()["total"], 0)
        self.shipper.port = self.collector.server_port
        self.shipper.once()
        self.assertEqual(len(self.stored(words="robots.txt", component="portal")), 1)

    def test_a_failure_is_reported_once_and_its_end_too(self):
        right, self.shipper.port = self.shipper.port, free_port()
        self.shipper.round()
        self.shipper.round()
        self.shipper.port = right
        self.shipper.round()
        kinds = [e["kind"] for e in self.log("shipper") if e["kind"] != "heartbeat"]
        self.assertEqual(kinds, ["delivery_failed", "delivery_restored"])
        self.shipper.round()
        self.assertEqual(len(self.stored(kind="delivery_failed")), 1)  # the SOC learns of the failure once it is over

    def test_a_line_still_being_written_waits(self):
        log = self.settings.state / "logs" / "portal.jsonl"
        self.shipper.once()
        with log.open("a", encoding="utf-8") as out:
            out.write('{"time": "2026-12-16T10:00:00+00:00", "component": "portal", "kind": "login_fail')
        self.shipper.once()
        self.assertEqual(self.stored(kind="login_failure"), [])
        with log.open("a", encoding="utf-8") as out:
            out.write('ure", "username": "x"}\n')
        self.shipper.once()
        self.assertEqual(len(self.stored(kind="login_failure")), 1)


class Collecting(Pipeline):
    def test_a_wrong_token_is_refused_and_reported(self):
        event = {"uid": "a", "time": "2026-12-16T10:00:00+00:00", "component": "portal", "kind": "login_success"}
        self.assertEqual(self.post({"events": [event]}, "guess")[0], 401)
        self.assertEqual(self.refused, [("127.0.0.1", "wrong or missing token")])
        self.assertEqual(self.store.summary()["total"], 0)

    def test_invalid_events_are_refused_one_by_one(self):
        good = {"uid": "g", "time": "2026-12-16T10:00:00+00:00", "component": "portal", "kind": "login_success", "username": "x" * 500}
        bad = [{**good, "uid": "1", "component": "attacker"}, {**good, "uid": "2", "kind": "DROP TABLE events"}, {**good, "uid": "3", "time": "yesterday"},
               {**good, "uid": "4", "path": "x" * 9000}, {k: v for k, v in good.items() if k != "uid"}, "not an event"]
        status, result = self.post({"events": [good, *bad]}, self.secrets["ingest"])
        self.assertEqual((status, result), (200, {"accepted": 1, "duplicates": 0, "rejected": 6}))
        self.assertEqual(len(self.stored()[0]["username"]), 64)
        self.assertEqual(self.store.summary()["rejected"], 6)

    def test_search_treats_words_as_text(self):
        self.ask("GET", "/help")
        self.shipper.once()
        everything = self.store.summary()["total"]
        self.assertEqual(self.store.search("%")["total"], 0)  # not a wildcard
        self.assertGreater(self.store.search("", component="gateway", kind="heartbeat")["total"], 0)
        self.assertEqual(self.store.search("_", component="gateway", kind="heartbeat")["total"], 0)  # they hold no underscore: _ is no wildcard
        self.assertLess(self.store.search("_")["total"], everything)
        self.assertGreater(self.store.search("/help 127.0.0.66")["total"], 0)

    def test_clean_keeps_only_valid_fields(self):
        event = clean({"uid": "u", "time": "2026-12-16T10:00:00+00:00", "component": "gateway", "kind": "request", "client_id": "not hex!",
                       "status": "200"})
        self.assertEqual((event["client_id"], event["status"]), ("", None))


class SensorHealth(Pipeline):
    def test_each_sensor_reports_and_silence_is_noticed(self):
        self.shipper.round()
        self.shipper.round()  # the shipper's own heartbeat goes out in the next round
        states = {s["component"]: s["state"] for s in self.store.sensors()}
        self.assertEqual(states, {"gateway": "reporting", "portal": "reporting", "records": "reporting", "decoys": "reporting",
                                  "host_sensor": "never seen", "shipper": "reporting"})  # this test starts no host sensor
        later = {s["component"]: s["state"] for s in self.store.sensors(now=time.time() + 60)}
        self.assertEqual(later["gateway"], "silent")


class Page(unittest.TestCase):
    def test_telemetry_needs_a_session_and_shows_the_sensors(self):
        folder = tempfile.TemporaryDirectory()
        store = Store(Path(folder.name) / "soc.db")
        app = App(pace=0, company=SocCompany(Path(folder.name) / "created.json"), phone_file=Path(folder.name) / "phone.json",
                  telemetry=Telemetry(store))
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
            self.assertEqual(get("/api/telemetry")[0], 401)
            self.assertEqual(get("/api/telemetry/events")[0], 401)
            cookie = f"soc_session={server.new_session()}"
            status, overview = get("/api/telemetry", cookie)
            self.assertEqual((status, overview["enabled"], len(overview["sensors"])), (200, False, 6))  # no collector: not receiving
            self.assertEqual(get("/api/telemetry/events?component=nothing", cookie)[0], 400)
            self.assertEqual(get("/api/telemetry/events?q=x", cookie)[1]["total"], 0)
        finally:
            server.shutdown()
            server.server_close()
            store.close()
            folder.cleanup()


if __name__ == "__main__":
    unittest.main()
