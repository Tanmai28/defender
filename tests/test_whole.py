"""The SOC put together the way run.py does it (App.attach), with every part on one store, and asked for every page. The other tests build only
the parts they need, so a mistake in the wiring would pass them all."""

import http.client
import json
import threading
import unittest
from pathlib import Path

from soc_app.runs import Company
from soc_app.server import GET, App, Server
from soc_app.telemetry import Collector
from soc_factory import llm
from tests.test_infra import ATTACKER
from tests.test_response import Responding


class Whole(Responding):
    def setUp(self):
        super().setUp()
        root = Path(self.folder.name)
        before = (list(llm.listeners), list(llm.limits))
        self.addCleanup(lambda: (llm.listeners.__setitem__(slice(None), before[0]), llm.limits.__setitem__(slice(None), before[1])))
        self.app = App(pace=0, company=Company(root / "created.json"), phone_file=root / "phone.json")
        self.app.connectors_file = root / "connectors.json"
        collector = Collector(0, self.store, "token")
        self.addCleanup(collector.server_close)
        self.app.attach(self.store, collector, self.responder.controls, root / "real_cases")
        self.server = Server(0, self.app)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.cookie = f"soc_session={self.server.new_session()}"

    def call(self, method: str, path: str, body=None, cookie=None) -> tuple[int, dict]:
        link = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=20)
        link.request(method, path, json.dumps(body) if body is not None else None, {
            "Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.server.server_port}", "Cookie": self.cookie if cookie is None else cookie})
        reply = link.getresponse()
        said = json.loads(reply.read())
        link.close()
        return reply.status, said

    def test_every_page_answers_with_every_part_in_place(self):
        self.ask("GET", "/admin-backup/")
        self.store.add([{"uid": "a", "time": "17/Dec/2026:10:00:00 +0530", "component": "applog", "kind": "request", "app": "shop", "client_ip": f"{ATTACKER}:999"}])
        for path in GET:
            status, said = self.call("GET", path)
            self.assertEqual(status, 200, f"{path}: {said}")
            self.assertIsNot(said.get("enabled"), False, path)
            self.assertEqual(self.call("GET", path, cookie="")[0], 401, path)
        self.assertTrue(all(self.call("GET", "/api/overview")[1]["parts"].values()))

    def test_the_executive_glance_counts_senders_nobody_has_identified(self):
        """A sender in no alert judged real who never signed in is unidentified: neither an attacker nor a user."""
        self.store.add([{"uid": f"g{i}", "time": "17/Dec/2026:10:00:00 +0530", "component": "applog", "kind": "request", "app": "shop", "path": "/x",
                         "status": 200, "client_ip": f"{ATTACKER}:999"} for i in range(3)])
        g = self.call("GET", "/api/glance")[1]
        self.assertGreaterEqual(g["requests"], 3)
        self.assertEqual(0, g["attack_requests"])
        self.assertGreaterEqual(g["senders"]["unidentified"], 1)
        self.assertEqual(g["senders"]["all"], g["senders"]["attackers"] + g["senders"]["visitors"] + g["senders"]["unidentified"])
        self.assertEqual({"all", "real", "false", "unsure"}, set(g["alerts"]))
        self.assertEqual({"Detect", "Judge", "Respond", "Fix", "Prove", "Person"}, set(g["story"]["counts"]))  # the response, step by step
        self.assertIn("asked", self.call("GET", "/api/register")[1])

    def test_a_browser_visit_from_an_attacker_s_address_is_not_an_attack_request(self):
        """Each request is judged on its own: an attack tool's requests count, a browser opening pages from the same address does not."""
        from unittest import mock
        one = lambda uid, agent, path="/": {"uid": uid, "time": "17/Dec/2026:10:00:00 +0530", "component": "applog", "kind": "request", "app": "shop",  # noqa: E731
                                            "path": path, "status": 200, "method": "GET", "user_agent": agent, "client_ip": f"{ATTACKER}:999"}
        self.store.add([one("b1", "Mozilla/5.0 (Windows NT 10.0) Edg/159.0", "/socket.io/"), one("b2", "Mozilla/5.0 (Windows NT 10.0) Edg/159.0"),
                        one("t1", "soc-attack-lab/agent", "/rest/products/search")])
        with mock.patch.object(self.app.telemetry.register, "senders", return_value={"attack": {ATTACKER}, "visitors": set()}):
            g = self.call("GET", "/api/glance")[1]
        self.assertEqual(1, g["attack_requests"])
        self.assertEqual(3, g["requests"])
        self.assertEqual(1, g["senders"]["attackers"])

    def test_the_data_page_the_cost_page_and_the_applications_page(self):
        self.store.add([{"uid": "a", "time": "17/Dec/2026:10:00:00 +0530", "component": "applog", "kind": "request", "app": "shop", "client_ip": f"{ATTACKER}:999"}] * 2)
        shown = self.call("GET", "/api/pipeline")[1]
        source = shown["intake"]["sources"][0]
        self.assertEqual([source[k] for k in ("source", "received", "names", "time", "values", "repeated", "kept")], ["application: shop", 2, 2, 2, 2, 1, 1])
        self.assertTrue(shown["gate"]["ready"])
        self.assertEqual(self.call("GET", "/api/pipeline/profile?source=application:%20shop")[1]["events"], 1)

        cost = self.call("GET", "/api/cost?terabytes=2&attacks=10")[1]
        self.assertEqual((cost["projection"]["terabytes"], cost["projection"]["attacks"]), (2, 10))
        for wrong in ("terabytes=x", "terabytes=nan", "terabytes=0", "attacks=-1", "attacks=1e3"):
            self.assertEqual(self.call("GET", f"/api/cost?{wrong}")[0], 400, wrong)
        self.assertEqual(self.call("POST", "/api/cost/limit", {"dollars": 3})[1]["limit"], 3)
        self.assertEqual(self.call("POST", "/api/cost/limit", {"dollars": -3})[0], 400)
        self.assertIn("ai_limit", [a["action"] for a in self.actions()])

        self.assertIn("Confirm", self.call("POST", "/api/applications/add", {"title": "Shop", "address": "http://127.0.0.1:1"})[1]["error"])
        self.assertIn("port of the SOC", self.call("POST", "/api/applications/add", {
            "title": "Shop", "mine": True, "address": f"http://127.0.0.1:{self.settings.ports['portal']}"})[1]["error"])
        self.assertEqual(self.call("POST", "/api/response/gate", {"mode": "loud"})[0], 400)

    def test_no_request_goes_to_an_ai_past_the_limit_of_this_soc(self):
        self.call("POST", "/api/cost/limit", {"dollars": 0})
        self.assertEqual(len(llm.limits), 1)
        self.assertIn("limit for today", llm.limits[0]())
        self.call("POST", "/api/cost/limit", {"dollars": 5})
        self.assertIsNone(llm.limits[0]())


if __name__ == "__main__":
    unittest.main()
