"""The figures behind the pages Observability, Detection, Evaluation and Business Resilience, counted by source and by service (soc_app/sources.py)."""

import time
import unittest
from types import SimpleNamespace

from soc_app import sources, state
from soc_app.intake import Intake
from soc_app.tactics import Tactics
from tests.test_connect import Desk
from tests.test_whole import Whole


class Figures(Desk):
    def setUp(self):
        super().setUp()
        self.now = time.time()
        self.controls = SimpleNamespace(call=lambda *a: {"isolated": ["records"]})
        self.telemetry = SimpleNamespace(store=self.store, connectors=self.desk, applications=None, wazuh=None, responder=SimpleNamespace(controls=self.controls), sealer=None)

    def visit(self, n: int, service: str = "portal", outcome: str = "forwarded", status: int = 200, address: str = "203.0.113.5", ago: float = 0, ms: float = 10) -> None:
        self.store.add([{"uid": f"v{service}{outcome}{status}{address}{ago}{i}", "time": state.stamp(self.now - ago), "component": "gateway", "kind": "request", "client_address": address,
                         "path": "/", "status": status, "service": service, "outcome": outcome, "ms": ms} for i in range(n)])

    def source(self, name: str) -> dict:
        return next(s for s in sources.overview(self.telemetry)["sources"] if s["name"] == name)

    def test_a_connected_tool_is_a_source_with_its_delay_and_its_state(self):
        self.store.intake = Intake(self.store)
        ident, _ = self.webhook("push_in")
        name = f"tool: {self.desk.saved[ident]['name']}"
        self.assertEqual((self.source(name)["events"], self.source(name)["last_s"], self.source(name)["delay"]), (0, None, None))
        self.desk.push(ident, "wrong", self.alert())
        self.assertEqual(self.source(name)["events"], 0)
        from soc_app import wire
        self.desk.take(ident, self.desk.saved[ident], [wire.outside("1", "Odd", "high", state.stamp(time.time() - 1200), "", "", "pc-1", "T1059", "Execution")])
        found = self.source(name)
        self.assertEqual((found["events"], found["kept"], found["state"], found["how"]), (1, 1, "late", "API"))
        self.assertAlmostEqual(found["delay"], 1200, delta=5)

    def test_a_tool_that_only_receives_is_no_source(self):
        ident, _ = self.webhook("alerts_out")
        self.assertNotIn(f"tool: {self.desk.saved[ident]['name']}", [s["name"] for s in sources.overview(self.telemetry)["sources"]])

    def test_alerts_are_counted_for_the_tool_that_raised_them_even_when_its_text_looks_like_the_key(self):
        for key, name in (("Falcon, high: pc-1", "Falcon"), ("Cortex, EU, critical: a, low: b", "Cortex, EU"), ("nonsense", "Connected tool")):
            self.assertEqual(sources.tool_of("DET-127", key), name)
        self.assertEqual([sources.tool_of(r, "") for r in ("DET-128", "DET-109", "DET-027", "DET-001", "DET-119")],
                         ["Model at the gateway", "Shield at the gateway", "Wazuh", "Rules of this SOC", "List of known marks"])
        one, two = self.attack("203.0.113.7"), self.attack("203.0.113.8", verdict="false_alarm", rule="DET-128")
        self.verifier.say(one["id"], True, "Ana")
        self.verifier.say(two["id"], False, "Ana")
        found = {s["source"]: s for s in sources.alerts_by_source(self.store)}
        self.assertEqual([(found[n]["alerts"], found[n]["asked"], found[n]["right"]) for n in ("Rules of this SOC", "Model at the gateway")], [(1, 1, 1), (1, 1, 0)])

    def test_each_service_as_its_visitors_had_it(self):
        self.visit(8)
        self.visit(1, outcome="blocked", status=403)
        self.visit(1, outcome="service did not answer", status=502)
        self.visit(3, service="records", outcome="service isolated", status=503, ago=120)
        self.visit(5, address="198.51.100.9")
        found = {s["id"]: s for s in sources.services(self.telemetry, 60, {"198.51.100.9"})}
        p, r = found["portal"], found["records"]
        self.assertEqual([p[k] for k in ("asked", "served", "refused", "unavailable", "attack", "available", "down_minutes", "ms", "now")], [10, 8, 1, 1, 5, 90.0, 0, 10, "open"])
        self.assertEqual([r[k] for k in ("asked", "unavailable", "available", "down_minutes", "now")], [3, 3, 0.0, 1, "closed by the SOC"])

    def test_nothing_known_is_not_shown_as_a_figure(self):
        self.visit(2, address="198.51.100.9")
        p = sources.services(self.telemetry, 60, {"198.51.100.9"})[0]
        self.assertEqual((p["asked"], p["available"], p["ms"]), (0, None, None))
        self.assertEqual(Tactics(self.store).accuracy()["checked"], 0)


class Pages(Whole):
    def test_the_pages_carry_the_figures(self):
        self.ask("GET", "/admin-backup/")
        self.assertIn("gateway", [s["name"] for s in self.call("GET", "/api/telemetry")[1]["data"]["sources"]])
        self.assertIn("connector", self.call("GET", "/api/telemetry")[1]["components"])
        self.assertEqual(len(self.call("GET", "/api/telemetry")[1]["data"]["hours"]), 24)
        self.assertIsInstance(self.call("GET", "/api/detection")[1]["day"], list)
        shown = self.call("GET", "/api/resilience")[1]
        self.assertTrue(shown["recovery"]["minutes"] and shown["restarts"])
        self.assertIsInstance(shown["services"], list)
        evaluation = self.call("GET", "/api/evaluation")[1]
        self.assertEqual(evaluation["outside_prediction"]["checked"], 0)
        self.assertIsInstance(evaluation["by_source"], list)


for name in [n for n in dir(Whole) if n.startswith("test_")]:
    setattr(Pages, name, None)  # those run in test_whole


if __name__ == "__main__":
    unittest.main()
