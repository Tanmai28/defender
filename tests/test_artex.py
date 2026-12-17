"""The ARTEX rows closed last: known marks, the supply chain, where the company's services connect to, retries and sudden stops,
services open to the network, unknown devices, and the AI key used elsewhere. No infrastructure and nothing sent: each part is given
what it would have read."""

import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from infra import netwatch
from soc_app import artex, state
from soc_app.activity import Activity
from soc_app.assets import DEVICE_LEARN, NEIGHBOUR, Inventory, reachable
from soc_app.detection import Detector
from soc_app.egress import Egress, judge
from soc_app.guard import ROTATE_AFTER, FloodGuard
from soc_app.indicators import Feed, NotAMark, from_stix, tidy
from soc_app.response import Responder
from soc_app.supplychain import SupplyChain, pins
from soc_app.telemetry import Store
from soc_app.ueba import Behavior
from soc_app.verify import Verifier

ROOT = Path(__file__).resolve().parent.parent
PLACE, OTHER = "45.33.32.156", "45.33.32.157"


class Parts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.store = Store(self.folder / "soc.db")
        self.addCleanup(self.store.db.close)
        self.detector = Detector(self.store)
        self.responder = Responder(self.store, mock.Mock(), detector=self.detector)
        self.activity = Activity(self.store)
        self.behavior = Behavior(self.store, self.detector, self.responder)
        self.verifier = Verifier(self.store, self.detector, self.responder, self.behavior)
        self.behavior.verifier = self.verifier
        self.number = 0

    def found(self, rule: str) -> list[dict]:
        return [a for a in self.detector.alerts(size=100) if a["rule"] == rule]

    def log(self, component: str, kind: str, at: float | None = None, **more) -> None:
        """One event, as the collector stores it."""
        self.number += 1
        self.store.add([{"uid": f"t-{self.number}", "time": state.stamp(at or time.time()), "component": component, "kind": kind, **more}])

    def learn(self, at: float, status: int, address: str = PLACE, path: str = "/account", kind: str = "request") -> None:
        self.number += 1
        self.behavior.learn({"id": 900000 + self.number, "time": state.stamp(at), "client_address": address, "client_id": "", "username": "", "kind": kind, "component": "gateway",
                             "path": path, "status": status, "data": {"user_agent": "probe", "method": "GET"}})


class Marks(Parts):
    def setUp(self):
        super().setUp()
        self.feed = Feed(self.store, self.detector, self.verifier, self.behavior)

    def test_a_mark_is_matched_and_alone_is_never_real(self):
        self.feed.add("address", PLACE, "a person")
        self.feed.add("program", "EvilScan/2", "{key} list")
        self.log("gateway", "request", client_address=PLACE, path="/", status=200, user_agent="curl")
        self.log("gateway", "request", client_address=OTHER, path="/", status=200, user_agent="Mozilla evilscan/2.1")
        self.log("gateway", "request", client_address="45.33.32.158", path="/", status=200, user_agent="Mozilla")
        self.feed.step()
        found = self.found("DET-119")
        self.assertEqual({a["key"] for a in found}, {PLACE, OTHER})
        self.assertIn("(key) list", next(a for a in found if a["key"] == OTHER)["explanation"])  # a source's name is no template
        self.verifier.step()
        for a in found:
            self.assertNotEqual(state.rows(self.store, "SELECT verdict FROM verdicts WHERE alert = ?", a["id"])[0]["verdict"], "real")

    def test_a_mark_that_fits_the_customers_is_set_aside(self):
        self.feed.add("program", "Chrome/131", "a person")
        with mock.patch.object(self.verifier, "established", return_value=True):
            for n in range(3):
                self.log("gateway", "request", client_address=f"127.0.0.{11 + n}", path="/", status=200, user_agent="Mozilla Chrome/131.0")
            self.feed.step()
        self.assertEqual(self.found("DET-119"), [])
        self.assertEqual(self.feed.overview()["indicators"][0]["status"], "too_broad")

    def test_what_is_no_mark_and_what_has_expired(self):
        for kind, value in (("address", "10.0.0.0/8"), ("program", "curl"), ("path", "/"), ("hash", "abc"), ("host", "localhost"), ("client", "zz"), ("other", "x"), ("address", None)):
            with self.assertRaises(NotAMark, msg=kind):
                tidy(kind, value)
        self.feed.add("address", PLACE, "a person", until=state.stamp(time.time() - 60))
        self.log("gateway", "request", client_address=PLACE, path="/", status=200)
        self.feed.step()
        self.assertEqual(self.found("DET-119"), [])
        self.assertEqual(self.feed.in_force(), 0)
        self.assertEqual(from_stix({"objects": [{"type": "indicator", "revoked": True, "pattern": "[ipv4-addr:value = '1.2.3.4']"}, {"type": "malware"}, "x"]}), [])


class Egressing(Parts):
    def test_each_kind_of_place_gets_its_own_name(self):
        rule = lambda *a, **k: (judge(*a, **k) or [{"id": None}])[0]["id"]  # noqa: E731
        self.assertEqual(rule("abc.webhook.site", "1.2.3.4", 443), "DET-122")
        self.assertEqual(rule("api.telegram.org", "1.2.3.4", 443), "DET-122")
        self.assertEqual(rule("notwebhook.site", "1.2.3.4", 443), "DET-116")
        self.assertEqual(rule("", "8.8.8.8", 53), "DET-121")
        self.assertEqual(rule("dns.google", "8.8.4.4", 443), "DET-121")
        self.assertEqual(rule("", "10.0.0.2", 53), "DET-121")
        self.assertIsNone(rule("", "10.0.0.2", 53, frozenset({"10.0.0.2"})))
        self.assertEqual(rule("bad.example.net", "1.2.3.4", 443, marks={"example.net": {"source": "x"}}), "DET-119")

    def test_reports_become_alerts_once(self):
        egress = Egress(self.store, self.detector, Feed(self.store))
        self.log("portal", "outbound_connection", remote_address="1.2.3.4", remote_host="x.requestbin.com", remote_port=443)
        self.log("records", "outbound_connection", remote_address="9.9.9.9", remote_host="", remote_port=53)
        self.assertEqual((egress.step(), egress.step()), (2, 0))
        self.assertIn("a request-capture service", self.found("DET-122")[0]["explanation"])
        self.assertIn("Quad9", self.found("DET-121")[0]["explanation"])
        self.assertEqual(len(egress.overview()["places"]), 2)

    def test_the_sensor_reports_places_outside_this_computer_once_and_never_raises(self):
        told = []
        with mock.patch.object(netwatch, "_sink", lambda kind, **data: told.append((kind, data))), mock.patch.dict(netwatch._told, clear=True):
            netwatch.watch("socket.connect", (None, ("127.0.0.1", 8102)))
            netwatch.watch("socket.getaddrinfo", ("Files.Example.net", 443, 0, 0, 0))
            netwatch.watch("socket.connect", (None, (PLACE, 443)))
            netwatch.watch("socket.connect", (None, (PLACE, 443)))
            netwatch.watch("socket.sendto", (None, ("8.8.8.8", 53)))
            netwatch.watch("socket.connect", (None, object()))
            netwatch.watch("socket.connect", ())
            netwatch.watch("open", ("x",))
        self.assertEqual([(k, d["remote_address"], d["remote_port"], d["transport"]) for k, d in told],
                         [("outbound_connection", PLACE, 443, "tcp"), ("outbound_connection", "8.8.8.8", 53, "udp")])
        self.assertEqual(told[0][1]["remote_host"], "files.example.net")


class Timing(Parts):
    def test_a_retry_schedule_is_told_from_a_person_trying_again(self):
        start = time.time() - 900
        for n in range(6):
            self.learn(start + 5.0 * n, 403)
        for n, at in enumerate((0, 2, 6, 14, 30, 62)):
            self.learn(start + at, 503, OTHER)
        for n, at in enumerate((0, 3, 17, 21, 60, 71)):
            self.learn(start + at, 403, "45.33.32.158")
        for n in range(8):
            self.learn(start + 5.0 * n, 200, "45.33.32.159")  # answered, so nothing is retried
        found = {a["key"]: a["explanation"] for a in self.found("DET-123")}
        self.assertEqual(set(found), {PLACE, OTHER})
        self.assertIn("seconds apart each time", found[PLACE])
        self.assertIn("twice as long", found[OTHER])

    def test_silence_right_after_a_refusal(self):
        start = time.time() - 100
        for address in (PLACE, OTHER):
            for n in range(30):
                self.learn(start + 0.7 * n, 200, address, f"/p{n}")
            self.learn(start + 22, 403, address)
        for n in range(5):
            self.learn(start + 26 + n, 403, OTHER)  # this one goes on
        self.learn(start + 22, 403, "45.33.32.158")    # this one was never busy
        self.assertEqual(self.behavior.silences(start + 40), 0)  # too early to say
        self.assertEqual(self.behavior.silences(start + 60), 1)
        self.assertEqual([a["key"] for a in self.found("DET-124")], [PLACE])
        self.assertEqual(self.behavior.silences(start + 61), 0)


class Network(Parts):
    def inventory(self, places: dict, devices: dict) -> Inventory:
        controls = SimpleNamespace(ports={"gateway": 8100, "portal": 8101, "records": 8102}, call=lambda *a: {"accounts": []})
        made = Inventory(self.store, controls, self.detector, ports=lambda: {8100: "0.0.0.0"}, egress=lambda: None, places=lambda: places, devices=lambda: devices)
        return made

    def test_an_internal_service_open_to_the_network(self):
        places = {8100: ["0.0.0.0"], 8101: ["127.0.0.1"], 8102: ["127.0.0.1"]}
        inventory = self.inventory(places, {})
        inventory.sweep()
        self.assertEqual(self.found("DET-125"), [])  # the gateway is the one door for others
        places[8102] = ["127.0.0.1", "0.0.0.0"]
        inventory.sweep()
        inventory.sweep()
        self.assertEqual([(a["key"], a["hits"]) for a in self.found("DET-125")], [("records:8102", 1)])
        self.assertEqual(reachable(["127.0.0.1", "[::1]", "local", "::ffff:127.0.0.1", "10.0.0.4", "any"]), ["10.0.0.4", "any"])

    def test_a_device_nobody_knew(self):
        devices = {"device:00:11:22:33:44:55": {"address": "10.0.0.7"}}
        inventory = self.inventory({}, devices)
        inventory.sweep()
        devices["device:00:11:22:33:44:56"] = {"address": "10.0.0.8"}
        inventory.sweep()
        self.assertEqual(self.found("DET-126"), [])  # the first hour only learns
        baseline = inventory.baseline()
        baseline["device"]["time"] = state.stamp(time.time() - DEVICE_LEARN - 1)
        state.put(self.store, "inventory_baseline", baseline)
        devices["device:00:11:22:33:44:57"] = {"address": "10.0.0.9"}
        inventory.sweep()
        self.assertEqual([a["key"] for a in self.found("DET-126")], ["00:11:22:33:44:57"])
        said = "  10.0.0.1              00-11-22-33-44-55     dynamic\r\n  224.0.0.22            01-00-5e-00-00-16     static\r\n"
        self.assertEqual(NEIGHBOUR.findall(said), [("10.0.0.1", "00-11-22-33-44-55")])


class Supply(Parts):
    class Package:
        def __init__(self, folder: Path, name: str, version: str, kept: bytes, now: bytes):
            self.metadata, self.version = {"Name": name}, version
            (folder / f"{name}.py").write_bytes(now)
            mark = base64.urlsafe_b64encode(hashlib.sha256(kept).digest()).rstrip(b"=").decode()

            class File(str):
                hash = SimpleNamespace(mode="sha256", value=mark)

                def locate(self):
                    return folder / str(self)
            self.files = [File(f"{name}.py")]

    def check(self, *packages) -> SupplyChain:
        (self.folder / "requirements.txt").write_text("good==1.0 \\\n    --hash=sha256:aa\nchanged==1.0 \\\n    --hash=sha256:bb\nother==2.0 \\\n    --hash=sha256:cc\n"
                                                      'absent==1 ; python_version < "3.11" \\\n    --hash=sha256:dd\n', encoding="utf-8")
        return SupplyChain(self.store, self.detector, self.folder, installed=lambda: packages)

    def test_a_changed_file_and_another_version_are_alerts_said_once(self):
        make = lambda *a: self.Package(self.folder, *a)  # noqa: E731
        supply = self.check(make("good", "1.0", b"x", b"x"), make("changed", "1.0", b"x", b"y"), make("other", "2.1", b"x", b"x"), make("extra", "1", b"x", b"x"))
        last = supply.step()
        supply.step()
        self.assertEqual({a["key"]: a["hits"] for a in self.found("DET-120")}, {"changed": 1, "other": 1})
        self.assertEqual(last["items"], ["extra is installed and nobody chose it."])

    def test_this_project_is_pinned(self):
        wanted = pins((ROOT / "requirements.txt").read_text(encoding="utf-8"))
        self.assertTrue({"anthropic", "openai", "pydantic", "pyyaml"} <= set(wanted))
        self.assertTrue(all(p["hashes"] for p in wanted.values()))
        self.assertIn("--require-hashes", (ROOT / "setup.ps1").read_text(encoding="utf-8"))
        items: list[str] = []
        supply = SupplyChain(self.store, None)
        self.assertGreater(supply._web(items), 0)
        self.assertGreater(supply._images(items), 0)
        self.assertEqual(items, [])


class Key(Parts):
    def test_the_key_used_elsewhere_and_the_age_of_the_key(self):
        guard = FloodGuard(self.store, self.detector)
        start = time.time() - 7200
        hour = {"start": state.stamp(start), "end": state.stamp(start + 3600)}
        self.assertIsNone(guard.outside_use([{**hour, "output": 4000}]))  # a call cut off half-way
        self.assertEqual(self.found("DET-118"), [])
        self.assertIn("the SOC itself asked for 0", guard.outside_use([{**hour, "output": 60_000}]))
        self.assertEqual(len(self.found("DET-118")), 1)
        now = time.time()
        self.assertFalse(guard.key_age("mark-a", now)["due"])
        self.assertTrue(guard.key_age("mark-a", now + 86400 * ROTATE_AFTER)["due"])
        self.assertEqual(guard.key_age("mark-b", now + 86400 * ROTATE_AFTER)["days"], 0)
        self.assertNotIn("mark-", json.dumps(guard.overview()["ai_key"]))


class Map(Parts):
    def test_the_map_follows_what_is_set_up_and_claims_nothing_proven(self):
        status = lambda facts: {r["id"]: r["status"] for r in artex.coverage(self.store, facts)["rows"]}  # noqa: E731
        bare, full = status({}), status({"connected": {"anthropic"}, "marks": 3})
        self.assertEqual((bare["T25"], bare["T27"]), ("partial", "partial"))
        self.assertEqual((full["T25"], full["T27"]), ("covered", "covered"))
        now = artex.coverage(self.store, {})
        self.assertEqual((now["totals"]["missing"], now["applicable"], now["seen_live"]), (0, 21, 0))


if __name__ == "__main__":
    unittest.main()
