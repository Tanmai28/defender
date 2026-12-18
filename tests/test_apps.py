"""Tests for the applications behind the gateway: a small weak application stands behind it, and real requests go through the door the gateway opened
for it. Nothing here calls an AI provider, a phone or the internet.
"""

import http.client
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

from infra.apps import check_app, exposed, sign_in_name, worked
from infra.mlgate import STOP_AT, Gate, Model, fields
from soc_app.applications import Applications
from soc_app.assets import Inventory
from soc_app.intake import Intake
from soc_app.logsource import LogSource, hide, parse
from soc_app.patching import Patcher
from soc_app.predict import Predictor
from soc_app.recovery import RecoveryClock
from soc_app.register import Register
from soc_app.response import ControlError
from soc_app.ueba import Behavior
from soc_app.verify import Verifier
from soc_factory.tools import Refused
from tests.test_infra import ATTACKER, OTHER, free_port
from tests.test_response import Responding


class Shop(BaseHTTPRequestHandler):
    """A weak application, as somebody might host it: no security headers, its repository in the served folder, a query put together from text."""

    server_version, protocol_version = "OldShop/1.2", "HTTP/1.1"

    def reply(self, status: int, body: str, kind: str = "text/html", **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body.encode())))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body.encode())

    def do_GET(self) -> None:
        url, seen = urlsplit(self.path), self.server.seen
        seen.append((self.path, dict(self.headers.items())))
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/":
            self.reply(200, "<h1>Shop</h1>" + ("<a href='/my/log-in?next=1'>Sign in</a>" if self.server.form else ""))
        elif url.path == "/.git/HEAD" and not self.server.repaired:
            self.reply(200, "ref: refs/heads/main\n", "text/plain")
        elif url.path == "/item" and self.server.safe:
            self.reply(200, json.dumps(self.server.db.execute("SELECT name FROM items WHERE id = ?", (query.get("id", ""),)).fetchall()), "application/json")
        elif url.path == "/item":
            try:
                found = self.server.db.execute(f"SELECT name FROM items WHERE id = '{query.get('id', '')}'").fetchall()
                self.reply(200, json.dumps(found), "application/json")
            except (sqlite3.Error, sqlite3.Warning) as e:
                self.reply(500, f"sqlite3.OperationalError: {e}")
        elif url.path == "/search":
            self.reply(200, f"<p>Nothing found for {query.get('q', '')}</p>")
        elif url.path == "/my/log-in" and self.server.form:
            self.reply(200, "<form method=post><input name=username><input name=password type=password></form>")
        elif url.path == "/away":
            self.reply(302, "", Location=f"http://127.0.0.1:{self.server.server_port}/item?id=1")
        else:
            self.reply(404, "<h1>Not here</h1>")

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.seen.append((self.path, dict(self.headers.items())))
        good = parse_qs(body.decode()).get("password") == ["right"]
        self.reply(200 if good else 401, "welcome" if good else "wrong password", "text/plain")

    def log_message(self, *args: object) -> None:
        pass


class Guarding(Responding):
    def setUp(self):
        super().setUp()
        self.store.intake = Intake(self.store)
        self.shop = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
        self.shop.safe, self.shop.seen, self.shop.repaired, self.shop.form, self.shop.db = False, [], False, False, sqlite3.connect(":memory:", check_same_thread=False)
        self.shop.db.executescript("CREATE TABLE items (id TEXT, name TEXT); INSERT INTO items VALUES ('1', 'A lamp')")
        threading.Thread(target=self.shop.serve_forever, daemon=True).start()
        self.behavior = Behavior(self.store, self.detector, self.responder)
        self.verifier = Verifier(self.store, self.detector, self.responder, self.behavior)
        self.responder.verifier = self.behavior.verifier = self.verifier
        self.patcher = Patcher(self.store, self.responder, self.detector)
        self.logs = LogSource(self.store)
        own = {*self.settings.ports.values(), *self.settings.decoy_ports}
        self.apps = self.responder.apps = Applications(self.store, self.controls, self.responder, self.detector, self.patcher, self.logs, own,
                                                       Path(self.folder.name) / "copies")
        self.door = free_port()

    def tearDown(self):
        next(s for s in self.servers if hasattr(s, "enforcement") and s.enforcement.doors).enforcement.doors.close_all()
        self.shop.shutdown()
        self.shop.server_close()
        self.shop.db.close()
        super().tearDown()

    def protect(self, **more: object) -> dict:
        return self.apps.add({"title": "Shop", "address": f"http://127.0.0.1:{self.shop.server_port}", "port": self.door, "mine": True, **more})

    def visit(self, path: str, form: dict | None = None, source: str = ATTACKER, **headers: str) -> tuple[int, dict, bytes]:
        link = http.client.HTTPConnection("127.0.0.1", self.door, timeout=10, source_address=(source, 0))
        sent, body = {k.replace("_", "-"): v for k, v in headers.items()}, None
        if form is not None:
            body, sent["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
        link.request("POST" if form is not None else "GET", path, body, sent)
        reply = link.getresponse()
        data = reply.read()
        link.close()
        return reply.status, dict(reply.getheaders()), data

    def work(self) -> None:
        """What the SOC's own threads do all the time, once, in their order."""
        self.detect()
        while self.behavior.step():
            pass
        self.responder.react()
        self.apps.follow()

    def state(self, finding: str) -> str:
        return next((f["status"] for f in self.apps.findings("shop") if f["id"] == finding), "")

    def patches(self) -> set[str]:
        return set(self.apps.guarded()["shop"]["patches"])


SQLI = "/item?id=1%27%20UNION%20SELECT%20name%20FROM%20sqlite_master--"


class Door(Guarding):
    def test_a_visitor_gets_the_application_and_the_soc_keeps_its_secrets(self):
        self.protect()
        status, headers, body = self.visit("/item?id=1", Cookie="soc_session=secret; basket=3; gw_client=0123456789abcdef", X_Forwarded_For="10.9.9.9")
        self.assertEqual((status, json.loads(body)), (200, [["A lamp"]]))
        got = {k.lower(): v for k, v in self.shop.seen[-1][1].items()}
        self.assertEqual(got["cookie"], "basket=3")  # never the SOC's own session
        self.assertEqual(got["x-forwarded-for"], ATTACKER)  # the address the gateway saw, not the one the visitor claims
        self.assertNotIn("x-network-secret", got)
        self.assertEqual(self.visit("/away")[1]["Location"], "/item?id=1")  # it does not send the visitor around the gateway

    def test_the_socs_own_ports_and_unsafe_addresses_are_refused(self):
        for address in (f"http://127.0.0.1:{self.settings.ports['records']}", "http://169.254.169.254/", "http://user:word@127.0.0.1:99", "file:///c:/x"):
            with self.assertRaises(ValueError, msg=address):
                self.protect(address=address)
        with self.assertRaises(ValueError):
            self.apps.add({"title": "Shop", "address": "http://127.0.0.1:99"})  # nobody said it is theirs
        with self.assertRaises(ValueError):
            check_app({"id": "portal", "title": "x", "upstream": "http://127.0.0.1:9999", "port": 9998}, set())
        self.assertEqual(self.apps.guarded(), {})

    def test_removing_it_closes_the_door(self):
        self.protect()
        self.assertEqual(self.visit("/")[0], 200)
        self.apps.remove("shop")
        with self.assertRaises(OSError):
            self.visit("/")
        self.assertEqual(self.apps.overview()["apps"], [])

    def test_two_ways_to_say_where_a_body_ends_are_refused(self):
        self.protect()
        self.assertEqual(self.visit("/", Transfer_Encoding="chunked")[0], 411)
        self.assertFalse(any(p == "/" and "defender" not in h.get("User-Agent", "") for p, h in self.shop.seen))

    def test_a_password_is_never_in_the_log_and_the_account_is_named_with_its_application(self):
        self.protect()
        self.visit("/login", {"username": "ann", "password": "not-this-one"})
        self.visit("/login", {"username": "ann", "password": "right"}, source=OTHER)
        self.eventually("application", "login_success")
        text = (self.settings.state / "logs" / "application.jsonl").read_text(encoding="utf-8") + (self.settings.state / "logs" / "gateway.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("not-this-one", text)
        self.assertEqual([e["username"] for e in self.log("application", "login_failure")], ["ann@shop"])


class SelfTest(Guarding):
    def test_findings_are_covered_proven_and_closed_when_repaired(self):
        self.approve()
        self.protect()
        self.assertEqual(self.visit("/.git/HEAD")[0], 200)
        self.apps.step()
        self.assertEqual(self.patches(), {"A-EXPOSED-FILE", "A-HEADERS"})
        self.assertEqual((self.state("file:/.git/HEAD"), self.state("headers")), ("covered", "covered"))
        self.assertEqual(self.visit("/.git/HEAD")[0], 403)
        headers = self.visit("/")[1]
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertNotIn("Server", headers)  # it named its version
        self.shop.repaired = True
        self.apps.step()
        self.assertEqual(self.state("file:/.git/HEAD"), "closed")
        self.assertEqual(self.patches(), {"A-HEADERS"})  # the stand-in goes when the application itself is repaired

    def test_without_an_approved_plan_it_asks_and_changes_nothing(self):
        self.protect()
        self.apps.step()
        self.apps.step()
        self.assertEqual(self.patches(), set())
        waiting = [(w["action"], w["target"]) for w in self.responder.overview()["waiting"]]
        self.assertEqual(waiting, [("virtual_patch", "shop")] * 2)  # one for each kind, not one for each round
        self.assertEqual(self.state("file:/.git/HEAD"), "open")

    def test_a_patch_a_person_took_back_stays_off(self):
        self.approve()
        self.protect()
        self.apps.step()
        number = next(a["number"] for a in self.actions() if a["action"] == "virtual_patch" and a["args"]["weakness_id"] == "A-HEADERS")
        self.assertEqual(self.responder.undo(number)["outcome"], "done")
        self.apps.step()
        self.assertNotIn("A-HEADERS", self.patches())

    def test_the_deeper_test_finds_the_weak_query_and_proves_the_cover(self):
        self.approve()
        self.protect()
        self.visit("/item?id=1", source=OTHER)
        self.visit("/search?q=lamp", source=OTHER)
        self.work()
        found = self.apps.deep("shop")
        self.assertLessEqual(found["requests"], 40)
        ids = {f["id"]: f["status"] for f in self.apps.findings("shop") if f["id"].startswith("deep:")}
        self.assertEqual(ids, {"deep:sql:/item:id": "covered", "deep:xss:/search:q": "covered"})
        self.assertEqual(self.visit(SQLI)[0], 403)
        self.assertEqual(self.visit("/item?id=1", source=OTHER)[0], 200)  # everyone else goes on

    def test_the_self_test_raises_no_alert(self):
        listening = {1: "127.0.0.1"}
        inventory = Inventory(self.store, self.controls, self.detector, ports=lambda: dict(listening))
        inventory.doors = self.apps.ports
        inventory.sweep()
        self.protect()
        listening.update({self.door: "127.0.0.1", self.shop.server_port: "127.0.0.1"})
        inventory.sweep()  # the door that the SOC opened itself, and the application a person named, are no surprise
        self.apps.step()
        self.work()
        self.assertEqual(self.detector.alerts(), [])


class Attack(Guarding):
    def test_an_attack_on_the_application_is_seen_blocked_covered_and_followed(self):
        self.approve()
        self.protect()
        self.visit("/item?id=1", source=OTHER)
        self.assertEqual(self.visit(SQLI)[0], 200)  # watching only: the attack works
        for path in ("/item?id=..%2f..%2f..%2fetc%2fpasswd", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"):
            self.visit(path)
        self.work()
        alert = next(a for a in self.detector.alerts() if a["rule"] == "DET-109")
        self.assertEqual(self.verifier.get(alert["id"])["verdict"], "real")
        self.assertTrue({"A-INJECTION"} <= self.patches())
        self.assertEqual(self.visit(SQLI, source=OTHER)[0], 403)  # covered for everyone, also for an attacker from a new address
        self.assertEqual(self.visit("/item?id=1", source=OTHER)[0], 200)
        self.assertEqual(self.state("reached:A-INJECTION"), "open")
        self.apps.prove("shop")
        self.assertEqual(self.state("reached:A-INJECTION"), "covered")
        who = self.apps.attackers("shop")
        self.assertEqual((len(who), who[0]["campaign"], who[0]["answered"]), (1, alert["campaign"], 3))
        self.assertFalse(any(a["target"] in ("portal", "records-service") for a in self.actions() if a["outcome"] == "done"))  # the Portal was not attacked
        self.assertIn("/item", [p["path"] for p in self.apps.overview()["apps"][0]["pages"]])

    def test_a_repair_closes_as_proven_only_when_the_same_question_showed_the_weakness_before(self):
        self.approve()
        self.protect()
        self.visit("/item?id=1", source=OTHER)
        self.visit(SQLI)
        self.work()
        self.apps.cover_fresh(time.time() + 60)
        self.assertEqual(self.state("reached:A-INJECTION"), "covered")  # at once, without waiting for the self-test
        said = self.apps.repaired("shop", "reached:A-INJECTION", word=True)
        self.assertEqual((said["ok"], said["result"]), (False, "shows"))  # a person's word does not close what still shows
        self.assertEqual(self.state("reached:A-INJECTION"), "covered")
        self.shop.safe = True
        said = self.apps.repaired("shop", "reached:A-INJECTION")
        self.assertEqual((said["ok"], said["result"]), (True, "proven"), said)
        self.assertEqual(self.state("reached:A-INJECTION"), "closed")
        self.assertNotIn("A-INJECTION", self.patches())  # also the cover that the attack brought

    def test_a_repair_nobody_can_see_closes_on_a_persons_word_and_stays_covered(self):
        self.approve()
        self.protect()
        self.shop.safe = True  # the weakness was never tried while it was there
        self.visit("/item?id=1", source=OTHER)
        self.visit(SQLI)
        self.work()
        self.apps.cover_fresh(time.time() + 60)
        self.assertEqual(self.apps.repaired("shop", "reached:A-INJECTION")["result"], "unclear")
        self.assertEqual(self.state("reached:A-INJECTION"), "covered")
        self.assertEqual(self.apps.repaired("shop", "reached:A-INJECTION", word=True)["result"], "word")
        self.assertEqual((self.state("reached:A-INJECTION"), "A-INJECTION" in self.patches()), ("closed", True))

    def test_an_attack_on_an_application_is_predicted_there_and_never_at_the_portal(self):
        predictor = Predictor(self.store, self.detector, self.responder, self.verifier)
        self.approve()
        self.protect()
        self.visit(SQLI)
        self.work()
        predictor.step()
        campaign = self.detector.campaigns()[0]["id"]
        self.assertEqual([(s["step"], s["apps"]) for s in predictor.seen(campaign)], [("app_inject", ["shop"])])
        mine = [a for a in self.actions() if a["actor"] == "soc predictor" and a["outcome"] == "done"]
        self.assertEqual({(a["action"], a["target"]) for a in mine}, {("virtual_patch", "shop")})
        self.assertLessEqual({"A-TRAVERSAL", "A-SCRIPT-UPLOAD", "A-NO-LOCKOUT"}, self.patches())
        self.assertTrue(all(w["open"] for w in self.controls.call("portal", "status")["weaknesses"]))  # the Portal was not touched
        self.assertEqual(predictor.next_steps(campaign), [])  # every predicted door at the shop is closed now
        seen = predictor.overview()["campaigns"][0]
        self.assertEqual((seen["apps"], seen["portal"]), (["shop"], False))
        self.assertIn("at shop", next(c["why"] for c in seen["closed_off"] if c["step"] == "app_upload"))
        self.visit("/item?id=..%2f..%2f..%2fetc%2fpasswd")
        self.detect()
        self.assertTrue(any(p["attempts_stopped"] for p in predictor.prevented() if p["closed"] == "A-TRAVERSAL at shop") or
                        self.responder.controls.call("gateway", "status")["blocks"])

    def test_an_attack_names_the_assets_it_went_to_by_their_id(self):
        register = Register(self.store, self.controls)
        register.applications = self.apps
        self.approve()
        self.protect()
        self.visit("/item?id=1", source=OTHER)
        self.visit(SQLI)
        self.visit("/no-such-page")
        self.work()
        register.sweep()
        alert = next(a for a in self.detector.alerts() if a["rule"] == "DET-109")
        self.assertEqual(register.about(alert, lambda: self.detector.evidence(alert["evidence"])), ["system:shop", "door:shop/item"])
        campaign = self.detector.campaigns()[0]
        hit = {a["id"]: a for a in register.involved(campaign, self.detector)["assets"]}
        self.assertEqual(set(hit), {"system:shop", "door:shop/item"})  # what was only asked for is no asset
        self.assertEqual((hit["system:shop"]["asks"], hit["system:shop"]["answered"], hit["door:shop/item"]["part_of"]), (2, 1, "system:shop"))
        shop = next(a for a in register.assets() if a["id"] == "system:shop")
        self.assertEqual((shop["attackers"], shop["visitors"], "attack" in shop["sources"]), (1, 1, True))
        self.visit(SQLI)  # refused now: blocked, and covered
        self.work()
        register.sweep()
        again = {a["id"]: a for a in register.involved(campaign, self.detector)["assets"]}
        self.assertEqual((again["system:shop"]["asks"], again["system:shop"]["refused"]), (3, 1))

    def test_the_clock_waits_for_the_cover_of_the_application_that_was_attacked(self):
        clock = RecoveryClock(self.store, self.detector, self.responder, settle=0)
        self.approve()
        self.protect()
        self.visit(SQLI)
        self.detect()
        while self.behavior.step():
            pass
        self.verifier.step()  # rated real, and nothing has answered it yet
        with mock.patch.object(clock, "_drive"):
            missing = " ".join(clock.step()[0]["missing"])
        self.assertIn("shop is not covered against what was sent (A-INJECTION)", missing)
        self.responder.react()
        self.apps.follow()
        self.assertIn("not proven", " ".join(clock.step()[0]["missing"]))
        self.apps.cover_fresh(time.time() + 60)
        self.assertEqual(clock.step()[0]["status"], "recovered")

    def test_password_guessing_at_the_application_is_stopped_and_the_account_locked(self):
        self.approve()
        self.protect()
        for _ in range(5):
            self.visit("/login", {"username": "ann", "password": "guess"})
        self.visit("/login", {"username": "ann", "password": "right"})
        self.work()
        self.assertIn("DET-009", {a["rule"] for a in self.detector.alerts()})
        self.assertEqual(self.apps.guarded()["shop"]["locked"], ["ann"])
        self.assertIn("A-NO-LOCKOUT", self.patches())
        self.assertEqual(self.visit("/login", {"username": "ann", "password": "right"}, source=OTHER)[0], 403)
        self.assertEqual(self.visit("/login", {"username": "bob", "password": "right"}, source=OTHER)[0], 200)
        self.assertIn("ann@shop is locked", self.responder.unresolved())
        number = next(a["number"] for a in self.actions() if a["action"] == "disable_account")
        self.assertEqual(self.responder.undo(number)["outcome"], "done")
        self.assertEqual(self.visit("/login", {"username": "ann", "password": "right"}, source=OTHER)[0], 200)

    def test_guessing_is_limited_before_anyone_guesses_and_one_persons_mistakes_stop_nobody_else(self):
        self.approve()
        self.shop.form = True
        self.protect()
        self.apps.step()  # the self-test sees the sign-in page. No detection runs in this test: the door alone must hold
        self.assertEqual((self.state("sign-in"), "A-NO-LOCKOUT" in self.patches()), ("covered", True))
        tries = [self.visit("/login", {"username": "ann", "password": "guess"})[0] for _ in range(7)]
        self.assertEqual(tries, [401] * 5 + [429] * 2)
        self.assertEqual(self.visit("/login", {"username": "Ann", "password": "right"})[0], 429)  # the right guess comes too late, however it is written
        self.assertEqual(self.visit("/login", {"username": "bob", "password": "right"})[0], 200)  # a colleague behind the same address
        self.assertEqual(self.visit("/login", {"username": "ann", "password": "right"}, source=OTHER)[0], 200)
        self.detect()  # the detector works now: what the door stopped is still seen, and whose it was
        self.visit("/login", {"username": "ann", "password": "guess"})
        self.detect()
        self.assertIn(("DET-006", "ann@shop"), {(a["rule"], a["key"]) for a in self.detector.alerts()})
        sprayed = [self.visit("/login", {"username": f"user{i}", "password": "Summer2026"}, source=OTHER)[0] for i in range(22)]
        self.assertEqual((sprayed.count(401), sprayed[-2:]), (20, [429, 429]))  # one password for many accounts
        self.apps.repaired("shop", "sign-in")
        self.apps.step()
        self.assertEqual((self.state("sign-in"), "A-NO-LOCKOUT" in self.patches()), ("closed", False))  # a person says that the application does it itself

    def test_what_the_soc_cannot_do_for_an_application_it_says(self):
        self.approve()
        self.protect()
        for action, args in (("force_recheck", {"target": "ann@shop"}), ("reset_credentials", {"target": "ann@shop"}),
                             ("close_weakness", {"target": "shop", "weakness_id": "A-INJECTION"}), ("virtual_patch", {"target": "shop", "weakness_id": "W-DEBUG-PAGE"})):
            self.assertEqual(self.responder.act(action, {**args, "reason": "test"})["outcome"], "refused", action)
        self.assertTrue(self.responder.why_ask("isolate_host", "shop", "critical"))  # cutting somebody's application off is a person's decision
        self.assertEqual(self.responder.act("isolate_host", {"target": "shop", "reason": "test"})["outcome"], "done")
        self.assertEqual(self.visit("/")[0], 503)
        self.assertEqual(self.responder.act("reconnect_host", {"target": "shop", "reason": "test"})["outcome"], "refused")  # not proven yet
        self.apps.step()
        self.assertTrue(self.responder.act("verify_repair", {"target": "shop"})["result"]["passed"])
        self.assertEqual(self.responder.act("reconnect_host", {"target": "shop", "reason": "test"})["outcome"], "done")
        self.assertEqual(self.visit("/")[0], 200)


class ModelGate(Guarding):
    ODD = "/search?q=%3Cbody%20onpageshow%3Dalert(1)%3E"  # an attack in a form that the shield has no sign for

    def test_it_predicts_an_attack_and_leaves_ordinary_text_alone(self):
        gate = Gate({})
        self.assertEqual(gate.predict("/search", "q=%3Cbody%20onpageshow%3Dalert(1)%3E")[0], "xss")
        self.assertEqual(gate.predict("/item", "id=1' AND (SELECT 1 FROM users LIMIT 1)='1")[0], "sqli")
        for query in ("q=red lamp for the kitchen", "q=O'Brien", "page=2&sort=price", "email=ann@example.com"):
            self.assertIsNone(gate.predict("/search", query), query)
        self.assertIsNone(gate.predict("/", ""))
        # A known mistake: a sentence that reads like a query is reported. It stays below what stop mode refuses, so the customer gets their page.
        self.assertLess(gate.predict("/search", "q=select a table from our range")[1], STOP_AT)

    def test_a_changed_model_file_is_not_used(self):
        with tempfile.TemporaryDirectory() as folder:
            from infra.mlgate import FOLDER
            for f in FOLDER.iterdir():
                if f.is_file():
                    (Path(folder) / f.name).write_bytes(f.read_bytes())
            target = Path(folder) / "kit1_lite_vocab.json"
            target.write_bytes(target.read_bytes() + b" ")
            with self.assertRaises(Exception):
                Model(Path(folder))
            self.assertIsNone(Gate({}, Path(folder)).predict("/item", "id=1' OR '1'='1"))  # the gateway goes on without it

    def test_it_reads_no_password(self):
        self.assertEqual(fields("application/x-www-form-urlencoded", b"user=ann&password=topsecret"), ["user=ann"])
        self.assertNotIn("topsecret", " ".join(fields("application/json", b'{"user": "ann", "password": "topsecret"}')))

    def test_it_stops_only_after_a_person_turned_that_on_and_the_stop_switch_ends_it(self):
        self.protect()
        self.assertEqual(self.visit(self.ODD)[0], 200)
        seen = self.eventually("gateway", "prediction")[0]
        self.assertEqual((seen["action"], seen["label"], seen["app"]), ("seen", "xss", "shop"))
        self.assertGreaterEqual(seen["confidence"], 0.99)
        self.responder.set_gate("stop")
        self.responder.tell_shield()
        self.assertEqual(self.visit(self.ODD)[0], 403)
        self.assertEqual(self.visit("/search?q=lamp")[0], 200)  # the sender is not held
        self.responder.set_kill_switch(True, "test")
        self.assertEqual(self.visit(self.ODD)[0], 200)
        with self.assertRaises(Refused):
            self.responder.set_gate("stop")

    def test_its_prediction_is_an_alert_the_verifier_judges(self):
        self.protect()
        self.visit(self.ODD)
        self.work()
        alert = next(a for a in self.detector.alerts() if a["rule"] == "DET-128")
        self.assertIn("sure", alert["explanation"])
        self.assertEqual(self.verifier.get(alert["id"])["verdict"], "real")


class Logs(Guarding):
    def setUp(self):
        super().setUp()
        self.file = Path(self.folder.name) / "access.log"
        self.file.write_text("", encoding="utf-8")

    def line(self, request: str, status: int = 200, address: str = ATTACKER) -> None:
        when = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
        with self.file.open("a", encoding="utf-8") as f:
            f.write(f'{address} - - [{when}] "{request} HTTP/1.1" {status} 12 "-" "Mozilla/5.0"\n')

    def test_an_attack_in_a_log_alone_is_found_and_nothing_is_claimed_to_be_stopped(self):
        self.approve()
        self.apps.add({"title": "Old site", "log": str(self.file), "mine": True})
        for path in (SQLI, "/..%2f..%2fetc%2fpasswd"):
            self.line(f"GET {path}")
        self.logs.step()
        self.work()
        alert = next(a for a in self.detector.alerts() if a["rule"] == "DET-109")
        self.assertIn(f"address:{ATTACKER}", alert["subjects"])
        self.assertFalse(any(a["action"] == "virtual_patch" for a in self.actions()))
        a = self.apps.overview()["apps"][0]
        self.assertEqual((a["id"], a["guarded"], a["log"]["lines"]), ("old-site", "", 2))
        self.assertEqual([f["id"] for f in a["findings"]], ["reached:A-INJECTION", "reached:A-TRAVERSAL"])

    def test_a_request_the_gateway_passed_on_is_not_counted_twice(self):
        self.protect(log=str(self.file))
        self.line(f"GET {SQLI}", address="127.0.0.1")  # the application sees the gateway's address
        self.line("GET /around", address=OTHER)         # this one did not come through the gateway
        self.logs.step()
        self.work()
        rows = self.store.search("", size=50)["events"]
        mine = [e for e in rows if e["component"] == "applog"]
        self.assertEqual(sorted((e["path"], bool(e["data"].get("via_gateway")), e["client_address"]) for e in mine),
                         [("/around", False, OTHER), ("/item", True, "")])

    def test_lines_of_many_kinds_and_secrets_in_them(self):
        self.assertEqual(parse('{"level":"info","ts":"2026-12-17T10:00:00Z","remote_ip":"10.0.0.1","uri":"/a?b=1","status":200,"password":"x"}', [])["path"], "/a")
        self.assertNotIn("password", parse('{"msg":"hello","password":"topsecret"}', []))
        self.assertNotIn("topsecret", hide("GET /x?token=topsecret&y=1"))
        self.assertIsNone(parse("", []))
        with self.assertRaises(ValueError):
            self.logs.add("x", str(Path(__file__).parent))  # the SOC's own folder

    def test_messy_events_are_put_in_order_counted_and_noise_is_left_out(self):
        event = {"uid": "a", "component": "applog", "app": "x", "kind": "request", "method": "GET", "status": "200", "path": "/a", "clientip": "::ffff:10.0.0.7", "time": 1797500000}
        self.store.add([event, event, {**event, "uid": "b", "path": "/logo.png"}, {"uid": "c"}])
        kept = [e for e in self.store.search("", size=50)["events"] if e["component"] == "applog"]
        self.assertEqual([(e["client_address"], e["status"], e["time"][:4]) for e in kept], [("10.0.0.7", 200, "2026")])
        total = self.store.intake.overview()["total"]
        self.assertEqual((total["received"], total["kept"], total["repeated"], total["noise"], total["invalid"]), (4, 1, 1, 1, 1))


class Small(unittest.TestCase):
    def test_whether_a_sign_in_worked_is_read_from_the_answer(self):
        self.assertTrue(worked(302, [("Location", "/home")], b""))
        self.assertFalse(worked(302, [("Location", "/login?error=1")], b""))
        self.assertFalse(worked(200, [], b"<input type='password'>"))
        self.assertIsNone(worked(500, [], b""))
        self.assertEqual(sign_in_name("application/json", b'{"email": "a@b.example", "password": "x"}'), "a@b.example")
        self.assertIsNone(sign_in_name("application/json", b'{"email": "a@b.example"}'))

    def test_files_no_visitor_needs(self):
        for path in ("/.git/config", "/.env", "/db.sql", "/backup.zip", "/%2egit/HEAD", "/wp-config.php.bak"):
            self.assertTrue(exposed(path), path)
        for path in ("/", "/environment", "/login", "/catalog", "/a.gitignore.html", "/images/logo.png"):
            self.assertFalse(exposed(path), path)


class DatedLogs(unittest.TestCase):
    def test_a_folder_of_logs_named_by_day_is_read(self):
        """Juice Shop writes access.log.2026-12-18, a file a day: a folder of such files is a log, and other files beside them are not."""
        with tempfile.TemporaryDirectory() as folder:
            for name in ("access.log.2026-12-17", "access.log.2026-12-18", "access.log.1", "notes.md", "app.log.bak", "package.json"):
                (Path(folder) / name).write_text("x", encoding="utf-8")
            found = {p.name for p in LogSource.__new__(LogSource).files(Path(folder))}
            self.assertEqual({"access.log.2026-12-17", "access.log.2026-12-18", "access.log.1"}, found)


class HomePageIsNoPage(unittest.TestCase):
    def test_pages_answered_only_with_the_home_page_are_not_pages_nor_doors(self):
        """Juice Shop gives its home page for /.env: counted again from the stored events, that is no page and no door; /backup is."""
        from soc_app import state
        from soc_app.telemetry import Store
        with tempfile.TemporaryDirectory() as folder:
            store = Store(Path(folder) / "soc.db")
            Register(store, None)
            apps = Applications(store, None)
            state.put(store, "applications", {"shop": {"title": "Shop"}})
            now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
            ask = lambda uid, path, size: {"uid": uid, "time": now, "component": "applog", "kind": "request", "client_address": "10.0.0.9",  # noqa: E731
                                            "path": path, "status": 200, "app": "shop", "bytes": size, "method": "GET"}
            store.add([ask("1", "/.env", "10017"), ask("2", "/", "10017"), ask("3", "/backup", "8895"), ask("4", "/.git/HEAD", 10017)])
            with store.lock, store.db:  # as stored before the home page was told apart
                store.db.execute("INSERT INTO app_pages VALUES ('shop', '/.env', 1, 1, 0, ?, ?, '')", (now, now))
                store.db.execute("INSERT INTO asset_register (id, type, name, status, details, sources, confirmed) VALUES ('door:shop/.env', 'door', 'shop/.env', 'open', '{}', '{}', 1)")
            self.assertEqual(1, apps.recount())
            self.assertEqual(0, apps.recount())  # once
            apps.follow()
            pages = {r["path"]: r["answered"] for r in state.rows(store, "SELECT path, answered FROM app_pages")}
            self.assertEqual({"/": 1, "/backup": 1}, pages)
            self.assertEqual([], state.rows(store, "SELECT id FROM asset_register WHERE id = 'door:shop/.env'"))
            asked = apps.asked({"10.0.0.9"})  # the page that says door or not, for each path asked
            what = {p["path"]: (p["what"], p["asks"], p["by_attackers"]) for p in asked["paths"]}
            self.assertEqual(("home page only", 1, 1), what["/.env"])  # asked before "/" was seen, and still told apart
            self.assertEqual(("door", 1, 1), what["/backup"])
            self.assertEqual({"paths": 4, "doors": 2, "home_page_only": 2, "not_found": 0, "refused": 0, "errors": 0}, asked["apps"]["shop"])
            store.db.close()


if __name__ == "__main__":
    unittest.main()
