"""Tests for the asset register (soc_app/register.py): what attackers ask for leads to assets nobody listed, but only the application's own
answer makes one; the same check runs ahead of an attack; each asset says what it leads to and what is missing; and an open weak point
behind a door attackers asked for is shielded, closed and proven, inside the approved plan only. Real infrastructure on free ports.
"""

import http.client
import json
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from infra import portal, records
from soc_app import register as module
from soc_app import state
from soc_app.assets import Inventory
from soc_app.patching import Patcher
from soc_app.register import COMMON, Register, plain_path
from soc_app.server import App, Server
from soc_app.telemetry import Telemetry
from tests.test_brain import Brain
from tests.test_infra import ATTACKER, OTHER


class Registering(Brain):
    def setUp(self):
        super().setUp()
        self.patcher = Patcher(self.store, self.responder, self.detector)
        self.register = Register(self.store, self.controls, patcher=self.patcher)

    def sweep(self) -> dict[str, dict]:
        self.think()
        self.register.sweep()
        return {a["id"]: a for a in self.register.assets()}

    def attack(self, *paths: str, source: str = ATTACKER) -> None:
        """An attacker the Verifier rates real: it touches a decoy, and then asks for these paths."""
        for path in ("/admin-backup/", *paths):
            self.ask("GET", path, source=source)


class Discovering(Registering):
    def test_a_door_only_attackers_asked_for_is_found_confirmed_and_followed_to_the_data(self):
        with mock.patch.object(module, "COMMON", ()):  # attack traffic alone, without the SOC's own list of usual paths
            self.attack("/debug", "/phpmyadmin/")
            found = self.sweep()
        door = found["door:/debug"]
        self.assertEqual((door["found_by"], door["attackers"], door["visitors"], door["status"]), ("attack", 1, 0, "open"))
        self.assertTrue(door["confirmed"] and door["seen"])
        self.assertFalse(door["claimed"] or door["protected"])
        self.assertEqual(door["chain"], ["records-service", "records", "customer-records", "payments"])
        self.assertEqual({f["kind"] for f in door["findings"]}, {"weak", "unlisted"})
        self.assertEqual(door["owner"], "Customer services")  # its system has an owner, so nobody has to be asked for one

    def test_what_attackers_invent_and_the_socs_own_decoys_never_become_assets(self):
        self.attack("/phpmyadmin/", "/secret-vault", "/.env")
        found = self.sweep()
        names = {a["name"] for a in found.values()}
        self.assertFalse(names & {"/phpmyadmin/", "/secret-vault", "/.env", "/admin-backup", "/admin-backup/"})
        self.assertIsNone(self.register.get("/secret-vault"))  # nor do the agents ever hear of it
        wishes = {w["path"]: w["answer"] for w in self.register.overview()["wishes"]["top"]}
        self.assertEqual((wishes["/secret-vault"], wishes["/.env"]), ("missing", "decoy"))

    def test_the_question_whether_a_door_exists_opens_nothing_and_raises_nothing(self):
        before = self.controls.call("portal", "status")
        self.sweep()
        self.think()
        self.assertEqual(self.detector.alerts(), [])
        self.assertEqual(state.rows(self.store, "SELECT id FROM events WHERE kind IN ('decoy_touched', 'debug_page_viewed')"), [])
        self.assertEqual(self.controls.call("portal", "status"), before)

    def test_a_door_is_found_before_anyone_tries_it(self):
        found = self.sweep()  # no attack, no visitor
        self.assertEqual(found["door:/debug"]["attackers"], 0)
        self.assertIn("check", found["door:/debug"]["sources"])
        self.assertIn("check", found["door:/records-api/customers"]["sources"])  # the same usual paths, tried on every application
        self.assertEqual(self.waiting(), [])  # nobody asked for it yet: the self-scan, not the register, asks for its fix

    def test_the_list_is_contradicted_where_the_gateway_lets_the_outside_in(self):
        found = self.sweep()
        for ident in ("system:records", "door:/records-api/customers"):
            claim = [f["text"] for f in found[ident]["findings"] if f["kind"] == "claim"]
            self.assertEqual(len(claim), 1, found[ident]["findings"])
            self.assertIn("/records-api", claim[0])
        self.assertFalse([f for f in found["system:portal"]["findings"] if f["kind"] == "claim"])  # the Portal is meant for the outside

    def test_ordinary_visitors_show_doors_too_and_a_stranger_proves_nothing(self):
        name, password, home = self.customer()
        self.browse_in(name, password, home)
        self.ask("GET", "/help", source=home)
        self.ask("GET", "/logout", source=OTHER)  # never signed in, in no alert: neither an attacker nor a customer
        found = self.sweep()
        self.assertEqual((found["door:/help"]["found_by"], found["door:/help"]["visitors"]), ("visitors", 1))
        self.assertEqual(set(found["door:/logout"]["sources"]), {"code"})

    def test_the_register_measures_itself_against_the_applications_own_list(self):
        self.sweep()
        measure = self.register.overview()["measure"]
        self.assertEqual(measure["doors"], len(portal.ABOUT) + len(records.ABOUT))
        self.assertEqual(measure["found"] + len(measure["only_in_code"]), measure["doors"])
        self.assertIn("/account", measure["only_in_code"])  # nobody was there, and it is on no list of usual paths
        self.assertNotIn("/login", measure["only_in_code"])

    def test_every_page_of_the_portal_is_described(self):
        self.assertEqual(set(portal.ROUTES) | {"/static/", "/uploads/"}, set(portal.ABOUT))
        weak = {w for about in portal.ABOUT.values() for w in about.get("weaknesses", [])}
        self.assertEqual(weak, set(portal.WEAKNESSES))

    def test_one_scanner_cannot_fill_the_list(self):
        now = state.stamp()
        events = [{"uid": f"u{i}", "time": now, "component": "gateway", "kind": "request", "client_address": ATTACKER, "path": f"/guess-{i}x", "status": 404,
                   "outcome": "forwarded"} for i in range(400)]
        with mock.patch.object(module, "MAX_EACH", 50):
            with mock.patch.object(state, "rows", side_effect=self._with(events)):
                self.register.follow()
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM asset_touches").fetchone()[0], 50)

    def _with(self, events):
        real = state.rows
        rows = [{"id": 10_000_000 + i, **{k: e[k] for k in ("time", "component", "kind", "client_address", "path", "status")}, "data": json.dumps(e)}
                for i, e in enumerate(events)]
        return lambda store, sql, *args: rows if "FROM events WHERE id" in sql else real(store, sql, *args)

    def test_paths_are_kept_plain_and_numbers_are_one_door(self):
        self.assertEqual(plain_path("/records-api/customers/4711?x=<script>"), "/records-api/customers/0")
        self.assertEqual(plain_path("/a\x1b[31m\u202e"), "/a?[31m?")
        self.assertEqual(len(plain_path("/" + "a-" * 400)), 120)
        self.assertEqual(plain_path("/v2/users"), "/v2/users")
        self.assertTrue(all(plain_path(c) == c for c in COMMON))

    def test_requests_are_read_once(self):
        self.attack("/debug")
        self.sweep()
        self.register.sweep()
        again = Register(self.store, self.controls)  # after a restart
        again.sweep()
        self.assertEqual(self.store.db.execute("SELECT asks FROM asset_touches WHERE path = '/debug'").fetchone()[0], 1)

    def test_an_application_that_does_not_answer_closes_no_door(self):
        self.sweep()
        real = self.controls.call

        def silent(where, action, *more):
            if where == "portal":
                raise OSError("restarting")
            return real(where, action, *more)
        self.register.answers.clear()
        self.register.own.clear()
        with mock.patch.object(self.controls, "call", side_effect=silent):
            self.register.sweep()
        self.assertEqual(self.register.last["not_answering"], ["portal"])
        found = {a["id"]: a for a in self.register.assets()}
        self.assertEqual((found["door:/login"]["status"], found["identity:staff"]["status"]), ("open", "open"))


class Company(Registering):
    def test_ports_nobody_declared_are_doors_and_say_who_can_reach_them(self):
        inventory = Inventory(self.store, self.controls, self.detector, ports=lambda: {3389: "0.0.0.0", 9100: "127.0.0.1", 51000: "0.0.0.0"},
                              places=lambda: {3389: ["127.0.0.1", "0.0.0.0"], 9100: ["127.0.0.1"]})
        inventory.sweep()
        self.register.inventory = inventory
        found = self.sweep()
        self.assertEqual({f["kind"] for f in found["door:port 3389"]["findings"]}, {"exposed", "blind", "unlisted", "owner"})
        self.assertIn("Remote Desktop", found["door:port 3389"]["what"])
        self.assertNotIn("exposed", {f["kind"] for f in found["door:port 9100"]["findings"]})
        self.assertNotIn("door:port 51000", found)  # a short-lived port
        self.assertFalse([i for i in found if i == f"door:port {self.controls.ports['portal']}"])  # declared: the Portal is listed as itself

    def test_what_lies_behind_an_open_door_is_not_protected_until_the_door_is_closed(self):
        found = self.sweep()
        ways = " ".join(f["text"] for f in found["data:customer-records"]["findings"] if f["kind"] == "path")
        self.assertIn("/debug", ways)
        self.assertFalse(found["data:customer-records"]["protected"] or found["identity:staff"]["protected"])
        self.controls.call("portal", "close_weakness", {"id": "W-DEBUG-PAGE", "reason": "test"})
        found = self.sweep()
        self.assertTrue(found["data:customer-records"]["protected"], found["data:customer-records"])
        self.assertFalse(found["data:uploads"]["protected"])  # its own doors are still open

    def test_a_person_names_the_owner_and_the_gap_closes(self):
        ident = "system:this-server"
        found = self.sweep()
        self.assertEqual({f["kind"] for f in found[ident]["findings"]}, {"blind", "unlisted", "owner"})
        self.register.claim(ident, "IT  operations\n", "critical")
        asset = self.sweep()[ident]
        self.assertEqual((asset["owner"], asset["claimed"], asset["found_by"]), ("IT operations", True, "sweep"))
        self.assertEqual({f["kind"] for f in asset["findings"]}, {"blind"})  # naming an owner protects nothing by itself
        self.assertFalse(asset["protected"])
        for wrong in ((ident, " ", "low"), (ident, "IT", "huge"), ("door:/nowhere", "IT", "low")):
            with self.assertRaises(ValueError):
                self.register.claim(*wrong)

    def test_data_identities_software_and_suppliers_are_assets_too(self):
        self.register.supplychain = SimpleNamespace(last={"packages": 20, "web_packages": 4, "images": 1})
        self.register.facts = lambda: [("ai.example.com", "The AI provider")]
        found = self.sweep()
        self.assertTrue({"data:customer-records", "data:uploads", "identity:staff", "identity:records-service", "software:python", "supplier:ai.example.com"}
                        <= set(found))
        self.assertIn("unchecked", {f["kind"] for f in found["software:python"]["findings"]})
        self.assertFalse(found["supplier:ai.example.com"]["confirmed"])  # named in the settings, not checked
        self.assertEqual({a["type"] for a in found.values()}, set(module.TYPES))
        self.assertNotIn(self.secrets["service_credential"], json.dumps(self.register.overview()))

    def test_the_agents_read_a_confirmed_door_by_its_name(self):
        self.sweep()
        about = self.register.get("/debug")
        self.assertEqual((about["status"], about["opens_for"]), ("open", "anyone"))
        self.assertIn("Open weak point W-DEBUG-PAGE", about["findings"])


class Api(Registering):
    def call(self, method: str, path: str, body=None, cookie=None) -> tuple[int, dict]:
        link = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        link.request(method, path, json.dumps(body) if body is not None else None, {
            "Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.server.server_port}", "Cookie": self.cookie if cookie is None else cookie})
        reply = link.getresponse()
        said = json.loads(reply.read())
        link.close()
        return reply.status, said

    def test_the_page_reads_the_register_and_a_persons_word_is_in_the_audit_trail(self):
        folder = Path(self.store.db.execute("PRAGMA database_list").fetchone()[2]).parent
        app = App(company=SimpleNamespace(folder=folder), phone_file=folder / "phone.json",
                  telemetry=Telemetry(self.store, detector=self.detector, responder=self.responder, patcher=self.patcher, register=self.register))
        self.server = Server(0, app)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.cookie = f"soc_session={self.server.new_session()}"
        self.attack("/debug")
        self.sweep()
        self.assertEqual(self.call("GET", "/api/register", cookie="")[0], 401)
        status, shown = self.call("GET", "/api/register")
        self.assertEqual((status, shown["enabled"], shown["counts"]["by_attack"]), (200, True, 1))
        word = {"id": "door:/debug", "owner": "Platform team", "importance": "high"}
        self.assertEqual(self.call("POST", "/api/register/claim", word, cookie="")[0], 401)
        self.assertEqual(self.call("POST", "/api/register/claim", word)[0], 200)
        self.assertEqual(self.call("POST", "/api/register/claim", {**word, "owner": 5})[0], 400)
        self.assertEqual(self.call("POST", "/api/register/claim", {**word, "id": "door:/nowhere"})[0], 400)
        self.assertEqual(self.register.get("/debug")["owner"], "Platform team")
        self.assertIn(("person", "asset_claimed", "door:/debug"), [(a["actor"], a["action"], a["target"]) for a in self.actions()])


class Securing(Registering):
    def test_without_an_approved_plan_the_register_changes_nothing(self):
        self.attack("/debug")
        self.sweep()
        self.assertTrue(self.weaknesses()["W-DEBUG-PAGE"])
        self.assertEqual(self.controls.call("gateway", "status")["patches"], {})

    def test_a_weak_door_attackers_asked_for_is_shielded_closed_and_proven(self):
        self.attack()
        self.think()
        self.approve()  # the playbook blocks the sender; a refused request for the next door is still a lead
        self.assertEqual(self.ask("GET", "/debug")[0], 403)
        self.detect()
        done = []
        real = self.responder.request
        with mock.patch.object(self.responder, "request", side_effect=lambda action, args, *more: done.append((action, args["weakness_id"])) or real(action, args, *more)):
            self.register.sweep()
        self.assertEqual(done, [("virtual_patch", "W-DEBUG-PAGE"), ("close_weakness", "W-DEBUG-PAGE")])  # the shield first; no door they left alone
        self.assertFalse(self.weaknesses()["W-DEBUG-PAGE"])
        self.assertTrue(self.weaknesses()["W-UPLOAD-TYPE"])
        self.patcher.step()  # the self-scan proves it and lifts the shield
        self.assertNotIn("W-DEBUG-PAGE", self.controls.call("gateway", "status")["patches"])
        door = self.sweep()["door:/debug"]
        self.assertEqual((door["status"], door["protected"], door["findings"], door["found_by"]), ("closed", True, [], "attack"))
        self.assertIn("service password", door["what"])  # what it was is kept
        work = next(a for a in self.register.overview()["assets"] if a["id"] == "door:/debug")["work"]
        self.assertTrue(work[0]["shielded"] and work[0]["fixed"] and not work[0]["open"])
        self.assertEqual(self.ask("GET", "/debug", source=OTHER)[0], 404)

    def test_a_person_who_paused_patching_is_respected(self):
        self.attack("/debug")
        self.think()
        self.approve()
        self.patcher.set_paused(True)
        self.weaknesses_before = self.weaknesses()
        self.register.sweep()
        self.assertEqual(self.weaknesses(), self.weaknesses_before)

    def test_what_active_attackers_have_not_tried_yet_is_named_from_earlier_ones(self):
        self.attack("/robots.txt", "/debug", source=OTHER)
        self.think()
        self.store.db.execute("UPDATE events SET time = ? WHERE client_address = ?", (state.stamp(time.time() - 7200), OTHER))
        self.store.db.commit()
        self.register.sweep()
        self.attack("/robots.txt")
        self.sweep()
        likely = self.register.overview()["next"]
        self.assertEqual([(x["door"], x["chance"], x["earlier"]) for x in likely], [("/debug", 100, 1)])


class CatchAll(unittest.TestCase):
    def test_an_application_s_home_page_given_for_any_path_proves_no_door(self):
        """Juice Shop answers /.git/HEAD with its home page and 200: that is no door. A real file of its own size is."""
        r = Register.__new__(Register)
        r.home = {}
        self.assertFalse(r.catch_all("shop", "/.git/HEAD", 200, "10017"))  # the home page's size is not known yet: nothing is assumed
        self.assertFalse(r.catch_all("shop", "/", 200, "10017"))           # learned from its own answer to "/"
        self.assertTrue(r.catch_all("shop", "/.git/HEAD", 200, "10017"))
        self.assertTrue(r.catch_all("shop", "/admin/console", 200, 10017))
        self.assertFalse(r.catch_all("shop", "/ftp/acquisitions.md", 200, "928"))
        self.assertFalse(r.catch_all("shop", "/backup", 200, "8895"))
        self.assertFalse(r.catch_all("other", "/.git/HEAD", 200, "10017"))  # each application has its own home page
        self.assertFalse(r.catch_all("shop", "/x", 200, None))


if __name__ == "__main__":
    unittest.main()
