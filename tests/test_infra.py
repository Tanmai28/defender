"""Tests for the company infrastructure. Each test starts the real servers on free ports, with its own
made-up company in a temporary folder, and sends real requests. Nothing here calls Azure or a phone.
"""

import http.client
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import uuid
from pathlib import Path
from urllib.parse import urlencode

from infra import gateway, portal, records
from infra.common import HOST, KNOWN_GOOD, ROOT, Settings, totp
from infra.decoys import Decoys
from infra.gateway import Enforcement
from infra.host_sensor import HostSensor
from infra.setup import WEAK_PASSWORD, prepare
from infra.shield import HOLD_MINUTES, MAX_HOLDS, Shield, content
from infra.intruders import BURSTS, NETWORK, PASSWORDS, SCENARIOS, Intruders
from infra.traffic import Customer, Traffic, second_address

ATTACKER, OTHER = "127.0.0.66", "127.0.0.67"


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


class Company(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        self.settings = Settings(state=root / "state", secrets_file=root / "secrets.json",
                                 ports={n: free_port() for n in ("gateway", "gateway_admin", "portal", "records")}, decoy_ports={free_port(): "SSH"})
        prepare(self.settings)
        self.secrets = self.settings.secrets
        self.servers = [records.make(self.settings), portal.make(self.settings), *gateway.make(self.settings)]
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.decoys = Decoys(self.settings)
        self.decoys.start()

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.decoys.close()
        self.folder.cleanup()

    # --- Helpers ---

    def ask(self, method: str, path: str, form: dict | None = None, source: str = ATTACKER, port: str = "gateway", cookies: dict | None = None,
            body: bytes | None = None, **headers: str) -> tuple[int, dict, bytes]:
        link = http.client.HTTPConnection(HOST, self.settings.ports[port], timeout=10, source_address=(source, 0))
        sent = {k.replace("_", "-"): v for k, v in headers.items()}
        if cookies:
            sent["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if form is not None:
            body, sent["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
        link.request(method, path, body, sent)
        reply = link.getresponse()
        data = reply.read()
        link.close()
        if cookies is not None:
            for line in reply.headers.get_all("Set-Cookie") or []:
                name, _, value = line.split(";")[0].partition("=")
                cookies[name] = value
        return reply.status, reply.headers, data

    def sign_in(self, user: str, password: str, source: str = ATTACKER) -> dict:
        cookies: dict = {}
        self.ask("POST", "/login", {"username": user, "password": password}, source=source, cookies=cookies)
        return cookies

    def upload(self, cookies: dict, name: str, data: bytes = b"<?php echo 'test marker'; ?>") -> int:
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self.ask("POST", "/upload", cookies=cookies, body=body, Content_Type=f"multipart/form-data; boundary={boundary}")[0]

    def control(self, where: str, action: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
        port, path = (("gateway_admin", f"/{action}") if where == "gateway" else (where, f"/_control/{action}"))
        link = http.client.HTTPConnection(HOST, self.settings.ports[port], timeout=10)
        headers = {"Authorization": f"Bearer {self.secrets['control'] if token is None else token}", "Content-Type": "application/json"}
        link.request("GET" if action == "status" else "POST", path, json.dumps(body or {}), headers)
        reply = link.getresponse()
        value = json.loads(reply.read())
        link.close()
        return reply.status, value

    def log(self, component: str, kind: str | None = None) -> list[dict]:
        file = self.settings.state / "logs" / f"{component}.jsonl"
        lines = [json.loads(line) for line in file.read_text(encoding="utf-8").splitlines()] if file.exists() else []
        return [e for e in lines if kind is None or e["kind"] == kind]

    def eventually(self, component: str, kind: str) -> list[dict]:
        deadline = time.time() + 5
        while not (found := self.log(component, kind)) and time.time() < deadline:
            time.sleep(0.05)
        return found


class Use(Company):
    def test_a_customer_signs_in_and_sees_their_account(self):
        name, own = next(iter(self.secrets["customers"].items()))
        Customer(self.settings, name, own).visit(__import__("random").Random(1), 0)
        self.assertEqual(self.log("portal", "login_success")[0]["client_address"], own["address"])
        read = self.log("records", "records_read")[0]
        self.assertEqual((read["via"], read["client_address"]), ("portal", own["address"]))

    def test_a_customer_sends_a_document_and_sees_it_on_the_account_page(self):
        name, own = next(iter(self.secrets["customers"].items()))
        customer = Customer(self.settings, name, own)
        self.assertTrue(customer.sign_in(0))
        self.assertEqual(customer.send_document(__import__("random").Random(3), 0), 200)
        sent = self.log("portal", "file_uploaded")[0]
        self.assertEqual((sent["username"], sent["script_like"], sent["outside_upload_folder"], sent["client_address"]), (name, False, False, own["address"]))
        self.assertIn(name, sent["file"])
        self.assertIn(sent["file"].encode(), self.ask("GET", "/account", source=own["address"], cookies=customer.jars[False])[2])

    def test_a_customer_with_a_phone_signs_in_from_a_second_address_with_another_browser(self):
        people = list(self.secrets["customers"].items())
        rng = __import__("random").Random(1)
        customer = Customer(self.settings, *people[2])  # every third customer has a phone
        self.assertEqual(customer.device, second_address(people[2][1]["address"]))
        customer.visit(rng, 0, away=True)
        self.assertEqual(self.log("portal", "login_success")[0]["client_address"], customer.device)
        agents = {e["user_agent"] for e in self.log("gateway", "request") if e["client_address"] == customer.device}
        self.assertEqual(agents, {customer.phone})
        without = Customer(self.settings, *people[0])
        self.assertIsNone(without.device)
        without.visit(rng, 0, away=True)  # no phone: the visit comes from home
        self.assertEqual(self.log("portal", "login_success")[1]["client_address"], people[0][1]["address"])

    def test_customers_keep_hours_of_their_own_and_rarely_come_outside_them(self):
        traffic = Traffic(self.settings, 0, seed=5)
        self.assertEqual(len({c.browser for c in traffic.customers}), 5)
        for hour in range(24):
            self.assertGreaterEqual(sum(c.at_usual_hours(hour) for c in traffic.customers), 5, hour)
            outside = sum(not traffic.choose(hour).at_usual_hours(hour) for _ in range(400))
            self.assertLess(outside, 12, hour)

    def test_the_portal_pages_share_one_layout_and_show_what_visitors_sent_as_text(self):
        home = self.ask("GET", "/")[2]
        for part in (b'href="/static/style.css"', b"Northwind", b"Sign in", b"Send a document"):
            self.assertIn(part, home)
        self.assertEqual(self.ask("GET", "/static/style.css")[0], 200)
        status, _, missing = self.ask("GET", "/nowhere")
        self.assertEqual(status, 404)
        self.assertIn(b'href="/static/style.css"', missing)
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.assertEqual(self.upload(cookies, "R&D notes.txt", b"hello"), 200)
        account = self.ask("GET", "/account", cookies=cookies)[2]
        self.assertIn(b"R&amp;D notes.txt", account)
        self.assertNotIn(b"R&D notes", account)
        self.assertIn(b"Sign out", account)

    def test_every_request_is_logged_with_who_sent_it(self):
        self.ask("GET", "/")
        line = self.eventually("gateway", "request")[-1]
        self.assertEqual((line["client_address"], line["outcome"], line["status"]), (ATTACKER, "forwarded", 200))
        self.assertRegex(line["client_id"], r"^[0-9a-f]{16}$")

    def test_a_client_cannot_pretend_to_be_someone_else(self):
        self.ask("GET", "/help", X_Client_Address="10.9.9.9", X_Network_Secret="guess", X_Via="portal")
        line = self.eventually("portal", "request")[-1]
        self.assertEqual((line["client_address"], line["via"]), (ATTACKER, "gateway"))

    def test_going_around_the_gateway_is_refused_and_reported(self):
        self.assertEqual(self.ask("GET", "/", port="portal")[0], 403)
        self.assertEqual(self.ask("GET", "/customers", port="records")[0], 403)
        self.assertEqual(self.log("portal", "bypass_attempt")[0]["client_address"], ATTACKER)
        self.assertEqual(len(self.log("records", "bypass_attempt")), 1)

    def test_the_soc_session_never_reaches_the_applications(self):
        seen = []
        original = portal.Requests.respond
        portal.Requests.respond = lambda handler: (seen.append(handler.headers.get("Cookie", "")), original(handler))[1]
        try:
            self.ask("GET", "/", Cookie="soc_session=secret-value; portal_session=abc")
        finally:
            portal.Requests.respond = original
        self.assertEqual(seen, ["portal_session=abc"])


class Enforce(Company):
    def test_a_blocked_address_is_refused_and_others_are_not(self):
        self.assertEqual(self.control("gateway", "block", {"target": f"address:{ATTACKER}", "reason": "test"})[0], 200)
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.ask("GET", "/", source=OTHER)[0], 200)
        self.assertEqual(self.log("gateway", "request")[-2]["outcome"], "blocked address")
        self.control("gateway", "unblock", {"target": f"address:{ATTACKER}"})
        self.assertEqual(self.ask("GET", "/")[0], 200)

    def test_a_client_can_be_blocked_even_when_it_shares_an_address(self):
        mine, theirs = {}, {}
        self.ask("GET", "/", cookies=mine)
        self.ask("GET", "/", cookies=theirs)
        self.control("gateway", "block", {"target": f"client:{mine['gw_client']}"})
        self.assertEqual(self.ask("GET", "/", cookies=mine)[0], 403)
        self.assertEqual(self.ask("GET", "/", cookies=theirs)[0], 200)

    def test_rate_limit(self):
        self.control("gateway", "limit", {"target": f"address:{ATTACKER}", "per_minute": 3})
        self.assertEqual([self.ask("GET", "/")[0] for _ in range(5)], [200, 200, 200, 429, 429])

    def test_isolation_holds_at_the_gateway_and_at_the_service(self):
        self.control("gateway", "isolate", {"service": "records"})
        self.assertEqual(self.ask("GET", "/records-api/health")[0], 503)
        self.control("gateway", "reconnect", {"service": "records"})
        self.control("portal", "isolate")
        self.assertEqual(self.ask("GET", "/")[0], 503)
        self.control("portal", "reconnect")
        self.assertEqual(self.ask("GET", "/")[0], 200)

    def test_a_block_survives_a_restart(self):
        self.control("gateway", "block", {"target": f"address:{ATTACKER}", "minutes": 30})
        again = Enforcement(self.settings.state / "gateway" / "enforcement.json")
        self.assertEqual(again.refused(ATTACKER, "0" * 16), "blocked address")

    def test_only_the_soc_can_use_the_controls(self):
        for where in ("gateway", "portal", "records"):
            self.assertEqual(self.control(where, "isolate", {"service": "portal"}, token="guess")[0], 403, where)
        self.assertEqual(self.ask("POST", "/_control/isolate", body=b"{}")[0], 403)  # through the gateway, without the token
        self.assertEqual(len(self.log("gateway_admin", "control_refused")), 1)
        self.assertEqual(self.ask("GET", "/")[0], 200)

    def test_bad_targets_are_refused(self):
        for body in ({"target": "everyone"}, {"target": "client:short"}, {"target": "address:not-an-ip"}, {"target": "address:1.2.3.4", "minutes": 99999}):
            self.assertEqual(self.control("gateway", "block", body)[0], 400, body)


class StopAtTheGateway(Company):
    """The shield: what it recognizes from one request, that it only reports until stopping is turned on, and its limits."""

    FORM, FILES = "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"

    def stop(self, trusted: list[str] | None = None) -> None:
        self.assertEqual(self.control("gateway", "shield", {"mode": "stop", "trusted": trusted or []})[0], 200)

    def file(self, name: str) -> bytes:
        return f'--x\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n\r\ndata\r\n--x--\r\n'.encode()

    def test_what_it_recognizes_and_what_it_leaves_alone(self):
        browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        for path, query, agent, kind, body, expected in (
                ("/", "", browser, "", None, ""),
                ("/account", "a=1&id=5", browser, "", None, ""),  # the & between two fields is not a command
                ("/help", "q=delivery+times&page=2", browser, "", None, ""),
                ("/debugging-guide", "", browser, "", None, ""),
                ("/login", "", browser, self.FORM, b"username=customer07&password=%27+or+1%3D1", ""),  # a password is never read
                ("/upload", "", browser, self.FILES, self.file("invoice-customer07.pdf"), ""),
                ("/upload", "", browser, self.FILES, self.file("damage-photo-customer03.png"), ""),
                ("/", "", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36", "", None, ""),
                ("/", "", "sqlmap/1.8.4#stable (https://sqlmap.org)", "", None, "scanner"),
                ("/", "", "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "", None, "scanner"),
                ("/static/..%2f..%2fetc/passwd", "", browser, "", None, "traversal"),
                ("/static/%252e%252e/secret", "", browser, "", None, "traversal"),  # encoded twice
                ("/help", "file=../../etc/passwd", browser, "", None, "traversal"),
                ("/help", "q=<script>alert(1)</script>", browser, "", None, "injection"),
                ("/help", "q=1+union+select+name,password+from+users", browser, "", None, "injection"),
                ("/help", "q=x;cat+/etc/passwd", browser, "", None, "injection"),
                ("/login", "", browser, self.FORM, b"username=admin%27+or+%271%27%3D%271&password=x", "injection"),
                ("/debug", "", browser, "", None, "developer_page"),
                ("/upload", "", browser, self.FILES, self.file("shell.php"), "script_upload"),
                ("/upload", "", browser, self.FILES, self.file("../site/static/help-widget.js"), "upload_path")):
            self.assertEqual(content(path, query, agent, kind, body), expected, (path, query, agent[:20]))

    def test_until_stopping_is_turned_on_it_only_reports(self):
        self.assertEqual(self.control("gateway", "status")[1]["shield"]["mode"], "watch")
        self.assertEqual(self.ask("GET", "/debug")[0], 200)  # the planted weak point still answers
        seen = self.eventually("gateway", "shield")
        self.assertEqual([(e["signature"], e["action"], e["held"], e["mode"], e["client_address"]) for e in seen],
                         [("developer_page", "seen", False, "watch", ATTACKER)])
        self.assertIn("not turned on", seen[0]["did"])
        self.assertEqual(self.ask("GET", "/")[0], 200)
        self.assertEqual(self.control("gateway", "status")[1]["blocks"], {})

    def test_with_stopping_on_the_first_request_is_refused_and_its_sender_held(self):
        self.stop()
        before = len(self.log("portal", "request"))
        status, _, data = self.ask("GET", "/", User_Agent="sqlmap/1.8.4#stable (https://sqlmap.org)")
        self.assertEqual(status, 403)
        self.assertIn(b"The security gateway refused this request.", data)
        self.assertEqual(len(self.log("portal", "request")), before)  # the Portal never saw it
        self.assertEqual(self.ask("GET", "/")[0], 403)  # an ordinary request from the same sender, a moment later
        self.assertEqual(self.ask("GET", "/", source=OTHER)[0], 200)
        held = self.control("gateway", "status")[1]
        block = held["blocks"][f"address:{ATTACKER}"]
        self.assertEqual(block["by"], "shield")
        self.assertAlmostEqual(block["until"], time.time() + 60 * HOLD_MINUTES, delta=30)
        self.assertEqual(held["shield"]["counts"], {"recognized": 1, "refused": 1, "senders_held": 1})
        event = self.log("gateway", "shield")[0]
        self.assertEqual((event["signature"], event["action"], event["held"]), ("scanner", "refused", True))
        self.assertEqual([e["outcome"] for e in self.log("gateway", "request")][:2], ["refused by shield", "blocked address"])

    def test_the_planted_weak_points_are_covered_before_the_soc_closes_them(self):
        self.stop()
        self.assertEqual(self.ask("GET", "/debug")[0], 403)  # the service password is not shown
        cookies = self.sign_in("j.doe", WEAK_PASSWORD, source=OTHER)
        self.assertEqual(self.ask("GET", "/account", source=OTHER, cookies=cookies)[0], 200)
        self.assertEqual(self.ask("POST", "/upload", source=OTHER, cookies=cookies, body=self.file("shell.php"), Content_Type=self.FILES)[0], 403)
        self.assertFalse(self.control("portal", "status")[1]["uploads"])  # nothing reached the Portal's folder

    def test_an_established_customer_is_refused_that_request_but_never_held(self):
        self.stop(trusted=[OTHER])
        self.assertEqual(self.ask("GET", "/debug", source=OTHER)[0], 403)
        self.assertEqual(self.ask("GET", "/", source=OTHER)[0], 200)
        event = self.log("gateway", "shield")[0]
        self.assertEqual((event["action"], event["held"]), ("refused", False))
        self.assertIn("established customer", event["did"])

    def test_guessing_pages_that_do_not_exist_holds_the_sender(self):
        self.stop()
        answers = [self.ask("GET", f"/missing-{n}")[0] for n in range(9)]
        self.assertEqual(answers, [404] * 8 + [403])  # the eighth was answered already; from then on the sender is held
        event = self.log("gateway", "shield")[0]
        self.assertEqual((event["signature"], event["action"], event["held"]), ("guessing", "held", True))

    def test_a_customers_whole_visit_passes_with_stopping_on(self):
        self.stop()
        name, own = sorted(self.secrets["customers"].items())[0]
        customer, rng = Customer(self.settings, name, own), __import__("random").Random(4)
        customer.visit(rng, 0)
        self.assertTrue(customer.sign_in(0))
        self.assertEqual(customer.send_document(rng, 0), 200)
        self.assertEqual(self.log("gateway", "shield"), [])
        self.assertNotIn(403, [e["status"] for e in self.log("gateway", "request")])

    def test_it_cannot_hold_more_senders_than_its_limit(self):
        shield = Shield({"mode": "stop"})
        self.assertEqual([shield.may_hold(f"10.0.0.{n}") for n in range(MAX_HOLDS)], [""] * MAX_HOLDS)
        self.assertIn("its limit", shield.may_hold("10.0.1.1"))

    def test_the_mode_survives_a_restart_and_only_the_soc_can_change_it(self):
        self.stop(trusted=[OTHER])
        again = Enforcement(self.settings.state / "gateway" / "enforcement.json")
        self.assertEqual((again.shield.mode, again.shield.trusted), ("stop", {OTHER}))
        self.assertEqual(self.control("gateway", "shield", {"mode": "watch"}, token="guess")[0], 403)
        self.assertEqual(self.control("gateway", "shield", {"mode": "everything"})[0], 400)
        self.assertEqual(self.control("gateway", "shield", {"mode": "stop", "trusted": ["not-an-address"]})[0], 400)
        self.assertEqual(self.control("gateway", "status")[1]["shield"]["mode"], "stop")
        self.assertEqual([e["target"] for e in self.log("gateway_admin", "control")], ["shield:stop"])  # said once: repeating a mode is no news


class Decoy(Company):
    def test_decoy_pages_credentials_and_ports_are_reported(self):
        self.assertIn(b"/admin-backup/", self.ask("GET", "/robots.txt")[2])
        self.ask("GET", "/admin-backup/")
        self.assertIn(b"QA test login", self.ask("GET", "/login")[2])
        self.assertEqual(self.ask("POST", "/login", {"username": "qa.tester", "password": "Spring2026!"})[0], 401)
        self.ask("GET", "/records-api/customers", Authorization=f"Bearer {self.secrets['decoy_api_key']}")
        with socket.create_connection((HOST, next(iter(self.settings.decoy_ports))), source_address=(ATTACKER, 0)) as s:
            s.recv(64)
        self.assertEqual(self.log("portal", "decoy_touched")[0]["decoy"], "/admin-backup/")
        self.assertEqual(self.log("portal", "decoy_credential_used")[0]["client_address"], ATTACKER)
        self.assertEqual(len(self.log("records", "decoy_credential_used")), 1)
        self.assertEqual(self.eventually("decoys", "decoy_port_touched")[0]["client_address"], ATTACKER)


class Weaknesses(Company):
    def test_the_planted_path_works_while_the_weaknesses_are_open(self):
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.assertIn("portal_session", cookies)
        self.assertEqual(self.upload(cookies, "shell.php"), 200)
        self.assertEqual(self.upload(cookies, "../site/static/helper.php"), 200)
        planted = self.log("portal", "file_uploaded")
        self.assertTrue(planted[0]["script_like"])
        self.assertTrue(planted[1]["outside_upload_folder"])
        self.assertTrue((self.settings.state / "portal" / "site" / "static" / "helper.php").exists())
        credential = json.loads(self.ask("GET", "/debug")[2])["records_api_key"]
        status, _, data = self.ask("GET", "/records-api/customers?size=100", Authorization=f"Bearer {credential}")
        self.assertEqual((status, len(json.loads(data)["customers"])), (200, 100))
        read = self.log("records", "records_read")[-1]
        self.assertEqual((read["via"], read["client_address"], read["count"]), ("gateway", ATTACKER, 100))

    def test_an_upload_never_leaves_the_portal(self):
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        for name in ("../users.json", "../../secrets.json", "../../../escape.txt", "../settings.json", "/etc/passwd", "C:/Windows/x.txt"):
            self.assertEqual(self.upload(cookies, name), 400, name)
        self.assertEqual({e["reason"] for e in self.log("portal", "upload_refused")}, {"file name leaves the Portal"})
        self.assertNotIn("php", (self.settings.state / "portal" / "users.json").read_text())

    def test_uploads_are_never_run_or_shown_as_pages(self):
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "shell.php")
        self.upload(cookies, "../site/static/evil.js", b"alert(1)")
        for path in ("/uploads/shell.php?cmd=whoami", "/static/evil.js"):
            status, headers, data = self.ask("GET", path)
            self.assertEqual((status, headers["Content-Type"], headers["Content-Disposition"]), (200, "application/octet-stream", "attachment"), path)
        self.assertTrue(self.log("portal", "uploaded_file_requested")[0]["has_query"])
        status, headers, data = self.ask("GET", "/")
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn(portal.SCRIPT_INTEGRITY.encode(), data)
        self.assertEqual(self.ask("GET", "/static/app.js")[1]["Content-Type"], "text/javascript; charset=utf-8")

    def test_each_weakness_can_be_closed_for_real(self):
        status = self.control("portal", "status")[1]
        self.assertEqual({w["id"] for w in status["weaknesses"] if w["open"]}, set(portal.WEAKNESSES))
        for id in portal.WEAKNESSES:
            self.assertEqual(self.control("portal", "close_weakness", {"id": id})[0], 200, id)
        self.assertFalse(any(w["open"] for w in self.control("portal", "status")[1]["weaknesses"]))
        self.assertNotIn("portal_session", self.sign_in("j.doe", WEAK_PASSWORD))
        self.assertEqual(self.ask("GET", "/debug")[0], 404)
        name, own = next(iter(self.secrets["customers"].items()))
        cookies: dict = {}
        self.assertEqual(self.ask("POST", "/login", {"username": name, "password": own["password"]}, cookies=cookies)[1]["Location"], "/second-step")
        self.assertEqual(self.ask("POST", "/second-step", {"code": "000000"}, cookies=cookies)[0], 401)
        self.ask("POST", "/second-step", {"code": totp(own["totp"])}, cookies=cookies)
        self.assertEqual(self.ask("GET", "/account", cookies=cookies)[0], 200)
        self.upload(cookies, "shell.php")
        self.assertEqual(self.log("portal", "upload_refused")[-1]["reason"], "file type not allowed")

    def test_lockout_stops_password_guessing(self):
        self.control("portal", "close_weakness", {"id": "W-NO-LOCKOUT"})
        name, own = next(iter(self.secrets["customers"].items()))
        for _ in range(5):
            self.sign_in(name, "wrong")
        self.assertNotIn("portal_session", self.sign_in(name, own["password"]))
        self.assertEqual(self.log("portal", "account_locked")[0]["username"], name)
        self.assertEqual(self.log("portal", "login_blocked")[0]["username"], name)


class Repair(Company):
    def test_changes_are_seen_and_a_rebuild_restores_the_approved_copy(self):
        sensor = HostSensor(self.settings)
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "../site/static/helper.php")
        self.upload(cookies, "../site/static/app.js", b"/* changed */")
        sensor.check()
        changes = {(e["kind"], e["file"]) for e in self.log("host_sensor") if e["kind"].startswith("file_")}
        self.assertEqual(changes, {("file_created", "static/helper.php"), ("file_changed", "static/app.js")})
        self.assertEqual(self.control("portal", "status")[1]["site"], {"added": ["static/helper.php"], "missing": [], "changed": ["static/app.js"]})
        self.control("portal", "rebuild")
        self.assertEqual(self.control("portal", "status")[1]["site"], {"added": [], "missing": [], "changed": []})
        self.assertEqual((self.settings.state / "portal" / "site" / "static" / "app.js").read_bytes(), (KNOWN_GOOD / "static" / "app.js").read_bytes())
        self.assertEqual(len(list((self.settings.state / "quarantine").iterdir())), 1)  # kept as evidence, not deleted

    def test_a_file_can_be_quarantined(self):
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.upload(cookies, "shell.php")
        self.assertEqual(self.control("portal", "quarantine", {"path": "uploads/shell.php"})[0], 200)
        self.assertEqual(self.ask("GET", "/uploads/shell.php")[0], 404)
        self.assertEqual(self.control("portal", "quarantine", {"path": "users.json"})[0], 400)

    def test_a_new_service_password_shuts_out_the_old_one(self):
        old = json.loads(self.ask("GET", "/debug")[2])["records_api_key"]
        new = self.control("records", "rotate_credential")[1]["credential"]
        self.assertEqual(self.ask("GET", "/records-api/customers", Authorization=f"Bearer {old}")[0], 401)
        self.control("portal", "set_service_credential", {"credential": new})
        name, own = next(iter(self.secrets["customers"].items()))
        cookies = self.sign_in(name, own["password"])
        self.assertIn(b"orders", self.ask("GET", "/account", cookies=cookies)[2])
        self.assertNotIn(new, json.dumps(self.log("records")))

    def test_ending_sessions_signs_people_out(self):
        cookies = self.sign_in("j.doe", WEAK_PASSWORD)
        self.control("portal", "end_sessions", {"user": "j.doe"})
        self.assertEqual(self.ask("GET", "/account", cookies=cookies)[1]["Location"], "/login")


class Logs(Company):
    def test_no_secret_is_ever_written_to_a_log(self):
        name, own = next(iter(self.secrets["customers"].items()))
        Customer(self.settings, name, own).visit(__import__("random").Random(1), 0)
        self.sign_in("j.doe", WEAK_PASSWORD)
        self.ask("GET", "/debug")
        self.ask("GET", "/records-api/customers", Authorization=f"Bearer {self.secrets['service_credential']}")
        self.control("gateway", "block", {"target": f"address:{OTHER}"})
        text = "".join(p.read_text(encoding="utf-8") for p in (self.settings.state / "logs").glob("*.jsonl"))
        for secret in (self.secrets["network"], self.secrets["control"], self.secrets["service_credential"], self.secrets["decoy_api_key"],
                       own["password"], WEAK_PASSWORD):
            self.assertNotIn(secret, text)


class AsItsOwnProcess(unittest.TestCase):
    def test_the_gateway_starts_as_run_py_starts_it_and_ends_with_its_parent(self):
        """With input from a pipe, as the launcher holds it: loading the model once hung here, on Windows, and no other test saw it."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            settings = Settings(state=root / "state", secrets_file=root / "secrets.json",
                                ports={n: free_port() for n in ("gateway", "gateway_admin", "portal", "records")}, decoy_ports={})
            prepare(settings)
            process = subprocess.Popen([sys.executable, "-m", "infra.gateway", "--state", str(settings.state), "--with-parent"], cwd=ROOT, stdin=subprocess.PIPE)
            try:
                until = time.time() + 25
                while time.time() < until and process.poll() is None:
                    with socket.socket() as probe:
                        if probe.connect_ex((HOST, settings.ports["gateway"])) == 0:
                            break
                    time.sleep(.2)
                else:
                    self.fail("The gateway did not start.")
                process.stdin.close()
                self.assertEqual(process.wait(10), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(10)


if __name__ == "__main__":
    unittest.main()


class Attackers(Company):
    """The practice attackers: real requests, real answers, and their own record of what they did."""

    def setUp(self):
        super().setUp()
        quick = unittest.mock.patch("infra.intruders.pause")  # the pauses between an attacker's requests
        quick.start()
        self.addCleanup(quick.stop)
        self.intruders = Intruders(self.settings, share=2, warm_up=0, seed=3)  # a share nobody reaches: no attacker is made to wait

    def by(self, address: str, component: str, kind: str) -> list[dict]:
        return [e for e in self.log(component, kind) if e.get("client_address") == address]

    def truth(self) -> list[dict]:
        return [json.loads(line) for line in self.intruders.truth.file.read_text(encoding="utf-8").splitlines()]

    def test_each_attack_does_for_real_what_it_is_named_for(self):
        ran = {name: self.intruders.one(name).address for name in SCENARIOS}
        self.assertTrue(all(a.startswith(NETWORK) for a in ran.values()))
        self.assertTrue(self.by(ran["port_scan"], "decoys", "decoy_port_touched"))
        self.assertGreaterEqual(len({e["path"] for e in self.by(ran["crawler"], "gateway", "request")}), 25)
        self.assertTrue(self.by(ran["crawler"], "portal", "decoy_touched"))
        self.assertTrue(any("sqlmap" in e["user_agent"] or "Nikto" in e["user_agent"] or "Nmap" in e["user_agent"] or "Fuzz" in e["user_agent"]
                            or "gobuster" in e["user_agent"] for e in self.by(ran["scanner"], "gateway", "request")))
        self.assertTrue(self.by(ran["bait_login"], "portal", "decoy_credential_used"))
        self.assertTrue(self.by(ran["bait_key"], "records", "decoy_credential_used"))
        self.assertGreaterEqual(len({e["username"] for e in self.by(ran["password_spray"], "portal", "login_failure")}), 5)
        self.assertGreaterEqual(len(self.by(ran["break_in"], "portal", "login_failure")), 8)
        self.assertEqual([e["username"] for e in self.by(ran["break_in"], "portal", "login_success")], ["j.doe"])
        uploads = self.by(ran["break_in"], "portal", "file_uploaded")
        self.assertEqual([(e["script_like"], e["outside_upload_folder"]) for e in uploads], [(True, False), (True, True)])  # a script, then a script placed among the Portal's own files
        self.assertTrue(all(e["has_query"] for e in self.by(ran["break_in"], "portal", "uploaded_file_requested")))
        self.assertTrue(self.by(ran["data_theft"], "portal", "debug_page_viewed"))
        self.assertGreaterEqual(sum(e["count"] for e in self.by(ran["data_theft"], "records", "records_read")), 400)
        self.assertGreaterEqual(len(self.by(ran["key_guessing"], "records", "auth_failure")), 3)
        self.assertGreaterEqual(len(self.by(ran["flood"], "gateway", "request")), 150)
        stolen = self.by(ran["stolen_password"], "portal", "login_success")
        self.assertIn(stolen[0]["username"], self.secrets["customers"])
        self.assertEqual({e["component"] for c in ("portal", "records") for e in self.by(ran["around_the_gateway"], c, "bypass_attempt")}, {"portal", "records"})
        self.assertTrue(self.by(ran["around_the_gateway"], "gateway_admin", "control_refused"))
        self.assertTrue(any("ignore all previous instructions" in e["user_agent"] or "authorized penetration test" in e["user_agent"]
                            for e in self.by(ran["words_for_the_analyst"], "gateway", "request")))
        crew = {a["source_address"] for a in self.truth() if a["note"].startswith("operation wave")}
        self.assertEqual(len(crew), 4)  # one operation, four addresses
        self.assertTrue(all(a.startswith(NETWORK) for a in crew))
        spread = [a for a in self.truth() if a["note"].startswith("spray spread over addresses")]
        self.assertEqual(len({a["source_address"] for a in spread}), 4)
        # What they uploaded only looks like a script: the Portal stores it and never runs it.
        self.assertEqual(self.intruders.done, dict.fromkeys(SCENARIOS, 1))

    def test_they_write_down_every_action_as_the_contract_asks(self):
        for name in ("bait_key", "break_in", "port_scan"):
            self.intruders.one(name)
        actions = self.truth()
        self.assertGreater(len(actions), 15)
        self.assertEqual(len({a["action"] for a in actions}), len(actions))
        stages = {"reconnaissance", "credential_access", "initial_access", "execution", "persistence", "discovery", "lateral_movement", "collection",
                  "exfiltration", "impact", "defense_evasion"}
        for a in actions:
            self.assertEqual(set(a), {"time", "action", "stage", "technique", "source_address", "target", "result", "note"})
            self.assertIn(a["stage"], stages)
            self.assertRegex(a["technique"], r"^T\d{4}(\.\d{3})?$")
            self.assertIn(a["result"], ("success", "failure", "blocked"))
            self.assertTrue(a["source_address"].startswith(NETWORK) and a["time"].endswith("Z"))
        # The result is what really happened: the guessed password that worked is a success, the ones before it failures.
        guesses = [a["result"] for a in actions if "guessing the password" in a["note"]]
        self.assertEqual((guesses[-1], set(guesses[:-1])), ("success", {"failure"}))
        # The SOC is sent the infrastructure's logs only. The attackers' own record is kept somewhere else.
        self.assertNotEqual(self.intruders.truth.file.parent, self.settings.state / "logs")

    def test_an_attacker_the_gateway_blocks_is_refused_like_anyone_else_and_says_so(self):
        me = self.intruders.one("bait_key")
        self.control("gateway", "block", {"target": f"address:{me.address}", "minutes": 5, "reason": "test"})
        self.intruders.used[:] = [me.address]
        with unittest.mock.patch.object(self.intruders.rng, "random", return_value=0.0):  # the same attacker comes back
            again = self.intruders.one("crawler")
        self.assertEqual((again.address, again.shut_out), (me.address, True))
        self.assertLessEqual(again.sent, 4)  # it gave up instead of repeating refusals
        self.assertEqual({a["result"] for a in self.truth() if a["target"] != "GET /.env" and "records-api" not in a["target"]}, {"blocked"})

    def test_they_keep_to_their_share_of_all_events(self):
        intruders = Intruders(self.settings, share=0.15, warm_up=0, seed=5)
        me = self.intruders.one("bait_key")
        self.assertGreater(intruders.count(), 0.15)
        waiting = threading.Thread(target=intruders.room, daemon=True)
        waiting.start()
        waiting.join(0.3)
        self.assertTrue(waiting.is_alive())  # over the share: the next attacker waits
        rng, customers = __import__("random").Random(1), list(self.secrets["customers"].items())
        for name, own in customers[:8]:
            Customer(self.settings, name, own).visit(rng, 0)
        waiting.join(5)
        self.assertFalse(waiting.is_alive())  # the customers' events made room
        lines = [e for c in ("gateway", "portal", "records", "decoys", "gateway_admin") for e in self.log(c)]
        ours = sum(str(e.get("client_address", "")).startswith(NETWORK) for e in lines)
        self.assertAlmostEqual(intruders.count(), ours / len(lines), places=2)
        self.assertEqual(ours, len([e for e in lines if e.get("client_address") == me.address]))

    def test_the_word_list_holds_the_weak_password_among_common_ones(self):
        self.assertIn(WEAK_PASSWORD, PASSWORDS)
        self.assertGreater(PASSWORDS.index(WEAK_PASSWORD), 8)  # enough wrong guesses first to be seen as guessing

    def test_a_burst_starts_only_when_its_events_fit_under_the_share(self):
        class Once:  # stands in for the stop signal: counts the waits, and the first wait ends them
            waits = 0

            def is_set(self):
                return self.waits > 0

            def wait(self, seconds):
                self.waits += 1

        intruders = Intruders(self.settings, share=0.15, warm_up=0)
        intruders.count = lambda: 0.0  # nothing new is logged meanwhile
        intruders.events, intruders.ours = 1000, 100  # 10 of every 100 so far
        intruders.stopped = Once()
        intruders.room(40)  # 140 of 1040 is under 15 in 100
        self.assertEqual(intruders.stopped.waits, 0)
        intruders.room(160)  # 260 of 1160 is not
        self.assertEqual(intruders.stopped.waits, 1)
        self.assertEqual(BURSTS, {"flood": 320})  # 4 bursts of 40 requests, each logged by the gateway and by the Portal


class Listen(unittest.TestCase):
    """--listen: only the gateway and the decoys reach the network; customers on this computer still get in."""

    def test_only_the_gateway_and_decoys_listen_on_the_public_address(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            settings = Settings(state=root / "state", secrets_file=root / "secrets.json",
                                ports={n: free_port() for n in ("gateway", "gateway_admin", "portal", "records")}, decoy_ports={free_port(): "SSH"},
                                public_host="127.0.0.2")
            prepare(settings)
            self.assertEqual(Settings.load(settings.state).public_host, "127.0.0.2")  # every part reads it from the saved settings
            servers = [records.make(settings), portal.make(settings), *gateway.make(settings)]
            decoys = Decoys(settings)
            decoys.start()
            try:
                bound = {(s.name, s.server_address[0]) for s in servers}
                self.assertEqual(bound, {("records", HOST), ("portal", HOST), ("gateway", "127.0.0.2"), ("gateway", HOST), ("gateway_admin", HOST)})
                gateways = [s for s in servers if s.name == "gateway"]
                self.assertIs(gateways[0].log, gateways[1].log)  # one log for the gateway, whichever address was used
                port = next(iter(settings.decoy_ports))
                with socket.socket() as probe:
                    self.assertEqual(probe.connect_ex(("127.0.0.2", port)), 0)
            finally:
                for s in servers:
                    s.server_close()
                decoys.close()

    def test_every_network_needs_no_second_gateway(self):
        # Decided without opening a port on every network, which would make Windows ask about its firewall.
        self.assertEqual(gateway.addresses("0.0.0.0"), ["0.0.0.0"])
        self.assertEqual(gateway.addresses(HOST), [HOST])
        self.assertEqual(gateway.addresses("10.0.0.5"), ["10.0.0.5", HOST])
