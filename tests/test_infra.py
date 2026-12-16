"""Tests for the company infrastructure. Each test starts the real servers on free ports, with its own
made-up company in a temporary folder, and sends real requests. Nothing here calls Azure or a phone.
"""

import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from urllib.parse import urlencode

from infra import gateway, portal, records
from infra.common import HOST, KNOWN_GOOD, Settings, totp
from infra.decoys import Decoys
from infra.gateway import Enforcement
from infra.host_sensor import HostSensor
from infra.setup import WEAK_PASSWORD, prepare
from infra.traffic import Customer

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

    def test_every_request_is_logged_with_who_sent_it(self):
        self.ask("GET", "/")
        line = self.log("gateway", "request")[-1]
        self.assertEqual((line["client_address"], line["outcome"], line["status"]), (ATTACKER, "forwarded", 200))
        self.assertRegex(line["client_id"], r"^[0-9a-f]{16}$")

    def test_a_client_cannot_pretend_to_be_someone_else(self):
        self.ask("GET", "/help", X_Client_Address="10.9.9.9", X_Network_Secret="guess", X_Via="portal")
        line = self.log("portal", "request")[-1]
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


if __name__ == "__main__":
    unittest.main()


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
