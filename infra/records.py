"""The Records/Payments API: customer records and payments. The most valuable system the company has.

It answers only requests from inside the company's network (the gateway or the Portal), and only
with the current service password. The Portal holds that password, so stealing it is the attacker's
way here. Every customer is made up.
"""

import hashlib
import secrets
import threading
from typing import Any

from .common import Handler, Service, Settings, read_json, same, serve, settings_from_command_line, write_json

PAGE_SIZE = 100
# The API's own doors, for the SOC when it asks whether a path exists. /customers/ stands for one customer by number.
ABOUT: dict[str, dict[str, Any]] = {
    "/health": {"what": "Says that the Records/Payments API works", "opens_for": "anyone"},
    "/customers": {"what": "Every customer record", "opens_for": "service password", "leads_to": ["customer-records"]},
    "/customers/": {"what": "One customer's record", "opens_for": "service password", "leads_to": ["customer-records"]},
    "/payments": {"what": "Makes a payment", "opens_for": "service password", "leads_to": ["payments"]},
}


class Records(Service):
    def __init__(self, settings: Settings):
        super().__init__("records", settings.ports["records"], Requests, settings)
        self.folder = settings.state / "records"
        self.lock = threading.Lock()
        self.customers: list[dict[str, Any]] = read_json(self.folder / "customers.json", [])
        saved = read_json(self.folder / "service.json", {})
        self.credential: str = saved.get("credential") or settings.secrets["service_credential"]
        self.isolated: bool = saved.get("isolated", False)
        self.decoy_key: str = settings.secrets["decoy_api_key"]  # published in a decoy file; nobody legitimate uses it
        self.payments: list[dict[str, Any]] = []

    def save(self) -> None:
        write_json(self.folder / "service.json", {"credential": self.credential, "isolated": self.isolated})


class Requests(Handler):
    server: Records

    def respond(self) -> None:
        self.extra: dict[str, Any] = {}
        path, records = self.url.path, self.server
        if path.startswith("/_control/"):
            return self.control(path[len("/_control/"):])
        if not self.internal():
            records.log("bypass_attempt", client_address=self.client_address[0], path=path[:300], method=self.command[:10])
            return self.send_json({"error": "Requests must come through the company network."}, 403)
        if records.isolated:
            return self.send_json({"error": "Temporarily unavailable."}, 503)
        if path == "/health":
            return self.send_json({"ok": True})
        given = self.headers.get("Authorization", "")
        self.extra["credential"] = hashlib.sha256(given.removeprefix("Bearer ").encode()).hexdigest()[:10] if given else ""
        if same(given, f"Bearer {records.decoy_key}"):
            records.log("decoy_credential_used", **self.who())
            return self.send_json({"error": "Not authorized."}, 401)
        if not same(given, f"Bearer {records.credential}"):
            records.log("auth_failure", path=path[:300], **self.who())
            return self.send_json({"error": "Not authorized."}, 401)
        if path == "/customers" and self.command == "GET":
            page = self.query.get("page", "0")
            size = self.query.get("size", "20")
            if not (page.isdecimal() and size.isdecimal() and 1 <= int(size) <= PAGE_SIZE):
                raise ValueError
            found = records.customers[int(page) * int(size):(int(page) + 1) * int(size)]
            records.log("records_read", count=len(found), page=int(page), **self.who())
            return self.send_json({"customers": found, "total": len(records.customers)})
        if path.startswith("/customers/") and self.command == "GET":
            id = path[len("/customers/"):]
            found = next((c for c in records.customers if str(c["id"]) == id), None)
            if found is None:
                return self.send_json({"error": "No such customer."}, 404)
            records.log("records_read", count=1, **self.who())
            return self.send_json(found)
        if path == "/payments" and self.command == "POST":
            body = self.json_body()
            amount = body.get("amount")
            if not isinstance(amount, (int, float)) or not 0 < amount <= 100_000 or not isinstance(body.get("customer"), int):
                raise ValueError
            with records.lock:
                records.payments.append({"customer": body["customer"], "amount": amount})
            records.log("payment_created", amount=amount, **self.who())
            return self.send_json({"ok": True})
        self.send_json({"error": "Not found."}, 404)

    def record(self) -> dict[str, Any]:
        return getattr(self, "extra", {})

    def doors(self, paths: Any) -> dict[str, Any]:
        """For the SOC: which of these paths are real doors, and who each opens for. Read-only."""
        if not isinstance(paths, list) or len(paths) > 200 or not all(isinstance(p, str) and p.startswith("/") and len(p) <= 300 for p in paths):
            raise ValueError

        def about(path: str) -> dict[str, Any]:
            door = path if path in ABOUT else "/customers/" if path.startswith("/customers/") else ""
            return {"kind": "page", "door": door, **ABOUT[door], "weaknesses": [], "every_weakness": []} if door else {"kind": "missing", "door": ""}
        return {"doors": {p: about(p) for p in paths}, "own": {d: about(d) for d in ABOUT}}

    def control(self, action: str) -> None:
        records = self.server
        if not self.from_soc():
            records.log("control_refused", path=self.url.path[:200], client_address=self.client_address[0])
            return self.send_json({"error": "Refused."}, 403)
        if self.command == "GET" and action == "status":
            return self.send_json({"isolated": records.isolated, "customers": len(records.customers), "payments": len(records.payments),
                                   "service_credential": hashlib.sha256(records.credential.encode()).hexdigest()[:10]})
        if self.command != "POST":
            return self.send_json({"error": "Not found."}, 404)
        if action == "doors":
            return self.send_json(self.doors(self.json_body().get("paths")))
        reason, result = str(self.json_body().get("reason", ""))[:300], {}
        with records.lock:
            if action in ("isolate", "reconnect"):
                records.isolated = action == "isolate"
            elif action == "rotate_credential":
                # The new password goes only to the SOC, which hands it to the Portal. It is never logged.
                records.credential = secrets.token_urlsafe(32)
                result = {"credential": records.credential}
            else:
                return self.send_json({"error": "Not found."}, 404)
            records.save()
        records.log("control", action=action, target="records", reason=reason)
        self.send_json({"ok": True, "action": action, **result})


def make(settings: Settings) -> Records:
    return Records(settings)


if __name__ == "__main__":
    serve(make(settings_from_command_line()))
