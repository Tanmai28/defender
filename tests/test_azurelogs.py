"""An Azure workspace's logs (soc_app/azurelogs.py): off until a person turns it on, read only, the token never kept or shown."""

import json
import tempfile
import unittest
from pathlib import Path

from soc_app import state
from soc_app.azurelogs import APP, AzureLogs
from soc_app.logsource import LogSource
from soc_app.telemetry import Store

TOKEN = "eyJ-not-a-real-token"
WORKSPACE = "f3f20515-686e-410f-ac9d-12a8724569dc"
HTTP = [
    {"TimeGenerated": "2026-12-18T05:26:39Z", "_ResourceId": "/subscriptions/x/resourcegroups/rg/providers/microsoft.web/sites/Shop-Lab", "CIp": "34.93.230.184",
     "CsMethod": "GET", "CsUriStem": "/", "CsUriQuery": "", "ScStatus": 200, "ScBytes": 512, "TimeTaken": 12, "UserAgent": "Mozilla/5.0", "CsHost": "shop", "Referer": ""},
    {"TimeGenerated": "2026-12-18T05:27:54Z", "_ResourceId": "/subscriptions/x/resourcegroups/rg/providers/microsoft.web/sites/Shop-Lab", "CIp": "205.254.168.185",
     "CsMethod": "GET", "CsUriStem": "/rest/user/login", "CsUriQuery": "email=a&password=hunter2&q=' OR 1=1--", "ScStatus": 401, "ScBytes": 40, "TimeTaken": 5,
     "UserAgent": "sqlmap/1.8", "CsHost": "shop", "Referer": ""},
]
ACTIVITY = [{"TimeGenerated": "2026-12-18T05:37:55Z", "_ResourceId": "/subscriptions/x/resourcegroups/rg/providers/microsoft.web/sites/Shop-Lab",
             "OperationNameValue": "CreateWebSite", "ActivityStatusValue": "Succeeded", "CallerIpAddress": "205.254.168.185"}]


class Reading(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.folder.name) / "soc.db")
        self.asked, self.tokens = [], 0

        def token():
            self.tokens += 1
            return TOKEN

        def query(workspace, text, token_):
            self.asked.append((workspace, text.split("|")[0].strip(), token_))
            return [dict(r) for r in (HTTP if text.startswith("AppServiceHTTPLogs") else ACTIVITY)]
        self.azure = AzureLogs(self.store, LogSource(self.store), token=token, query=query)

    def tearDown(self):
        self.store.close()
        self.folder.cleanup()

    def events(self):
        return [dict(r) for r in self.store.db.execute("SELECT component, kind, client_address, path, status, data FROM events ORDER BY id")]

    def test_it_reads_nothing_until_a_person_turns_it_on(self):
        self.assertFalse(self.azure.status()["on"])
        self.assertEqual(0, self.azure.step())
        self.assertEqual(([], 0), (self.asked, self.tokens))
        with self.assertRaises(ValueError):
            self.azure.save("not-a-workspace", True)
        with self.assertRaises(ValueError):
            self.azure.save("", True)

    def test_requests_and_changes_are_stored_as_the_application_s_and_repeats_are_not(self):
        self.azure.save(WORKSPACE, False)
        s = self.azure.settings()
        s["on"] = True
        state.put(self.store, "azure_logs", s)  # on, without the save's own first read in a thread
        self.assertEqual(3, self.azure.step())
        self.assertEqual(3, self.azure.step())  # the same records again: the overlap
        rows = self.events()
        requests = [r for r in rows if r["kind"] == "request"]
        self.assertEqual(2, len(requests))  # each once
        self.assertTrue(all(r["component"] == "applog" and json.loads(r["data"])["app"] == APP for r in rows))
        self.assertEqual({"34.93.230.184", "205.254.168.185"}, {r["client_address"] for r in requests})
        self.assertEqual("shop-lab", json.loads(requests[0]["data"])["site"])
        self.assertIn("cloud_change", {r["kind"] for r in rows})
        self.assertNotIn("hunter2", json.dumps(rows))  # a secret in the query is hidden
        self.assertTrue(any(r["kind"] in ("shield", "prediction") for r in rows))  # judged like any log: the injection is seen
        self.assertEqual(["shop-lab"], self.azure.status()["sites"])

    def test_the_token_is_never_stored_or_shown(self):
        s = self.azure.settings()
        s.update(workspace=WORKSPACE, on=True)
        state.put(self.store, "azure_logs", s)
        self.azure.step()
        everything = json.dumps([self.events(), self.azure.status(), [dict(r) for r in self.store.db.execute("SELECT * FROM soc_state")]], default=str)
        self.assertNotIn(TOKEN, everything)

    def test_an_error_is_told_in_words_and_the_next_round_tries_again(self):
        def refused(*_):
            raise ValueError("This sign-in may not read that workspace. It needs the role Log Analytics Reader on it.")
        self.azure.query = refused
        s = self.azure.settings()
        s.update(workspace=WORKSPACE, on=True)
        state.put(self.store, "azure_logs", s)
        self.assertEqual(0, self.azure.step())
        self.assertIn("Log Analytics Reader", self.azure.status()["error"])


if __name__ == "__main__":
    unittest.main()
