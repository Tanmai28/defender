"""Tests for "Start from scratch" (soc_app/fresh.py): only a person's typed word starts it, the person stays signed in, the applications they
added are guarded again, and the data is moved to an archive, never deleted. The restart itself is run.py's launcher, tested with the program
start replaced.
"""

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import run
from soc_app import fresh
from soc_app.server import App, BadRequest


class Apps:
    """Stands in for soc_app/applications.py: what a person added, and the gateway's ports."""
    def __init__(self, fail: int = 0):
        self.added, self.fail = [], fail

    def kept(self):
        return {"juice-shop": {"title": "Juice Shop", "address": "http://10.0.0.3:3000", "log": "", "folder": "", "owner": "QA"}}

    def guarded(self):
        return {"juice-shop": {"port": 8131}}

    def add(self, body):
        if self.fail:
            self.fail -= 1
            raise OSError("the gateway is still starting")
        self.added.append(body)


class StartFromScratch(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.handover = self.root / "local" / "handover.json"
        self.stopped = []

    def ask(self, word, apps=None):
        out = fresh.ask({"word": word}, apps, "the-key", {"session-1"}, lambda: self.stopped.append(1), self.handover)
        time.sleep(0.05)  # the stop runs in a thread of its own
        return out

    def test_only_the_typed_word_starts_it(self):
        for word in ("", "clear it", None, "yes"):
            with self.assertRaisesRegex(ValueError, "Type CLEAR"):
                self.ask(word)
        self.assertFalse(self.handover.exists() or self.stopped)
        self.assertEqual(self.ask(" clear ", Apps()), {"restarting": True, "applications": ["Juice Shop"]})
        self.assertEqual(self.stopped, [1])

    def test_the_handover_keeps_the_sign_in_and_the_applications_and_is_read_once(self):
        self.ask("CLEAR", Apps())
        said = fresh.take(self.handover)
        self.assertEqual((said["key"], said["sessions"]), ("the-key", ["session-1"]))
        self.assertEqual(said["apps"], [{"id": "juice-shop", "title": "Juice Shop", "address": "http://10.0.0.3:3000", "log": "", "folder": "", "owner": "QA",
                                         "port": 8131}])
        self.assertFalse(self.handover.exists())
        self.assertEqual(fresh.take(self.handover), {})

    def test_an_old_or_broken_handover_is_not_used_and_is_deleted(self):
        self.ask("CLEAR")
        said = json.loads(self.handover.read_text())
        self.handover.write_text(json.dumps({**said, "time": time.time() - fresh.FRESH_FOR - 1}))
        self.assertEqual(fresh.take(self.handover), {})
        self.handover.write_text("not json")
        self.assertEqual(fresh.take(self.handover), {})
        self.assertFalse(self.handover.exists())

    def test_the_data_is_moved_to_an_archive_and_nothing_is_deleted(self):
        data = self.root / "runs"
        for name in ("soc.db", "soc.db-wal", "infra/logs/gateway.log", "live/soc.db", "archive/old/soc.db"):
            (data / name).parent.mkdir(parents=True, exist_ok=True)
            (data / name).write_text(name)
        to = fresh.archive(data, data / "archive", "practice")
        self.assertEqual(sorted(p.name for p in data.iterdir()), ["archive", "live"])  # the real-only data and older archives stay
        self.assertEqual((to / "infra" / "logs" / "gateway.log").read_text(), "infra/logs/gateway.log")
        self.assertTrue(to.name.startswith("practice-") and (to / "soc.db").exists())
        self.assertIsNone(fresh.archive(data, data / "archive", "practice"))  # nothing left to move
        self.assertIsNone(fresh.archive(self.root / "nowhere", data / "archive", "live"))

    def test_the_applications_are_added_again_once_the_gateway_answers(self):
        apps = Apps(fail=2)
        self.ask("CLEAR", apps)
        said = fresh.take(self.handover)
        with mock.patch.object(fresh.time, "sleep"):
            self.assertEqual(fresh.restore(apps, said["apps"]), [])
        (added,) = apps.added
        self.assertEqual((added["mine"], added["port"], added["address"]), (True, 8131, "http://10.0.0.3:3000"))
        self.assertNotIn("log", added)  # empty values are not sent
        self.assertEqual(fresh.restore(Apps(fail=99), said["apps"], wait=0), ["Juice Shop"])


class TheApi(unittest.TestCase):
    def test_only_a_soc_run_py_started_can_start_again(self):
        app = App(company=SimpleNamespace(folder=Path(tempfile.gettempdir())), phone_file=Path(tempfile.gettempdir()) / "p.json")
        with self.assertRaisesRegex(BadRequest, "run.py"):
            app.clear_data({"word": "CLEAR"})
        app.server = SimpleNamespace(key="k", _sessions={"s"}, shutdown=lambda: None)
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict("os.environ", {"SOC_RUN_CHILD": "1"}), \
                mock.patch.object(fresh, "HANDOVER", Path(folder) / "handover.json"):
            with self.assertRaisesRegex(BadRequest, "Type CLEAR"):
                app.clear_data({"word": "no"})
            self.assertFalse(app.again)
            with mock.patch.object(fresh.ask, "__defaults__", (Path(folder) / "handover.json",)):
                self.assertTrue(app.clear_data({"word": "CLEAR"})["restarting"])
        self.assertTrue(app.again)


class Launcher(unittest.TestCase):
    def test_it_starts_the_soc_again_after_a_clear_and_ends_with_any_other_ending(self):
        calls = []
        codes = iter([fresh.AGAIN, 3])
        with mock.patch.object(run.sys, "argv", ["run.py", "--real-only", "--build"]), \
                mock.patch.object(run.subprocess, "call", side_effect=lambda command, env: calls.append((command[2:], env["SOC_RUN_CHILD"])) or next(codes)), \
                mock.patch("builtins.print"):
            with self.assertRaises(SystemExit) as ended:
                run.launch()
        self.assertEqual(ended.exception.code, 3)
        self.assertEqual(calls, [(["--real-only", "--build"], "1"), (["--real-only", "--no-browser"], "1")])  # not built twice, no second browser



class OnlyTheApplicationsData(unittest.TestCase):
    """With --real-only the counts on the page are of the applications' data: the lab's heartbeats and the SOC's own questions to
    its parts are kept, but counted apart as upkeep."""

    def test_the_lab_s_upkeep_is_not_counted_as_data(self):
        from soc_app.server import APPS_DATA
        from soc_app.telemetry import Store
        with tempfile.TemporaryDirectory() as folder:
            store = Store(Path(folder) / "soc.db")
            now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
            one = lambda uid, component, kind, **more: {"uid": uid, "time": now, "component": component, "kind": kind, **more}  # noqa: E731
            store.add([one("1", "portal", "heartbeat"), one("2", "portal", "request", client_address="127.0.0.1", path="/_control/doors", status=200),
                       one("3", "gateway_admin", "request", client_address="127.0.0.1", path="/gate", status=200),
                       one("4", "gateway", "request", client_address="127.0.0.1", path="/", status=200),  # the lab's Portal, through the gateway
                       one("5", "gateway", "request", client_address="10.0.0.9", path="/rest/products", status=200, app="juice-shop"),
                       one("6", "application", "signin", client_address="10.0.0.9", app="juice-shop")])
            self.assertEqual(6, store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            app = App.__new__(App)
            self.assertEqual(2, app._count_events(store, APPS_DATA))
            self.assertEqual(6, app._count_events(store))  # each question is remembered apart
            from soc_app.server import UPKEEP
            self.assertEqual(3, app._count_events(store, f"NOT {UPKEEP}"))  # without --real-only: everything but the lab's upkeep
            from soc_app.server import OWN_TESTS
            store.add([one("7", "applog", "request", client_address="", path="/", status=200, app="juice-shop", user_agent="defender-soc self-test"),
                       one("8", "applog", "shield", client_address="10.0.0.9", path="/", app="juice-shop", signature="injection"),
                       one("9", "applog", "request", client_address="10.0.0.9", path="/", status=200, app="juice-shop", user_agent="defender-soc self-test")])
            self.assertEqual(4, app._count_events(store, f"NOT {UPKEEP} AND NOT {OWN_TESTS}"))  # the self-test and the judgment are not traffic;
            # the same words from another address are a sender's, and count
            store.db.close()

    def test_a_person_chooses_the_one_application_whose_data_is_shown(self):
        app = App.__new__(App)
        app.real_only, app.shown_app = False, ""  # in either start
        app.telemetry = SimpleNamespace(applications=SimpleNamespace(overview=lambda: {"apps": [{"id": "juice-shop"}, {"id": "ommkar"}]}))
        for wrong in ("nobody", "x' OR '1'='1", "Juice-Shop"):
            with self.assertRaises(BadRequest):
                app.show_app(wrong)
        before = time.time()
        self.assertEqual("ommkar", app.show_app("ommkar")["shown"])
        self.assertEqual("ommkar", app.shown_app)
        self.assertGreaterEqual(app.shown_since, before)  # Start: its data counts from now
        self.assertEqual({"shown": "", "since": 0.0}, app.show_app(""))  # all of them again


if __name__ == "__main__":
    unittest.main()
