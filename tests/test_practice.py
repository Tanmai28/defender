"""Practice data only on a person's click (soc_app/practice.py): nothing synthetic starts with the SOC."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import run
from soc_app import fresh
from soc_app.practice import Practice
from soc_app.server import App, BadRequest


class Fake:
    """A process that runs until it is ended."""

    def __init__(self, command, **_):
        self.command, self.code = command, None

    def poll(self):
        return self.code

    def terminate(self):
        self.code = 0

    def wait(self, _=None):
        return self.code

    kill = terminate


class OnAClick(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.started, self.rounds = [], []

    def tearDown(self):
        self.folder.cleanup()

    def practice(self, allowed=True, parts=("traffic", "intruders")):
        def popen(command, **kw):
            self.started.append(command[2])
            return Fake(command, **kw)
        return Practice(Path(self.folder.name), Path(self.folder.name), allowed, on_start=lambda: self.rounds.append(1), popen=popen, parts=parts)

    def test_nothing_runs_until_a_person_starts_it_and_stop_ends_it(self):
        p = self.practice()
        self.assertEqual({"available": True, "running": False, "since": 0.0, "parts": []}, p.status())
        self.assertTrue(p.start()["running"])
        self.assertEqual(["infra.traffic", "infra.intruders"], self.started)
        p.start()  # a second press starts nothing twice
        self.assertEqual(2, len(self.started))
        self.assertFalse(p.stop()["running"])
        p.start()
        self.assertEqual(1, len(self.rounds))  # the practice rounds start once

    def test_never_with_real_only_or_without_the_infrastructure(self):
        p = self.practice(allowed=False)
        with self.assertRaises(ValueError):
            p.start()
        self.assertEqual([], self.started)
        app = App.__new__(App)
        app.practice, app.server = p, None
        with self.assertRaises(BadRequest):
            app.practice_data("start")

    def test_with_no_attacks_only_the_customers_start(self):
        self.practice(parts=("traffic",)).start()
        self.assertEqual(["infra.traffic"], self.started)


class TheLauncher(unittest.TestCase):
    def test_the_infrastructure_starts_without_customers_or_attackers_and_practice_is_dropped_after_a_clear(self):
        source = Path(run.__file__).read_text(encoding="utf-8")
        self.assertIn('"--no-traffic", "--no-attacks"', source)
        calls, codes = [], iter([fresh.AGAIN, 3])
        with mock.patch.object(run.sys, "argv", ["run.py", "--practice"]), \
                mock.patch.object(run.subprocess, "call", side_effect=lambda command, env: calls.append(command[2:]) or next(codes)), \
                mock.patch("builtins.print"):
            with self.assertRaises(SystemExit):
                run.launch()
        self.assertEqual([["--practice"], ["--no-browser"]], calls)  # after Start from scratch, no practice data until a click


if __name__ == "__main__":
    unittest.main()
