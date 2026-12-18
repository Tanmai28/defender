"""Tests for what keeps the SOC ahead of an attack: asset discovery, patching before and during an attack, recovery within the
deadline, the chained audit trail, the flood guard, the detections for slow and machine-paced attacks, rules in shadow, and the
false-alarm model. Each starts the real infrastructure on free ports; nothing calls an AI provider or a phone.
"""

import json
import random
import time
import unittest
from dataclasses import replace
from unittest import mock

from infra.setup import WEAK_PASSWORD
from soc_app import audit, fpmodel
from soc_app.assets import Inventory
from soc_app.detection import load_rules
from soc_app.fpmodel import FalseAlarmModel, cross_validate, fit, probability
from soc_app.guard import FloodGuard
from soc_app.patching import Patcher
from soc_app.recovery import RecoveryClock
from tests.test_brain import Brain, iso
from tests.test_infra import ATTACKER, OTHER


class Assets(Brain):
    def test_a_new_port_and_a_new_account_are_found_and_reported(self):
        inventory = Inventory(self.store, self.controls, self.detector, decoy_ports=(2222,), ports=lambda: dict(ports))
        ports = {int(r[0][5:]): "127.0.0.1" for r in self.store.db.execute("SELECT name FROM assets WHERE kind = 'port'")}  # all declared ports listen
        self.assertEqual(inventory.sweep(), {"appeared": 0, "changed": 0, "gone": 0})  # the first sweep is the baseline
        self.assertEqual(self.detector.alerts(), [])
        ports[4444] = "0.0.0.0"
        ports[2222] = "0.0.0.0"       # a decoy port, declared: neither new nor worth an alert
        ports[51000] = "127.0.0.1"    # a short-lived client port: not a service
        changes = inventory.sweep()
        self.assertEqual(changes["appeared"], 2)
        alerts = {a["rule"]: a for a in self.detector.alerts()}
        self.assertEqual(set(alerts), {"DET-102"})
        self.assertEqual(alerts["DET-102"]["key"], "4444")
        self.assertEqual(inventory.get("port:4444")["status"], "new")
        del ports[4444]
        self.assertEqual(inventory.sweep()["gone"], 1)
        self.assertEqual(inventory.get("port:4444")["status"], "gone")
        self.assertEqual(inventory.get("records")["declared"], 1)  # what the company declared is in the inventory from the start

    def test_an_account_that_appears_outside_sign_up_is_an_alert(self):
        inventory = Inventory(self.store, self.controls, self.detector, ports=lambda: {8000: "127.0.0.1"})
        inventory.sweep()
        real = self.controls.call

        def with_extra(where, action, *more):
            found = real(where, action, *more)
            if where == "portal" and action == "status":  # as if an account had been added behind the Portal's back
                found = {**found, "accounts": {**found["accounts"], "svc.shadow": "staff"}}
            return found
        with mock.patch.object(self.controls, "call", side_effect=with_extra):
            inventory.sweep()
        alerts = [a for a in self.detector.alerts() if a["rule"] == "DET-103"]
        self.assertEqual([a["key"] for a in alerts], ["svc.shadow"])


class Patching(Brain):
    def setUp(self):
        super().setUp()
        self.patcher = Patcher(self.store, self.responder, self.detector)

    def test_without_an_approved_plan_the_self_scan_only_asks(self):
        scan = self.patcher.step()
        self.assertIn("W-DEBUG-PAGE", scan["open"])
        self.assertTrue(all(self.weaknesses().values()))  # nothing was changed
        waiting = {(a, t) for a, t, actor in self.waiting() if actor == "soc patcher"}
        self.assertIn(("close_weakness", "portal"), waiting)
        self.patcher.step()  # asking again would only repeat the same request
        self.assertEqual(sum(1 for w in self.waiting() if w[2] == "soc patcher"), len(scan["open"]))
        self.assertEqual(self.detector.alerts(), [])  # the scan itself raises nothing and touches no customer

    def test_with_an_approved_plan_weak_points_are_closed_before_any_attack_and_proven(self):
        self.approve()
        scan = self.patcher.step()
        self.assertTrue(scan["open"])
        self.assertFalse(any(self.weaknesses().values()), self.weaknesses())
        again = self.patcher.step()
        self.assertEqual(again["open"], [])
        overview = self.patcher.overview()
        self.assertEqual(overview["proven"], len(scan["open"]))
        self.assertEqual(self.ask("GET", "/debug")[0], 404)  # the door is shut before anyone tries it
        name, password, home = self.customer()
        self.assertIn(self.browse_in(name, password, home), ("/account", "/second-step"))  # customers still get in

    def test_a_person_can_pause_it(self):
        self.approve()
        self.patcher.set_paused(True)
        self.patcher.step()
        self.assertTrue(all(self.weaknesses().values()))
        self.assertFalse(self.patcher.overview()["enabled"])
        self.patcher.set_paused(False)
        self.patcher.step()
        self.assertFalse(any(self.weaknesses().values()))

    def test_a_real_secret_in_an_upload_is_found_without_showing_it_and_quarantined(self):
        self.approve()
        cookies = self.sign_in("j.doe", WEAK_PASSWORD, source=OTHER)
        self.ask("GET", "/upload", source=OTHER, cookies=cookies)
        secret = "api_key = Zq81mWw0rTT5uXy2"
        import uuid
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"settings.txt\"\r\nContent-Type: text/plain\r\n\r\n"
                ).encode() + secret.encode() + f"\r\n--{boundary}--\r\n".encode()
        self.ask("POST", "/upload", source=OTHER, cookies=cookies, body=body, Content_Type=f"multipart/form-data; boundary={boundary}")
        with mock.patch.object(self.patcher, "enabled", return_value=False):
            scan = self.patcher.step()
        self.assertEqual([f["kind"] for f in scan["findings"]], ["password or key in a setting"])
        self.assertNotIn("Zq81mWw0rTT5uXy2", json.dumps(scan) + json.dumps(self.patcher.overview()))
        leak = [a for a in self.detector.alerts() if a["rule"] == "DET-107"]
        self.assertEqual(len(leak), 1)
        self.assertNotIn("Zq81", leak[0]["explanation"])
        self.store.db.execute("DELETE FROM patches WHERE how = 'secret'")  # as if found for the first time, now with patching on
        self.patcher.step()
        self.assertTrue(any(a["action"] == "remove_persistence" and a["outcome"] == "done" for a in self.actions()))
        self.assertEqual(self.patcher.step()["findings"], [])


class VirtualPatch(Brain):
    def test_a_virtual_patch_refuses_what_would_use_the_weak_point_for_everyone_and_lifts(self):
        self.approve()
        result = self.responder.request("virtual_patch", {"target": "portal", "weakness_id": "W-DEBUG-PAGE", "reason": "test"}, "soc playbook", "high")
        self.assertEqual(result["outcome"], "done", result)
        self.assertEqual(self.ask("GET", "/debug")[0], 403)
        self.assertEqual(self.ask("GET", "/debug", source=OTHER)[0], 403)
        self.assertEqual(self.ask("GET", "/")[0], 200)  # the sender is not held: only the door is shut
        self.responder.lift_virtual_patch("W-DEBUG-PAGE", "test over")
        self.assertEqual(self.ask("GET", "/debug", source=OTHER)[0], 200)

    def test_the_lockout_stand_in_stops_guessing_at_the_gateway(self):
        self.approve()
        self.responder.request("virtual_patch", {"target": "portal", "weakness_id": "W-NO-LOCKOUT", "reason": "test"}, "soc playbook", "high")
        codes = [self.ask("POST", "/login", {"username": "j.doe", "password": f"wrong{i}"})[0] for i in range(7)]
        self.assertEqual(codes[-1], 429, codes)
        self.assertNotIn(429, codes[:5])
        self.assertIn("portal_session", self.sign_in("j.doe", WEAK_PASSWORD, source=OTHER))  # another address is not affected

    def test_an_attack_on_a_weak_point_is_covered_at_the_gateway_first(self):
        self.approve()
        self.ask("GET", "/debug")
        self.think()
        done = [a["action"] for a in reversed(self.actions()) if a["outcome"] == "done"]
        self.assertIn("virtual_patch", done)
        self.assertIn("close_weakness", done)
        self.assertLess(done.index("virtual_patch"), done.index("close_weakness"))


class Recovery(Brain):
    def setUp(self):
        super().setUp()
        self.clock = RecoveryClock(self.store, self.detector, self.responder, settle=0)

    def test_an_attack_contained_and_repaired_in_time_counts_as_met(self):
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.think()
        self.clock.step()
        overview = self.clock.overview()
        self.assertEqual((overview["met"], overview["missed"]), (1, 0), overview)
        self.assertLess(overview["median_seconds"], 60)
        self.assertTrue(any(a["action"] == "recovered" for a in self.actions()))

    def test_an_attack_not_recovered_in_time_is_missed_escalated_and_still_driven(self):
        self.ask("GET", "/admin-backup/")  # no approved plan: the block waits for a person
        self.think()
        with mock.patch.object(self.clock, "minutes", return_value=1):
            first = self.clock.step()
            self.assertEqual(first[0]["status"], "running")
            self.assertTrue(any("waiting for a person" in m for m in first[0]["missing"]))
            with mock.patch("soc_app.recovery.time.time", return_value=time.time() + 50):
                self.clock.step()
            self.assertTrue(any(a["action"] == "recovery_escalated" for a in self.actions()))
            with mock.patch("soc_app.recovery.time.time", return_value=time.time() + 120):
                self.clock.step()
                self.clock.step()
        self.assertEqual(sum(a["action"] == "recovery_missed" for a in self.actions()), 1)  # said once
        self.assertEqual(self.clock.overview()["missed"], 1)

    def test_recovered_is_said_only_after_nothing_got_through_for_a_while(self):
        self.clock.settle = 60
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.think()
        first = self.clock.step()
        self.assertEqual(first[0]["status"], "running")
        self.assertIn("watching", first[0]["missing"][0])
        self.assertFalse(any(a["action"] == "recovered" for a in self.actions()))
        with mock.patch("soc_app.recovery.time.time", return_value=time.time() + 70):
            self.assertEqual(self.clock.step()[0]["status"], "recovered")
        self.assertLess(self.clock.overview()["median_seconds"], 30)  # the watch is not counted as time to recover

    def test_one_held_address_does_not_count_for_another(self):
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.think()
        campaign = self.detector.campaigns()[0]["id"]
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE campaigns SET subjects = ? WHERE id = ?", (json.dumps([f"address:{ATTACKER}", f"address:{OTHER}"]), campaign))
        self.assertIn(f"not contained: {OTHER}", self.clock.step()[0]["missing"][0])

    def test_what_a_second_address_got_through_before_it_was_joined_counts(self):
        self.clock.settle = 60
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.think()
        self.clock.step()
        time.sleep(1.2)
        self.sign_in("j.doe", "wrong", source=OTHER)
        self.detect()
        campaign = self.detector.campaigns()[0]["id"]
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE campaigns SET subjects = ? WHERE id = ?", (json.dumps([f"address:{ATTACKER}", f"address:{OTHER}"]), campaign))
        self.controls.call("gateway", "block", {"target": f"address:{OTHER}", "minutes": 60, "reason": "test"})
        self.assertIn(f"still going on: {OTHER} got through to portal", self.clock.step()[0]["missing"][0])
        with mock.patch("soc_app.recovery.time.time", return_value=time.time() + 70):
            self.assertEqual(self.clock.step()[0]["status"], "recovered")
        self.assertGreater(self.clock.overview()["median_seconds"], 1.1)

    def test_an_attack_that_gets_through_again_is_open_again(self):
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.think()
        self.clock.step()
        self.assertEqual(self.clock.overview()["met"], 1)
        self.ask("GET", "/admin-backup/")  # still blocked: it tried again, and nothing of it got anywhere
        self.think()
        self.clock.step()
        self.assertFalse(any(a["action"] == "recovery_reopened" for a in self.actions()))
        self.controls.call("gateway", "unblock", {"target": f"address:{ATTACKER}", "reason": "test"})
        self.clock.settle = 60
        self.ask("GET", "/admin-backup/")
        self.detect()
        out = self.clock.step()
        self.assertEqual(out[0]["status"], "running", out)
        self.assertEqual(sum(a["action"] == "recovery_reopened" for a in self.actions()), 1)


class Trail(Brain):
    def test_every_action_and_a_persons_word_is_chained_and_a_change_shows(self):
        self.approve()
        self.ask("GET", "/admin-backup/")
        self.think()
        alert = self.detector.alerts()[0]["id"]
        self.verifier.say(alert, True, "analyst")
        chain = audit.verify(self.store)
        self.assertTrue(chain["intact"])
        self.assertGreaterEqual(chain["entries"], 2)
        kinds = {r["kind"] for r in audit.recent(self.store)}
        self.assertIn("verdict_said", kinds)
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE audit SET actor = 'someone else' WHERE number = 1")
        broken = audit.verify(self.store)
        self.assertEqual((broken["intact"], broken["broken_at"]), (False, 1))


class Flood(Brain):
    def test_a_flood_of_alerts_is_itself_an_alert_and_quiets_automatic_cases(self):
        guard = FloodGuard(self.store, self.detector, flood_at=5)
        self.assertIsNone(guard.step())
        for i in range(6):
            self.detector.raise_in_code({"id": f"DET-0{i % 3 + 1}0", "name": "noise", "severity": "medium", "technique": "T1595", "stage": "recon"},
                                        "client_address", ATTACKER, {"component": "gateway"}, [], 1, "noise {value}")
            self.store.db.execute("UPDATE alerts SET key = ? WHERE number = (SELECT MAX(number) FROM alerts)", (f"k{i}",))
        flood = guard.step()
        self.assertIsNotNone(flood)
        self.assertEqual(flood["sources"][0], ATTACKER)
        self.assertEqual([a["rule"] for a in self.detector.alerts() if a["rule"] == "DET-106"], ["DET-106"])
        self.assertTrue(guard.quiet_for("high"))
        self.assertFalse(guard.quiet_for("critical"))  # a critical campaign still gets its case
        guard.step()
        self.assertEqual(sum(a["rule"] == "DET-106" for a in self.detector.alerts()), 1)  # once per flood
        later = time.time() + 400
        guard.step(later)
        self.assertIsNone(guard.step(later + 200))
        self.assertFalse(guard.flooding())


class SlowAndSteady(Brain):
    def event(self, n: int, moment: float, kind: str = "request", user: str = "", address: str = ATTACKER) -> dict:
        return {"id": 900000 + n, "time": iso(moment), "client_address": address, "client_id": "", "username": user, "kind": kind,
                "component": "gateway" if kind == "request" else "portal", "path": "/", "status": 200, "data": {"user_agent": "probe"}}

    def test_a_program_on_a_steady_timer_is_found_however_slow(self):
        start = time.time() - 120
        for n in range(14):
            self.behavior.learn(self.event(n, start + 5 * n + random.uniform(-0.1, 0.1)))
        self.assertEqual([a["rule"] for a in self.detector.alerts()], ["DET-104"])

    def test_a_person_reading_pages_keeps_no_beat(self):
        start, rng, moment = time.time() - 600, random.Random(3), 0.0
        for n in range(14):
            moment += rng.uniform(2, 40)
            self.behavior.learn(self.event(n, start + moment, address=OTHER))
        self.assertEqual(self.detector.alerts(), [])

    def test_a_slow_spray_over_many_minutes_is_found(self):
        start = time.time() - 1800
        for n, name in enumerate(list(self.secrets["customers"])[:3]):
            self.behavior.learn(self.event(n, start + 600 * n, "login_failure", name))
        self.assertEqual([a["rule"] for a in self.detector.alerts()], ["DET-105"])

    def test_one_forgotten_password_is_not_a_spray(self):
        start = time.time() - 1800
        name = list(self.secrets["customers"])[0]
        for n in range(4):
            self.behavior.learn(self.event(n, start + 300 * n, "login_failure", name, address=OTHER))
        self.assertEqual(self.detector.alerts(), [])


class Shadow(Brain):
    def test_an_approved_rule_runs_in_shadow_first_and_nothing_acts_on_it(self):
        self.approve()
        rule = replace(next(r for r in load_rules() if r.id == "DET-015"), id="DET-915", name="Diagnostics page, again")
        self.detector.deploy(rule, "test")
        self.ask("GET", "/debug")
        self.think()
        shadow = [dict(r) for r in self.store.db.execute("SELECT * FROM alerts WHERE rule = 'DET-915'")]
        self.assertEqual([(a["status"], a["campaign"]) for a in shadow], [("shadow", None)])
        self.assertFalse(any(a.get("alert") == shadow[0]["id"] for a in self.actions()))
        self.assertEqual(self.detector.promote_due(time.time()), [])
        promoted = self.detector.promote_due(time.time() + 3600)
        self.assertEqual(promoted, ["DET-915"])
        self.assertEqual(next(r for r in self.detector.rules if r.id == "DET-915").status, "active")


class Model(unittest.TestCase):
    def test_logistic_regression_learns_a_simple_pattern_and_is_measured_honestly(self):
        rng = random.Random(1)
        rows, labels = [], []
        for _ in range(120):
            fp = rng.random() < 0.5
            x = [0.0] * len(fpmodel.FEATURES)
            x[fpmodel.FEATURES.index("established")] = 1.0 if fp else float(rng.random() < 0.1)
            x[fpmodel.FEATURES.index("decoys")] = 0.0 if fp else float(rng.random() < 0.7)
            x[fpmodel.FEATURES.index("fidelity")] = rng.uniform(0.4, 0.6) if fp else rng.uniform(0.6, 0.95)
            rows.append(x)
            labels.append(int(fp))
        beta = fit(rows, labels)
        self.assertGreater(probability(beta, rows[labels.index(1)]), 0.5)
        self.assertLess(probability(beta, rows[labels.index(0)]), 0.5)
        measured = cross_validate(rows, labels, [1.0] * len(rows))
        self.assertEqual(measured["tested"], 120)
        self.assertGreaterEqual(measured["precision"], 0.85)


class FalseAlarms(Brain):
    def test_the_model_learns_from_what_people_said_and_is_not_used_until_it_is_trusted(self):
        model = self.verifier.fpmodel = FalseAlarmModel(self.store, self.verifier)
        self.ask("GET", "/admin-backup/")
        self.think()
        trained = model.train()
        self.assertFalse(trained["trusted"])
        self.assertTrue(trained["why_not"])
        features = json.loads(self.store.db.execute("SELECT features FROM fp_features").fetchone()[0])
        self.assertEqual(features["decoys"], 0)  # the decoy rule's own touch is the alert, not extra evidence
        self.assertIsNone(model.points(features))  # untrusted: the Verifier's score stays as its rules made it
        verdict = self.verdicts()["DET-001"]
        self.assertFalse(any("false-alarm model" in r["text"] for r in verdict["reasons"]))

    def test_a_trusted_model_moves_the_score_a_little_and_says_why(self):
        model = FalseAlarmModel(self.store, self.verifier)
        fake = {"trained": "now", "labels": 60, "classes": {"false_alarm": 30, "real": 30}, "sources": {}, "trusted": True, "why_not": "",
                "validation": {"precision": 0.95}, "beta": [6.0] + [0.0] * len(fpmodel.FEATURES)}
        model.model = fake
        points, text = model.points({"fidelity": 0.5})
        self.assertEqual(points, -fpmodel.MAX_POINTS)
        self.assertIn("95", text.replace("0.95", "95"))
        self.verifier.fpmodel = model
        for _ in range(150):
            self.ask("GET", "/")
        self.think()
        reasons = self.verdicts()["DET-004"]["reasons"]
        self.assertTrue(any(r["points"] == -fpmodel.MAX_POINTS and "false-alarm model" in r["text"] for r in reasons), reasons)
        self.ask("GET", "/admin-backup/", source=OTHER)
        self.think()
        decoy = self.verdicts()["DET-001"]["reasons"]
        self.assertFalse(any("false-alarm model" in r["text"] for r in decoy))  # never second-guesses a decoy


if __name__ == "__main__":
    unittest.main()
