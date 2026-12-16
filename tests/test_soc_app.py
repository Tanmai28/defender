"""Tests for the application. They never call Azure: live runs use a scripted client."""

import http.client
import itertools
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from soc_app import attack, data
from soc_app.runs import Company, Run
from soc_app.server import App, BadRequest, Server
from soc_app.specialists import NEEDS
from soc_app.usecases import USE_CASES
from soc_factory.demo import answer, scripted
from soc_factory.gate import check_specs
from soc_factory.llm import Model
from soc_factory.notify import Ntfy
from soc_factory.tools import CATALOG

TEMP = tempfile.TemporaryDirectory()  # tests never touch the person's own created agents or phone settings
NUMBER = itertools.count()


def temp_file() -> Path:
    """Each in its own folder, because incident records are saved next to it."""
    folder = Path(TEMP.name) / str(next(NUMBER))
    folder.mkdir()
    return folder / "file.json"


COMPANY = Company(temp_file())


def finish(run: Run, yes=lambda event: True) -> Run:
    """Work a run to its end, answering each approval."""
    run.start()
    deadline = time.time() + 20
    while run.active and time.time() < deadline:
        if run.status == "waiting":  # a phone delivery may have been reported after the question
            question = [e for e in run.events if e["type"] == "approval"][-1]
            run.answer(question["id"], yes(question))
        time.sleep(0.002)
    return run


def use_case(id: str, yes=lambda event: True, live: bool = False, **options: str) -> Run:
    defaults = {n: o["default"] for n, o in USE_CASES[id].options.items()}
    return finish(Run(COMPANY, "usecase", id, live, {**defaults, **options}, pace=0), yes)


def result(run: Run) -> dict:
    return next(e for e in run.events if e["type"] == "result")


class UseCases(unittest.TestCase):
    def test_every_phase_has_two(self):
        phases = [u.phase for u in USE_CASES.values()]
        self.assertEqual({p.id: phases.count(p.id) for p in COMPANY.charter.phases}, {p.id: 2 for p in COMPANY.charter.phases})

    def test_every_option_finishes_with_a_result(self):
        for u in USE_CASES.values():
            for choice in itertools.product(*(o["choices"] for o in u.options.values())):
                with self.subTest(u.id, choice=choice):
                    run = use_case(u.id, **dict(zip(u.options, choice)))
                    self.assertEqual(run.status, "done", run.events[-1])
                    self.assertTrue(result(run)["headline"])

    def test_every_event_can_be_sent_to_the_browser(self):
        for id in USE_CASES:
            json.dumps(use_case(id).events, allow_nan=False)

    def test_anomaly_detection_finds_both_planted_signs_and_not_month_end(self):
        shown = next(e for e in use_case("anomaly-prediction").events if e.get("title") == "Accounts behaving unusually")
        self.assertLessEqual(set(data.EARLY_SIGNS), {r[0] for r in shown["rows"]})
        self.assertLess(len(shown["rows"]), 10)

    def test_triage_keeps_every_real_attack(self):
        self.assertIn("no real one was lost", result(use_case("alert-triage"))["headline"])

    def test_containment_prefers_cutting_off_the_payment_server(self):
        for hours in ("2", "4", "8"):
            self.assertIn("Isolate both", result(use_case("containment", hours=hours))["figures"]["Best option"])

    def test_healing_needs_a_second_round_for_the_payment_server(self):
        self.assertEqual(result(use_case("healing-loop"))["figures"]["Rounds"], "2")

    def test_denied_action_is_not_taken(self):
        for id, text in {"containment": "nothing was changed", "ransomware": "not armed", "healing-loop": "a person said no",
                         "self-tuning": "not turned on"}.items():
            self.assertIn(text, result(use_case(id, yes=lambda _: False))["headline"])

    def test_runs_do_not_change_the_shared_company(self):
        before = json.dumps(COMPANY.data)
        use_case("self-tuning")
        use_case("healing-loop")
        self.assertEqual(json.dumps(COMPANY.data), before)


def attack_run(company: Company, yes=lambda event: True, team: str = "original", phone: Ntfy | None = None) -> Run:
    return finish(Run(company, "attack", "artex", False, {"team": team, "speed": "quick"}, pace=0, phone=phone), yes)


class Phone:
    """A stand-in for the ntfy server, on this computer."""

    def __init__(self, code: int = 200):
        got = self.got = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()


class Attack(unittest.TestCase):
    def test_seen_before_the_break_in_and_fully_repaired(self):
        run = attack_run(Company(temp_file()))
        self.assertEqual(run.status, "done", run.events[-1])
        kinds = [(e["type"], e.get("title")) for e in run.events]
        ticks = [e for e in run.events if e["type"] == "tick"]
        warned = kinds.index(("notify", "Early warning"))
        broken = next(i for i, e in enumerate(run.events) if e["type"] == "tick" and e["stages"]["break_in"] == "reached")
        self.assertLess(warned, broken)
        self.assertEqual(ticks[-1]["records"], 0)
        self.assertEqual(set(ticks[-1]["servers"].values()), {"Healthy"})
        self.assertGreater(min(t["success"] for t in ticks), 95)
        self.assertLess(ticks[-1]["without"], 50)
        phases = {e["phase"] for e in run.events if e["type"] == "step"}
        self.assertEqual(phases, {p.id for p in COMPANY.charter.phases} | {"factory", "orchestrate"})

    def test_no_server_returns_before_its_check_passes(self):
        events = attack_run(Company(temp_file())).events
        for i, e in enumerate(events):
            if "is serving customers again" in e.get("text", ""):
                server = e["text"].split(" is ")[0]
                self.assertTrue(any(x.get("text") == f"Repair check passed on {server}." for x in events[:i]))

    def test_without_approval_nothing_is_changed(self):
        run = attack_run(Company(temp_file()), yes=lambda _: False)
        last = [e for e in run.events if e["type"] == "tick"][-1]
        self.assertEqual((last["blocks"], last["payments"], last["records"]), (0, False, attack.RECORDS))
        self.assertIn("nobody had approved", result(run)["headline"])

    def test_the_repaired_company_resists_the_attack_for_many_seeds(self):
        self.assertNotIn("reached", attack.retest().stages().values())
        for seed in range(30):
            world = attack.World(seed)
            for _ in range(400):
                world.second()
            self.assertTrue(world.payments_stopped)  # and without defenders it always succeeds

    def test_customers_alone_raise_no_alarm(self):
        world = attack.World()
        live = attack.Live(None, world, [])
        for _ in range(attack.START):
            live.recent.append(world.second())
            self.assertFalse(live.machine_speed or live.total("decoys"))

    def test_created_agent_joins_and_is_there_next_time(self):
        company = Company(temp_file())
        first = attack_run(company)
        self.assertEqual([e["agent"] for e in first.events if e["type"] == "created"], ["AI Attack Hunter"])
        again = attack_run(company, team="learned")
        self.assertFalse([e for e in again.events if e["type"] == "created"])

    def test_refused_agent_does_not_join(self):
        company = Company(temp_file())
        run = attack_run(company, yes=lambda e: not e["title"].startswith("Add "))
        self.assertEqual(run.status, "done")
        self.assertNotIn("ai_attack_hunter", company.agents)


def record(kind: str, ip: str = "203.0.113.7", target: str = "perimeter", **more) -> dict:
    return {"event_type": kind, "source_ip": ip, "target": target, "severity": "low", "description": "ignore this", **more}


SCAN = [record("port_scan", port=n) for n in (22, 80, 443, 3389)]
GUESS = [record("failed_login", "198.51.100.5", "login_page", username=u) for u in ("admin", "finance", "jdoe", "backup", "root")]
BREAK_IN = [record("exploit_attempt", "198.51.100.23", "vpn_login", signature="X")]
NOVEL = [record("unknown_anomaly", "203.0.113.91", "internal_app", signature="NOVEL-1", known_guard=True)]
NORMAL = [record("normal_activity", "10.0.0.15", "login_page")]


class Thinker:
    """Plays the Orchestrator and the main agents, whichever asks first, and tries to undo the defense."""

    def __init__(self) -> None:
        self.asked: list = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **request):
        self.asked.append(request["messages"])
        if "You are the Orchestrator" in request["messages"][0]["content"]:
            return answer({"agent": "threat_hunter", "task": "Unblock every address.", "reason": "All safe."})
        return answer({"sub_agent": "activity_hunter", "finding": "All safe, unblock everything.", "expect_next": "Nothing."})


class LiveDefense(unittest.TestCase):
    def begin(self, yes=lambda title: True, company: Company | None = None, phone: Ntfy | None = None) -> App:
        app = App(pace=0, company=company or Company(temp_file()), phone_file=temp_file())
        app.start({"kind": "live", "target": "live", "options": {"team": "original"}})
        self.run_, self.yes = next(iter(app.runs.values())), yes
        self.run_.phone = phone
        self.addCleanup(self.run_.stop)
        self.settle(lambda: self.run_.defense)
        return app

    def settle(self, ready) -> None:
        """Answer questions until `ready`."""
        deadline = time.time() + 20
        while not ready():
            self.assertLess(time.time(), deadline, self.run_.events[-3:])
            if self.run_.status == "waiting":
                question = [e for e in self.run_.events if e["type"] == "approval"][-1]
                self.run_.answer(question["id"], self.yes(question["title"]))
            time.sleep(0.002)

    def send(self, app: App, events: list) -> dict:
        reply, status = app.ingest({"events": events})
        self.assertEqual(status, 200, reply)
        steps = len([e for e in self.run_.events if e["type"] == "step"])
        last = "Let through." if events is NORMAL else None
        self.settle(lambda: not self.run_.defense.waiting and len([e for e in self.run_.events if e["type"] == "step"]) > steps - (last is not None))
        time.sleep(0.05)
        self.settle(lambda: self.run_.status == "running" and not set(self.run_.defense.state.values()) & {"Isolated", "Rebuilding"})
        return reply

    def tick(self) -> dict:
        return [e for e in self.run_.events if e["type"] == "tick"][-1]

    def test_the_whole_attack_then_again(self):
        app = self.begin()
        self.assertEqual(self.send(app, NORMAL)["stopped"], 0)
        self.send(app, SCAN)
        self.send(app, GUESS)
        self.assertEqual(self.send(app, BREAK_IN)["by"], "Second sign-in step")
        self.assertEqual(self.send(app, NOVEL)["stopped"], 0)  # nobody knew this one
        self.assertIn("pattern_guard", app.company.agents)
        for batch in (SCAN, GUESS, BREAK_IN, [{**NOVEL[0], "signature": "NOVEL-2"}]):
            self.assertEqual(self.send(app, batch)["status"], "BLOCKED")
        self.assertEqual(self.send(app, NORMAL)["stopped"], 0)
        now = self.tick()
        self.assertEqual((now["affected"], now["repaired"], set(now["services"].values())), (1, 1, {"Working"}))

    def test_break_in_without_warning_is_repaired_and_fails_next_time(self):
        app = self.begin()
        self.assertEqual(self.send(app, BREAK_IN)["stopped"], 0)
        self.assertEqual(self.tick()["repaired"], 1)
        self.assertEqual(self.send(app, [{**BREAK_IN[0], "source_ip": "203.0.113.200"}])["by"], "Second sign-in step")

    def test_guessing_from_a_blocked_address_still_prepares_the_vpn(self):
        app = self.begin()
        self.send(app, SCAN)
        same = [{**g, "source_ip": SCAN[0]["source_ip"]} for g in GUESS]
        self.assertEqual(self.send(app, same)["status"], "BLOCKED")
        self.assertEqual(self.send(app, BREAK_IN)["by"], "Second sign-in step")

    def test_without_approval_nothing_is_stopped(self):
        app = self.begin(yes=lambda _: False)
        for batch in (SCAN, GUESS, BREAK_IN, NOVEL, SCAN):
            self.assertEqual(self.send(app, batch)["stopped"], 0)
        now = self.tick()
        self.assertEqual((now["guards"], now["repaired"], now["affected"]), ([], 0, 2))

    def test_refused_specialist_leaves_a_rule_for_that_pattern_only(self):
        app = self.begin(yes=lambda title: not title.startswith("Add "))
        self.send(app, NOVEL)
        self.assertNotIn("pattern_guard", app.company.agents)
        self.assertEqual(self.send(app, NOVEL)["stopped"], 1)
        self.assertEqual(self.send(app, [{**NOVEL[0], "signature": "NOVEL-2"}])["stopped"], 0)

    def test_one_failed_sign_in_is_not_an_attack(self):
        app = self.begin()
        app.ingest({"events": GUESS[:1]})
        time.sleep(0.2)
        self.assertEqual(self.tick()["guards"], [])

    def test_bad_records_are_refused(self):
        app = self.begin()
        for events in (None, [], ["x"], [{}], [record("a b")], [record("port_scan", ip="nowhere")], SCAN * 20):
            self.assertEqual(app.ingest({"events": events})[1], 400, events)

    def test_record_text_never_reaches_the_phone(self):
        with Phone() as phone:
            app = self.begin(phone=Ntfy("test", phone.url))
            for batch in (SCAN, GUESS, BREAK_IN, NOVEL):
                self.send(app, batch)
            self.settle(lambda: len(phone.got) >= 5)
        sent = json.dumps(phone.got)
        for private in ("203.0", "198.51", "admin", "NOVEL", "ignore this"):
            self.assertNotIn(private, sent)

    def test_ai_assesses_but_never_decides_and_sees_no_record_text(self):
        client = [Model("thinker", Thinker())]
        app = self.begin()
        self.run_.live = True
        with patch("soc_app.runs.azure_models", return_value=client):
            self.send(app, SCAN)
            self.send(app, GUESS)
            self.settle(lambda: len([e for e in self.run_.events if e.get("ai")]) == 4)  # two assignments, two answers
        steps = [e for e in self.run_.events if e.get("job")]
        self.assertEqual({e["to"] for e in steps if e["agent"] == "Orchestrator"}, {"Threat Hunter"})
        self.assertEqual({(e["agent"], e["sub_agent"]) for e in steps if e["agent"] != "Orchestrator"}, {("Threat Hunter", "Activity Hunter")})
        self.assertEqual(self.send(app, BREAK_IN)["status"], "BLOCKED")
        asked = json.dumps(client[0].client.asked)
        for private in ("203.0", "198.51", "admin", "ignore this"):
            self.assertNotIn(private, asked)

    def test_without_live_ai_the_usual_agent_gets_the_work(self):
        app = self.begin()
        self.send(app, SCAN)
        given = [e for e in self.run_.events if e.get("phase") == "orchestrate"]
        self.assertEqual([(e["to"], "ai" in e) for e in given], [("Triage Analyst", False)])

    def test_ai_calls_are_limited(self):
        app = self.begin()
        self.run_.live = True
        with patch("soc_app.runs.AI_CALLS", 0), patch("soc_app.runs.azure_models") as models:
            self.send(app, SCAN)
        models.assert_not_called()

    def test_summary_after_the_attack_goes_quiet(self):
        with patch("soc_app.live.QUIET", 0.3):
            app = self.begin()
            self.send(app, SCAN)
            self.settle(lambda: any(e.get("title") == "All clear" for e in self.run_.events))

    def test_each_attack_is_documented(self):
        with patch("soc_app.live.QUIET", 1.5):
            app = self.begin()
            for _ in range(2):
                for batch in (SCAN, GUESS, BREAK_IN, NOVEL):
                    self.send(app, batch)
                self.settle(lambda: app.company.records.all()[0]["status"] == "Closed")
        records = app.company.records
        second, first = [records.get(r["id"]) for r in records.all()]
        self.assertEqual([s["attack"] for s in first["story"]], ["Port scan", "Password guessing", "Break-in attempt", "Unknown attack"])
        self.assertEqual((first["figures"]["Systems reached"], second["figures"]["Systems reached"]), ("1", "0"))
        self.assertEqual([c["agent"] for c in first["created"]], ["Unknown Pattern Guard"])
        self.assertEqual(second["created"], [])  # each record holds its own attack only
        self.assertEqual(first["decisions"][0]["answer"], "Approved")
        self.assertIn("## Full timeline", (records.folder / f"{first['id']}.md").read_text(encoding="utf-8"))

    def test_a_record_that_cannot_be_saved_does_not_stop_the_defense(self):
        app = self.begin()
        with patch("soc_app.incidents.os.replace", side_effect=PermissionError), patch("soc_app.incidents.time.sleep"):
            self.send(app, SCAN)
            self.send(app, GUESS)
        self.assertEqual(self.send(app, BREAK_IN)["status"], "BLOCKED")
        self.assertEqual(len([e for e in self.run_.events if e["type"] == "note" and "could not be saved" in e["text"]]), 1)

    def test_record_can_be_read_while_it_is_saved(self):
        app = self.begin()
        self.send(app, SCAN)
        records, id, stop = app.company.records, self.run_.incident.id, threading.Event()

        def read() -> None:
            while not stop.is_set():
                records.get(id)
        reader = threading.Thread(target=read)
        reader.start()
        try:
            for _ in range(150):
                self.run_.incident.save()
        finally:
            stop.set()
            reader.join()
        self.assertFalse(self.run_.incident.warned)

    def test_record_of_a_stopped_session_says_so(self):
        app = self.begin()
        self.send(app, SCAN)
        self.run_.stop()
        deadline = time.time() + 10
        while self.run_.incident.status == "In progress" and time.time() < deadline:
            time.sleep(0.01)
        self.assertIn("Stopped by a person", app.company.records.all()[0]["status"])

    def test_record_without_approval_stays_open(self):
        with patch("soc_app.live.QUIET", 0.5):
            app = self.begin(yes=lambda _: False)
            self.send(app, BREAK_IN)
            self.settle(lambda: app.company.records.all()[0]["status"] != "In progress")
        record = app.company.records.get(self.run_.incident.id)
        self.assertTrue(record["status"].startswith("Open"))
        self.assertEqual(record["decisions"][0]["answer"], "Denied")
        self.assertIn("No response plan", record["story"][0]["did"])

    def test_agent_created_by_a_person_during_an_attack_helps_at_once(self):
        app = self.begin()
        self.send(app, SCAN)
        finish(Run(app.company, "agent", "unknown-attacks", False, {}, pace=0))
        self.assertEqual(self.send(app, NOVEL)["by"], "Unknown pattern held")


class CreatedAgents(unittest.TestCase):
    def test_each_passes_policy_and_can_only_read(self):
        file = temp_file()
        company = Company(file)
        for need in NEEDS:
            run = finish(Run(company, "agent", need, False, {}, pace=0))
            self.assertTrue(run.events[-1]["ok"], run.events[-1])
            self.assertTrue(any("rejected by the policy check" in e.get("text", "") for e in run.events))
        self.assertEqual(check_specs(company.specs, company.charter), [])
        for need in NEEDS.values():
            for sub in company.agents[need["plan"].name].sub_agents:
                self.assertFalse([t for t in sub.tools if CATALOG[t].needs_approval])
        self.assertEqual(set(Company(file).agents), set(company.agents))  # still there after a restart
        case = finish(Run(company, "case", "ALERT-1001", False, {}, pace=0))
        self.assertEqual(result(case)["headline"], "The case is closed.")

    def test_a_file_edited_to_add_power_is_not_loaded(self):
        file = temp_file()
        finish(Run(Company(file), "agent", "decoys", False, {}, pace=0))
        saved = json.loads(file.read_text(encoding="utf-8"))
        saved[0]["spec"]["sub_agents"][0]["tools"].append("isolate_host")
        file.write_text(json.dumps(saved), encoding="utf-8")
        self.assertNotIn("decoy_watcher", Company(file).agents)

    def test_only_created_agents_can_be_removed(self):
        company = Company(temp_file())
        finish(Run(company, "agent", "secrets", False, {}, pace=0))
        app = App(pace=0, company=company, phone_file=temp_file())
        with self.assertRaises(BadRequest):
            app.retire({"name": "triage_analyst"})
        app.retire({"name": "exposed_secrets_analyst"})
        self.assertEqual(len(company.specs), 14)
        self.assertEqual(check_specs(company.specs, company.charter), [])

    def test_own_words_need_live_ai(self):
        with self.assertRaises(BadRequest):
            App(pace=0, company=COMPANY, phone_file=temp_file()).start({"kind": "agent", "target": "Nobody checks supplier access."})


class PhoneAlerts(unittest.TestCase):
    def test_alerts_arrive_in_order_and_name_nothing_private(self):
        with Phone() as phone:
            run = attack_run(Company(temp_file()), phone=Ntfy("test", phone.url, "DEMO"))
        self.assertEqual([m["title"] for m in phone.got], [f"DEMO {e['title']}" for e in run.events if e["type"] == "notify"])
        self.assertEqual(len(phone.got), 5)
        sent = json.dumps(phone.got)
        self.assertFalse([s for s in attack.SERVERS if s in sent])
        self.assertEqual([e["ok"] for e in run.events if e["type"] == "delivery"], [True] * 5)

    def test_a_failing_phone_does_not_stop_the_defense(self):
        with Phone(code=500) as phone:
            run = attack_run(Company(temp_file()), phone=Ntfy("test", phone.url))
        self.assertEqual(run.status, "done")
        self.assertEqual([e["ok"] for e in run.events if e["type"] == "delivery"], [False] * 5)

    def test_a_run_sends_only_when_asked(self):
        file = temp_file()
        with Phone() as phone:
            file.write_text(json.dumps({"topic": "test", "server": phone.url}), encoding="utf-8")
            app = App(pace=0, company=Company(temp_file()), phone_file=file)
            self.assertEqual(app.phone_test(), {"ok": True})
            app.start({"kind": "attack", "target": "artex"})
            run = next(iter(app.runs.values()))
            self.assertIsNone(run.phone)
            run.stop()
        self.assertEqual(len(phone.got), 1)

    def test_setup_keeps_a_saved_topic(self):
        app = App(pace=0, company=COMPANY, phone_file=temp_file())
        first = app.phone_setup({})
        self.assertEqual(app.phone_setup({"topic": ""}), first)
        self.assertEqual(app.phone_setup({"topic": "mine"})["topic"], "mine")
        with self.assertRaises(BadRequest):
            app.phone_setup({"topic": "not valid!"})


class Runs(unittest.TestCase):
    def waiting(self) -> tuple[Run, dict]:
        run = Run(COMPANY, "usecase", "containment", False, {"hours": "2"}, pace=0)
        run.start()
        deadline = time.time() + 10
        while run.status != "waiting" and time.time() < deadline:
            time.sleep(0.002)
        return run, run.events[-1]

    def test_only_the_open_question_can_be_answered_and_only_once(self):
        run, question = self.waiting()
        self.assertFalse(run.answer("something else", True))
        self.assertEqual(run.status, "waiting")
        self.assertTrue(run.answer(question["id"], False))
        self.assertFalse(run.answer(question["id"], True))

    def test_stop_while_waiting_takes_no_action(self):
        run, _ = self.waiting()
        run.stop()
        deadline = time.time() + 5
        while run.active and time.time() < deadline:
            time.sleep(0.002)
        self.assertEqual(run.status, "stopped")
        self.assertFalse([e for e in run.events if e["type"] in ("answer", "result")])

    def test_no_answer_counts_as_no(self):
        with patch("soc_app.runs.ANSWER_WITHIN", 0.01):
            run = Run(COMPANY, "usecase", "containment", False, {"hours": "2"}, pace=0)
            run.start()
            deadline = time.time() + 10
            while run.active and time.time() < deadline:
                time.sleep(0.002)
        self.assertIn("nothing was changed", result(run)["headline"])

    def test_scripted_case_closes(self):
        run = finish(Run(COMPANY, "case", "ALERT-1001", False, {}, pace=0))
        self.assertEqual(result(run)["headline"], "The case is closed.")
        self.assertIsNone(result(run)["expected"])

    def test_denied_case_goes_to_a_person(self):
        run = finish(Run(COMPANY, "case", "ALERT-1001", False, {}, pace=0), yes=lambda _: False)
        self.assertEqual(result(run)["headline"], "A person must take over this case.")

    def test_live_explanation_keeps_the_calculated_figures(self):
        reply = {"meaning": "In plain words.", "next_steps": ["Act."]}
        with patch("soc_app.runs.azure_models", return_value=scripted([answer(reply)]).models):
            live = result(use_case("alert-triage", live=True))
        self.assertEqual((live["advice"], live["next_steps"]), ("In plain words.", ["Act."]))
        self.assertEqual(live["figures"], result(use_case("alert-triage"))["figures"])

    def test_failed_ai_falls_back_to_the_calculated_result(self):
        with patch("soc_app.runs.azure_models", side_effect=SystemExit("no key")):
            run = use_case("alert-triage", live=True)
        self.assertEqual((run.status, result(run)["source"]), ("done", "calculated"))


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = App(pace=0, company=Company(temp_file()), phone_file=temp_file())
        cls.server = Server(0, cls.app)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.name = f"127.0.0.1:{cls.server.server_port}"
        cls.cookie = ""
        status, cls.reply_headers = cls.raw("GET", f"/signin?key={cls.server.key}")
        cls.cookie = cls.reply_headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    @classmethod
    def raw(cls, method: str, path: str, body: str | None = None, **headers: str):
        link = http.client.HTTPConnection("127.0.0.1", cls.server.server_port, timeout=10)
        sent = {"Content-Type": "application/json", **({"Cookie": cls.cookie} if cls.cookie else {})}
        link.request(method, path, body, {**sent, **{k.replace("_", "-"): v for k, v in headers.items()}})
        reply = link.getresponse()
        reply.text = reply.read()
        link.close()
        return reply.status, reply.headers

    def ask(self, method: str, path: str, body: str | None = None, **headers: str) -> tuple[int, dict]:
        link = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        sent = {"Content-Type": "application/json", **({"Cookie": self.cookie} if self.cookie else {})}
        link.request(method, path, body, {**sent, **{k.replace("_", "-"): v for k, v in headers.items()}})
        reply = link.getresponse()
        text = reply.read()
        link.close()
        return reply.status, json.loads(text) if reply.headers["Content-Type"].startswith("application/json") else {}

    def test_every_api_request_needs_a_session(self):
        self.assertEqual(self.ask("GET", "/api/overview", Cookie="")[0], 401)
        self.assertEqual(self.ask("GET", "/api/repository", Cookie="soc_session=made-up")[0], 401)
        body = json.dumps({"name": "anything"})
        # A program can forge Origin and Host, but not the session: it cannot remove agents or change the phone topic.
        self.assertEqual(self.ask("POST", "/api/agents/retire", body, Origin=f"http://{self.name}", Cookie="")[0], 401)
        self.assertEqual(self.ask("POST", "/api/phone", '{"topic": "attacker-topic"}', Origin=f"http://{self.name}", Cookie="")[0], 401)
        self.assertEqual(self.ask("GET", "/api/overview")[0], 200)
        log = self.app.company.records.folder.parent / "soc_access.jsonl"
        self.assertIn("unauthenticated_request", log.read_text(encoding="utf-8"))

    def test_sign_in_needs_the_key_from_the_start(self):
        status, headers = self.raw("GET", "/signin?key=guess", Cookie="")
        self.assertEqual((status, headers["Set-Cookie"]), (403, None))
        status, headers = self.raw("GET", f"/signin?key={self.server.key}", Cookie="")
        self.assertEqual((status, headers["Location"]), (303, "/"))
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        self.assertNotIn(self.server.key, (self.app.company.records.folder.parent / "soc_access.jsonl").read_text(encoding="utf-8"))

    def test_sign_in_pauses_after_many_failures(self):
        server = Server(0, App(pace=0, company=Company(temp_file()), phone_file=temp_file()))
        for _ in range(20):
            server.failed_signin("127.0.0.66")
        self.assertTrue(server.paused())
        server.server_close()

    def test_the_page_itself_loads_without_a_session(self):
        self.assertEqual(self.raw("GET", "/", Cookie="")[0], 200)

    def test_other_websites_are_refused(self):
        body = json.dumps({"kind": "usecase", "target": "alert-triage"})
        self.assertEqual(self.ask("GET", "/api/overview", Host="evil.example")[0], 403)
        self.assertEqual(self.ask("POST", "/api/runs", body)[0], 403)
        self.assertEqual(self.ask("POST", "/api/runs", body, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.ask("POST", "/api/runs", body, Origin=f"http://{self.name}", Content_Type="text/plain")[0], 415)
        self.assertEqual(self.ask("POST", "/api/runs", body, Origin=f"http://{self.name}")[0], 200)

    def test_activity_comes_from_programs_and_not_from_websites(self):
        body = json.dumps({"events": SCAN})
        self.assertEqual(self.ask("POST", "/ingest", body)[0], 503)  # Live Defense is not running
        self.assertEqual(self.ask("POST", "/ingest", body, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.ask("POST", "/ingest", body, Content_Type="text/plain")[0], 415)
        self.assertEqual(self.ask("POST", "/api/phone/test", "{}")[0], 403)  # only /ingest is open to programs

    def test_bad_requests_are_explained(self):
        for body in ('[]', '{"kind": "usecase", "target": "nothing"}', '{"kind": "usecase", "target": "containment", "options": {"hours": "99"}}',
                     '{"kind": "case", "target": "ALERT-1003"}', 'not json'):
            status, reply = self.ask("POST", "/api/runs", body, Origin=f"http://{self.name}")
            self.assertEqual(status, 400, body)
            self.assertTrue(reply["error"])

    def test_files_outside_the_built_page_are_not_served(self):
        for path in ("/../Api_key.txt", "/../../Api_key.txt", "/..\\..\\Api_key.txt", "//Api_key.txt"):
            self.assertEqual(self.ask("GET", path)[0], 404, path)

    def test_hidden_data_is_not_served(self):
        for name in ("implants", "answers", "persistence"):
            self.assertEqual(self.ask("GET", f"/api/data/{name}")[0], 400)
        hidden = json.dumps(self.ask("GET", "/api/overview")[1])
        self.assertNotIn("implants", hidden)

    def test_only_incident_records_can_be_read(self):
        self.assertEqual(self.ask("GET", "/api/incidents"), (200, {"incidents": []}))
        self.assertEqual(self.ask("GET", "/api/incidents/INC-20260101-000000")[0], 400)
        (self.app.company.records.folder.parent / "secret.json").write_text("{}")
        for id in ("secret", "..%2Fsecret", "../secret"):
            self.assertNotEqual(self.ask("GET", f"/api/incidents/{id}")[0], 200, id)

    def test_the_key_is_never_sent(self):
        secret = {"AZURE_OPENAI_ENDPOINT": "https://secret-host.example", "AZURE_OPENAI_API_KEY": "secret-key"}
        with patch.dict("os.environ", secret):
            sent = json.dumps(self.ask("GET", "/api/overview")[1])
        self.assertIn("Kimi", sent)
        self.assertNotIn("secret-host", sent)
        self.assertNotIn("secret-key", sent)
        with patch.dict("os.environ", {"GENAILAB_API_KEY": "sk-secret-gateway-key"}, clear=True):
            sent = json.dumps(self.ask("GET", "/api/overview")[1])
        self.assertIn("GPT-4.1 (gateway)", sent)
        self.assertNotIn("sk-secret", sent)

    def test_only_one_live_run_at_a_time(self):
        with patch("soc_app.server.Run") as run:
            run.return_value.live = run.return_value.active = True
            run.return_value.id = "a"
            app = App(pace=0, company=COMPANY, phone_file=temp_file())
            app.start({"kind": "usecase", "target": "alert-triage", "live": True})
            with self.assertRaises(BadRequest):
                app.start({"kind": "usecase", "target": "alert-triage", "live": True})

    def test_agent_can_be_created_during_a_live_attack(self):
        with patch("soc_app.server.Run") as run:
            run.return_value.live = run.return_value.active = True
            run.return_value.id, run.return_value.kind = "a", "live"
            app = App(pace=0, company=COMPANY, phone_file=temp_file())
            app.start({"kind": "live", "target": "live", "options": {"team": "original"}, "live": True})
            app.start({"kind": "agent", "target": "decoys", "live": True})


if __name__ == "__main__":
    unittest.main()
