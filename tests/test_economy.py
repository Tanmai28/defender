"""Tests for what the AI costs and what keeps it low: model routing with its quality check, agents that create specialists, the ledger,
the daily limit, attacks settled in code, and the projection. Model replies are scripted: nothing here calls a provider.
"""

import json
import time
import unittest
import unittest.mock
from types import SimpleNamespace

from soc_app.activity import Activity
from soc_app.economy import DEFAULT_LIMIT, WORKLOADS, Economy
from soc_app.real import CaseDesk, RealEnvironment
from soc_app.recovery import RecoveryClock
from soc_app.runs import Company as SocCompany
from soc_app.state import stamp
from soc_factory import llm, routing
from soc_factory.routing import cost, doing, weigh, working
from soc_factory.scripted import calls, report, scripted, sub_report
from soc_factory.soc import CREATE, MAX_DEPTH, MAX_SPECIALISTS, SOC, compact
from tests.test_brain import Brain
from tests.test_infra import ATTACKER

NO_WAIT = SimpleNamespace(is_set=lambda: False, wait=lambda *_: False)


class Prices(unittest.TestCase):
    def test_a_request_costs_what_the_price_list_says_with_the_cache(self):
        self.assertAlmostEqual(cost("claude-opus-5-5", 1_000_000, 0), 4)
        self.assertAlmostEqual(cost("claude-opus-5-5", 1_000_000, 0, read=1_000_000), .20)
        self.assertAlmostEqual(cost("claude-opus-5-5", 1_000_000, 0, written=1_000_000), 5)
        self.assertAlmostEqual(cost("claude-sonnet-5-5", 0, 1_000_000), 10)
        self.assertAlmostEqual(cost("claude-haiku-5-5", 100_000, 0), .01)
        self.assertAlmostEqual(cost("claude-haiku-5-5", 200_000, 0), .10)  # a long prompt costs five times as much
        self.assertIsNone(cost("another-model", 10, 10))  # never a made-up price

    def test_the_weight_of_work_is_decided_by_what_it_can_do(self):
        self.assertEqual(weigh(sub_agent=True), "small")
        self.assertEqual(weigh(tools_change=True, sub_agent=True), "heavy")
        self.assertEqual([weigh(phase=p) for p in ("identify", "monitor", "detect", "protect", "self_heal", "manage")],
                         ["medium", "medium", "heavy", "heavy", "heavy", "medium"])
        self.assertEqual(weigh(phase="manage", closes=True), "heavy")

    def test_the_work_of_a_thread_is_named_only_while_it_lasts(self):
        with doing("Investigator", "heavy"):
            with doing("Timeline Builder", "small"):
                self.assertEqual(working(), ("Timeline Builder", "small"))
            self.assertEqual(working(), ("Investigator", "heavy"))
        self.assertEqual(working(), ("", ""))

    def test_routing_can_be_turned_off_and_never_guesses_for_another_provider(self):
        env = {"LLM_BASE_URL": "https://api.anthropic.com", "LLM_API_KEY": "not-a-real-key", "LLM_MODELS": "claude-opus-5-5", "LLM_LOOKUP_MODELS": "",
               "LLM_MEDIUM_MODELS": "", "LLM_ROUTING": "", "VERTEX_KEY_FILE": ""}
        names = lambda role: [m.name for m in llm.models(role)]  # noqa: E731
        with unittest.mock.patch.object(llm, "load_env", lambda: None):
            with unittest.mock.patch.dict("os.environ", env):
                self.assertEqual(names("lookup"), ["claude-haiku-5-5", "claude-opus-5-5"])
                self.assertEqual(names("medium"), ["claude-sonnet-5-5", "claude-opus-5-5"])
                self.assertEqual(names("agents"), ["claude-opus-5-5"])
            with unittest.mock.patch.dict("os.environ", {**env, "LLM_ROUTING": "off"}):
                self.assertEqual((names("lookup"), names("medium")), (["claude-opus-5-5"], ["claude-opus-5-5"]))
            with unittest.mock.patch.dict("os.environ", {**env, "LLM_BASE_URL": "https://gateway.example.com/v1"}):
                self.assertEqual((names("lookup"), llm.provider()["medium"]), (["claude-opus-5-5"], []))

    def test_case_data_loses_only_what_says_nothing(self):
        self.assertEqual(compact({"a": None, "b": "", "c": [], "d": {"e": None}, "f": False, "g": 0, "h": [{"i": ""}, {"j": 1}]}), {"f": False, "g": 0, "h": [{}, {"j": 1}]})


class Case(Brain):
    def setUp(self):
        super().setUp()
        self.ask("GET", "/admin-backup/")
        self.spray()
        self.think()
        self.campaign = self.detector.campaigns()[0]["id"]

    def work(self, main: list, small: list | None = None, log=lambda _: None) -> tuple:
        env = RealEnvironment(self.campaign, self.store, self.detector, self.responder, NO_WAIT, parts={})
        company = SocCompany(self.settings.state / "created.json")
        big = scripted(main)
        little = scripted(small) if small is not None else None
        return SOC(big, company.charter, company.specs, env, lambda *_: False, log=log, lookup=little).handle(self.campaign), big, little


LOOK = ("get_asset", {"name": "portal"})
DONE = report("undetermined", "high", "Not sure.", ["E1"], "human")


def make(title: str = "Login Timeline Analyst", tools: str = "get_asset", **more) -> tuple:
    return (CREATE, {"title": title, "mission": "Find out what the Portal is and who uses it.", "tools": tools, "task": "Describe the Portal.", **more})


class Quality(Case):
    def test_a_small_models_claim_without_evidence_goes_back_and_then_to_the_main_model(self):
        ask = calls(("system_mapper", {"task": "Describe the Portal."}))
        case, big, small = self.work([ask, DONE], [calls(LOOK), sub_report("Invented.", ["E99"]), sub_report("It serves customers.", ["E1"])])
        self.assertEqual(case.reports[0]["sub_agents"][0]["summary"], "It serves customers.")
        self.assertIn("evidence_id", small.models[0].client.requests[2]["messages"][-1]["content"])

        # A small model with the main one behind it: the same conversation goes on, and no tool runs again.
        pair = scripted([calls(LOOK), *[sub_report("Invented.", ["E99"])] * (llm.MAX_CORRECTIONS + 1)])
        behind = scripted([sub_report("It serves customers.", ["E1"])])
        pair.models += behind.models
        env = RealEnvironment(self.campaign, self.store, self.detector, self.responder, NO_WAIT, parts={})
        company = SocCompany(self.settings.state / "created.json")
        case = SOC(scripted([ask, DONE]), company.charter, company.specs, env, lambda *_: False, log=lambda _: None, lookup=pair).handle(self.campaign)
        self.assertEqual(case.reports[0]["sub_agents"][0]["unsupported_findings"], [])
        self.assertEqual(len(case.evidence), 1)
        self.assertEqual(len(behind.models[0].client.requests), 1)

    def test_each_agents_requests_are_counted_under_its_name_and_weight(self):
        seen = []
        llm.listeners.append(seen.append)
        self.addCleanup(llm.listeners.remove, seen.append)
        self.work([calls(("system_mapper", {"task": "Describe the Portal."})), DONE], [calls(LOOK), sub_report("Seen.", ["E1"])])
        self.assertEqual([(r["agent"], r["weight"]) for r in seen],
                         [("Asset Analyst", "medium"), ("System Mapper", "small"), ("System Mapper", "small"), ("Asset Analyst", "medium")])


class Specialists(Case):
    def test_an_agent_creates_a_specialist_and_that_one_creates_another(self):
        child = make("Portal Owner Finder")
        case, big, small = self.work([calls(make()), DONE],
                                     [calls(child), calls(LOOK), sub_report("The company.", ["E1"]), sub_report("A customer portal.", ["E1"])])
        made = [e for e in case.audit if e["event"] == "specialist_created"]
        self.assertEqual([(m["title"], m["by"], m["depth"]) for m in made],
                         [("Login Timeline Analyst", "Asset Analyst", 1), ("Portal Owner Finder", "Login Timeline Analyst", 2)])
        work = case.reports[0]["sub_agents"]
        self.assertEqual([(w["title"], w["summary"]) for w in work], [("Login Timeline Analyst", "A customer portal."), ("Portal Owner Finder", "The company.")])
        self.assertEqual(len(small.models[0].client.requests), 4)  # specialists only read, so the small model does their work

    def test_depth_number_and_tools_are_limited_in_code(self):
        deep = [calls(make(f"Level {'ABCDE'[i]}")) for i in range(1, MAX_DEPTH + 1)]  # each asks for one more; the last is refused
        ends = [sub_report("Done.", [])] * MAX_DEPTH
        case, _, small = self.work([calls(make("Level A")), DONE], [*deep, *ends])
        self.assertEqual(sum(e["event"] == "specialist_created" for e in case.audit), MAX_DEPTH)
        last = small.models[0].client.requests[MAX_DEPTH - 1]
        self.assertNotIn(CREATE, [t["function"]["name"] for t in last["tools"]])  # the deepest is not even offered it
        self.assertIn("No deeper", next(e["reason"] for e in case.audit if e["event"] == "specialist_refused"))

        refused = [make(tools="block_indicator"), make(tools="no_such_tool"), make(tools=""), make(title="<b>x</b>"), make(mission="Short.")]
        case, _, _ = self.work([calls(*refused), DONE], [])
        self.assertEqual(sum(e["event"] == "specialist_refused" for e in case.audit), len(refused))
        self.assertFalse(any(e["event"] == "specialist_created" for e in case.audit))

    def test_one_case_has_only_so_many_specialists(self):
        env = RealEnvironment(self.campaign, self.store, self.detector, self.responder, NO_WAIT, parts={})
        company = SocCompany(self.settings.state / "created.json")
        soc = SOC(scripted([]), company.charter, company.specs, env, lambda *_: False, log=lambda _: None)
        from soc_factory.soc import Case as Working
        case = Working(alert_id=self.campaign, alert={})
        for _ in range(MAX_SPECIALISTS):
            case.record("specialist_created")
        answer, failed = soc._create(company.specs[0], case, [], make()[1])
        self.assertTrue(failed)
        self.assertIn(str(MAX_SPECIALISTS), answer)


class Ledger(Case):
    def setUp(self):
        super().setUp()
        self.ledger = Activity(self.store)
        self.economy = Economy(self.store)

    def spend(self, model: str = "claude-opus-5-5", prompt: int = 100_000, completion: int = 1000, **more) -> None:
        self.ledger.llm({"model": model, "prompt_tokens": prompt, "completion_tokens": completion, "seconds": 1, "ok": True, "weight": "heavy", "agent": "Investigator", **more})

    def test_the_ledger_shows_the_cost_and_what_cache_and_routing_saved(self):
        self.ledger.purpose.value = "case CMP-0001"
        self.spend()
        self.spend(cache_read=90_000)
        self.spend("claude-haiku-5-5", weight="small", agent="System Mapper")
        out = self.economy.ledger()
        expected = [cost("claude-opus-5-5", 100_000, 1000), cost("claude-opus-5-5", 100_000, 1000, 90_000), cost("claude-haiku-5-5", 100_000, 1000)]
        self.assertAlmostEqual(out["dollars"], sum(expected), 3)
        self.assertAlmostEqual(out["saving"]["all_main_no_cache"], 3 * expected[0], 3)
        self.assertAlmostEqual(out["saving"]["by_cache"] + out["saving"]["by_routing"], 3 * expected[0] - sum(expected), 3)
        self.assertEqual([a["name"] for a in out["agents"]], ["Investigator", "System Mapper"])
        self.assertEqual(self.economy.cases()["count"], 1)

    def test_requests_from_before_the_cache_was_noted_are_an_upper_bound(self):
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO llm_calls (time, at, model, prompt_tokens, completion_tokens, seconds, ok, purpose) VALUES ('', 1, 'claude-opus-5-5', 1000, 10, 1, 1, 'x')")
        self.spend()
        out = self.economy.ledger()
        self.assertEqual((out["upper_bound_calls"], out["saving"]["calls"], out["calls"]), (1, 1, 2))

    def test_a_model_without_a_known_price_is_never_given_one(self):
        self.spend("their-own-model")
        out = self.economy.ledger()
        self.assertEqual((out["dollars"], out["models"][0]["priced"]), (0, False))

    def test_at_the_daily_limit_no_further_request_is_sent(self):
        self.assertEqual(self.economy.limit(), DEFAULT_LIMIT)
        self.assertIsNone(self.economy.stop())
        for wrong in (-1, True, "5", float("nan"), None):
            with self.assertRaises(ValueError):
                self.economy.set_limit(wrong)
        self.economy.set_limit(.30)
        self.spend()
        self.assertIn("limit for today", self.economy.stop())
        with unittest.mock.patch.object(llm, "limits", [self.economy.stop]):
            case, big, _ = self.work([DONE])
        self.assertEqual((case.status, big.models[0].client.requests), ("needs_human", []))  # a person gets the case, and nothing was asked

    def test_an_older_database_gets_the_new_columns(self):
        with self.store.lock, self.store.db:
            self.store.db.executescript("DROP TABLE llm_calls; CREATE TABLE llm_calls (number INTEGER PRIMARY KEY, time TEXT NOT NULL, at REAL NOT NULL, model TEXT, "
                                        "prompt_tokens INTEGER, completion_tokens INTEGER, seconds REAL, ok INTEGER, purpose TEXT);")
        self.ledger = Activity(self.store)
        self.spend(cache_read=5)
        self.assertEqual(self.economy.ledger()["upper_bound_calls"], 0)

    def test_the_projection_says_what_was_measured_and_what_was_assumed(self):
        self.ledger.purpose.value = "case CMP-0001"
        self.spend()
        out = self.economy.projection(1, 50)
        every, small, alerts, ours = out["ways"]
        self.assertEqual((every["tokens"], every["dollars"], small["dollars"]), (250_000_000_000, 1_000_000, 25_000))
        self.assertAlmostEqual(ours["dollars"], 50 * cost("claude-opus-5-5", 100_000, 1000), 2)
        self.assertGreaterEqual(alerts["dollars"], ours["dollars"])
        self.assertEqual({f["basis"] for f in out["figures"]}, {"measured", "assumed"})
        self.assertEqual(next(f["basis"] for f in out["figures"] if f["name"] == "Attacks in this volume"), "assumed")
        self.assertEqual(self.economy.projection(2, 50)["ways"][3]["dollars"], ours["dollars"])  # more data, same attacks: the same bill
        json.dumps(self.economy.overview(), allow_nan=False)

    def test_nothing_known_is_shown_as_nothing(self):
        self.assertIsNone(self.economy.projection()["ways"][3]["dollars"])

    def test_every_workload_names_its_weight_and_its_safeguard(self):
        self.assertTrue(all(w[1] in routing.WEIGHTS and all(w) for w in WORKLOADS))


class SettledInCode(Case):
    def setUp(self):
        super().setUp()
        self.economy, self.clock = Economy(self.store), RecoveryClock(self.store, self.detector, self.responder)
        self.opened: list[str] = []
        self.desk = CaseDesk(self.store, self.detector, self.responder, lambda c: self.opened.append(c) or SimpleNamespace(
            id="r", active=True, status="running", kind="realcase", target=c, stop=lambda: None))
        self.desk.set_auto(True)
        self.put("high", ["reconnaissance", "credential_access"])
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM verdicts")
            for a in self.store.db.execute("SELECT id, number FROM alerts").fetchall():
                self.store.db.execute("INSERT INTO verdicts (alert, number, time, verdict, confidence, risk, reasons, updated) VALUES (?, ?, '', 'real', 90, 10, '[]', 0)", tuple(a))

    def put(self, severity: str, stages: list[str], first: float = 0) -> None:
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE campaigns SET severity = ?, stages = ?, first_time = ?", (severity, json.dumps(stages), stamp(first or time.time())))

    def recovered(self, status: str = "recovered") -> None:
        self.clock._save(self.campaign, "2026-12-17T00:00:00+00:00", "2026-12-17T00:15:00+00:00", status, None, [])

    def test_an_early_attack_that_is_contained_and_proven_opens_no_case_and_is_recorded_once(self):
        self.recovered()
        self.assertEqual((self.desk.auto(), self.desk.auto(), self.opened), ([], [], []))
        self.assertEqual(self.economy.settled()["count"], 1)
        self.assertEqual(sum(a["action"] == "settled_in_code" for a in self.actions()), 1)
        self.desk.open(self.campaign, "person")  # a person still can
        self.assertEqual(self.opened, [self.campaign])

    def test_code_gets_a_few_minutes_and_then_the_agents_are_asked(self):
        self.recovered("running")
        self.assertEqual(self.desk.auto(), [])
        self.put("high", ["reconnaissance"], time.time() - CaseDesk.SETTLE_WITHIN - 5)
        self.assertEqual(self.desk.auto(), [self.campaign])

    def test_what_is_critical_got_in_or_is_unclear_is_never_settled_in_code(self):
        self.recovered()
        for severity, stages in (("critical", ["reconnaissance"]), ("high", ["credential_access", "initial_access"]), ("high", [])):
            self.put(severity, stages)
            self.assertEqual(self.desk._settles(self.detector.campaigns()[0]), "no")
        self.put("high", ["reconnaissance"], time.time() - 3600)
        self.assertEqual(self.desk._settles(self.detector.campaigns()[0]), "yes")
        with self.store.lock, self.store.db:
            self.store.db.execute("UPDATE verdicts SET verdict = 'unsure'")
        self.assertEqual(self.desk._settles(self.detector.campaigns()[0]), "no")


if __name__ == "__main__":
    unittest.main()
