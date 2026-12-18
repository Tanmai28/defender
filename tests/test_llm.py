"""Claude through Anthropic's SDK, without calling Anthropic.

The real SDK builds every request and reads every reply. Only the network is replaced: the requests stop at a
transport inside this process, which records them and answers in the API's own streaming format.
"""

import json
import os
import unittest
import unittest.mock

import anthropic
import httpx2
from pydantic import BaseModel

from soc_factory import llm
from soc_factory.llm import LLM, AgentStopped, Claude, Model

TOOL = {"type": "function", "function": {
    "name": "asset_lookup", "description": "Look up one asset.",
    "parameters": {"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"], "additionalProperties": False}}}
THINKING = {"type": "thinking", "thinking": "", "signature": "signed-by-the-api"}


class Verdict(BaseModel):
    verdict: str


def use(ident: str, host: str) -> dict:
    return {"type": "tool_use", "id": ident, "name": "asset_lookup", "input": {"host": host}}


def stream(blocks: list[dict], stop: str, model: str = "claude-opus-5-5", details: dict | None = None) -> str:
    """One reply as the API streams it."""
    events = [{"type": "message_start", "message": {
        "id": "msg_test", "type": "message", "role": "assistant", "model": model, "content": [],
        "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 100, "output_tokens": 1}}}]
    for i, block in enumerate(blocks):
        if block["type"] == "thinking":
            start, delta = {**block, "signature": ""}, {"type": "signature_delta", "signature": block["signature"]}
        elif block["type"] == "tool_use":
            start, delta = {**block, "input": {}}, {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            start, delta = {**block, "text": ""}, {"type": "text_delta", "text": block["text"]}
        events += [{"type": "content_block_start", "index": i, "content_block": start},
                   {"type": "content_block_delta", "index": i, "delta": delta},
                   {"type": "content_block_stop", "index": i}]
    events += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None, "stop_details": details},
                "usage": {"output_tokens": 40}},
               {"type": "message_stop"}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)


class Wire:
    """Stands where the network would be."""

    def __init__(self, *replies: str):
        self.replies, self.bodies, self.headers = list(replies), [], []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.bodies.append(json.loads(request.content))
        self.headers.append(request.headers)
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, text=self.replies.pop(0))


def claude(wire: Wire, name: str = "claude-opus-5-5") -> LLM:
    client = Claude("not-a-real-key", retries=0)
    client.api = anthropic.Anthropic(api_key="not-a-real-key", base_url="https://api.anthropic.com", max_retries=0,
                                     http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(wire)))
    return LLM([Model(name, client)], log=lambda _: None)


class ClaudeThroughItsOwnSdk(unittest.TestCase):
    def ask(self, model: LLM, **more):
        return model.ask(system="You judge alerts.", prompt="Judge ALR-1.", output=Verdict, effort="low", **more)

    def test_a_tool_loop_sends_claudes_turn_back_unchanged_and_all_results_in_one_message(self):
        wire = Wire(stream([THINKING, use("toolu_1", "portal"), use("toolu_2", "records")], "tool_use"),
                    stream([{"type": "text", "text": '{"verdict": "real"}'}], "end_turn"))
        seen, ran = [], []
        llm.listeners.append(seen.append)
        self.addCleanup(llm.listeners.remove, seen.append)

        def run_tool(name, args):
            ran.append((name, args))
            return ("unknown host", True) if args["host"] == "records" else ("critical", False)

        answer = self.ask(claude(wire), tools=[TOOL], run_tool=run_tool)

        self.assertEqual(answer.verdict, "real")
        self.assertEqual(ran, [("asset_lookup", {"host": "portal"}), ("asset_lookup", {"host": "records"})])
        first, second = wire.bodies
        self.assertTrue(first["system"].startswith("You judge alerts."))
        self.assertIn('"verdict"', first["system"])  # the reply format is asked for in the prompt
        self.assertEqual(first["messages"], [{"role": "user", "content": "Judge ALR-1."}])
        self.assertEqual(first["tools"], [{"name": "asset_lookup", "description": "Look up one asset.", "input_schema": TOOL["function"]["parameters"]}])
        self.assertEqual(first["output_config"], {"effort": "low"})
        self.assertEqual(first["fallbacks"], "default")
        self.assertIn(llm.FALLBACK_BETA, wire.headers[0]["anthropic-beta"])
        self.assertNotIn("thinking", first)  # thinking is always on; the effort sets its depth
        # The second request: the same start, then Claude's own turn as it was, then both results together.
        self.assertEqual((second["system"], second["tools"], second["messages"][0]), (first["system"], first["tools"], first["messages"][0]))
        turn = second["messages"][1]
        self.assertEqual(turn["role"], "assistant")
        self.assertEqual([b["type"] for b in turn["content"]], ["thinking", "tool_use", "tool_use"])
        self.assertEqual(turn["content"][0]["signature"], "signed-by-the-api")
        self.assertEqual(turn["content"][1]["input"], {"host": "portal"})
        self.assertEqual(second["messages"][2], {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": "critical"},
            {"type": "tool_result", "tool_use_id": "toolu_2", "content": "ERROR: unknown host", "is_error": True}]})
        self.assertEqual(len(second["messages"]), 3)
        self.assertEqual([(r["model"], r["ok"], r["prompt_tokens"], r["completion_tokens"]) for r in seen],
                         [("claude-opus-5-5", True, 100, 40)] * 2)

    def test_a_rejected_reply_is_corrected_with_the_thinking_still_in_place(self):
        wire = Wire(stream([THINKING, {"type": "text", "text": "It is real."}], "end_turn"),
                    stream([{"type": "text", "text": '{"verdict": "real"}'}], "end_turn"))
        self.assertEqual(self.ask(claude(wire)).verdict, "real")
        again = wire.bodies[1]["messages"]
        self.assertEqual([m["role"] for m in again], ["user", "assistant", "user"])
        self.assertEqual([b["type"] for b in again[1]["content"]], ["thinking", "text"])
        self.assertIn("rejected", again[2]["content"])
        self.assertNotIn("tools", wire.bodies[0])

    def test_a_request_the_safety_check_declines_goes_to_a_person_with_the_reason(self):
        wire = Wire(stream([], "refusal", details={"type": "refusal", "category": "cyber", "explanation": None}))
        with self.assertRaises(AgentStopped) as stopped:
            self.ask(claude(wire))
        self.assertIn("refusal (cyber)", str(stopped.exception))

    def test_a_reply_cut_off_at_the_limit_is_not_taken_as_an_answer(self):
        wire = Wire(stream([{"type": "text", "text": '{"verdict": "re'}], "max_tokens"))
        with self.assertRaises(AgentStopped) as stopped:
            self.ask(claude(wire))
        self.assertIn("length", str(stopped.exception))

    def test_a_model_without_anthropics_fallback_is_not_asked_for_one(self):
        wire = Wire(stream([{"type": "text", "text": '{"verdict": "real"}'}], "end_turn", model="claude-haiku-5-5"))
        self.assertEqual(self.ask(claude(wire, "claude-haiku-5-5")).verdict, "real")
        self.assertNotIn("fallbacks", wire.bodies[0])
        self.assertNotIn(llm.FALLBACK_BETA, wire.headers[0].get("anthropic-beta", ""))


# Settings an earlier test may have read from the real .env: blank, so that only what a test sets counts.
QUIET = {"VERTEX_KEY_FILE": "", "LLM_LOOKUP_MODELS": "", "LLM_MEDIUM_MODELS": "", "LLM_ROUTING": ""}


class WhichProvider(unittest.TestCase):
    def models(self, base: str) -> list[Model]:
        env = {**QUIET, "LLM_BASE_URL": base, "LLM_API_KEY": "not-a-real-key", "LLM_MODELS": "one,two", "LLM_REVIEWER_MODELS": "three"}
        with unittest.mock.patch.dict("os.environ", env), unittest.mock.patch.object(llm, "load_env", lambda: None):
            os.environ.pop("LLM_MAX_TOKENS", None)  # the settings of this test only, whatever .env holds
            return [*llm.models(), *llm.models("reviewer")]

    def test_anthropics_address_means_claude_through_anthropics_sdk(self):
        found = self.models("https://api.anthropic.com")
        self.assertEqual([m.name for m in found], ["one", "two", "three"])
        self.assertTrue(all(isinstance(m.client, Claude) for m in found))
        self.assertEqual([m.client.api.max_retries for m in found], [0, 3, 3])  # only the last of a role tries again
        self.assertEqual({m.max_tokens for m in found}, {32000})

    def test_lookups_use_their_own_model_first_and_the_agents_models_stand_behind_it(self):
        env = {**QUIET, "LLM_BASE_URL": "https://api.anthropic.com", "LLM_API_KEY": "not-a-real-key", "LLM_MODELS": "one,two"}
        with unittest.mock.patch.object(llm, "load_env", lambda: None):
            with unittest.mock.patch.dict("os.environ", env):
                self.assertEqual([m.name for m in llm.models("lookup")], ["claude-haiku-5-5", "one", "two"])  # not set: the default for small work
                self.assertEqual(llm.provider()["lookup"], ["claude-haiku-5-5"])
            with unittest.mock.patch.dict("os.environ", {**env, "LLM_LOOKUP_MODELS": "small"}):
                self.assertEqual([m.name for m in llm.models("lookup")], ["small", "one", "two"])

    def test_any_other_address_is_an_openai_compatible_provider(self):
        found = self.models("https://gateway.example.com/v1")
        self.assertTrue(all(type(m.client).__module__.startswith("openai") for m in found))


class ModelsInUse(unittest.TestCase):
    def test_every_role_lists_its_models_in_order_and_never_a_key_or_a_path(self):
        env = {"LLM_BASE_URL": "https://gateway.example/v1", "LLM_API_KEY": "sk-test-not-a-real-key", "VERTEX_KEY_FILE": "",
               "LLM_MODELS": "big-one, backup-one", "LLM_REVIEWER_MODELS": "judge", "LLM_LOOKUP_MODELS": "tiny", "LLM_MEDIUM_MODELS": "",
               "LLM_ROUTING": ""}
        with unittest.mock.patch.dict(os.environ, env), unittest.mock.patch.object(llm, "load_env"):
            out = llm.in_use()
        roles = {r["role"]: [m["name"] for m in r["models"]] for r in out["roles"]}
        self.assertEqual(["big-one", "backup-one"], roles["Main agents"])
        self.assertEqual(["judge"], roles["Reviewer"])
        self.assertEqual(["tiny", "big-one", "backup-one"], roles["Lookups"])  # the main models stand behind a small one
        self.assertEqual(["big-one", "backup-one"], roles["Orchestrator"])
        self.assertEqual(("gateway.example", "an API key"), (out["host"], out["sign_in"]))
        self.assertNotIn("sk-test", json.dumps(out))


if __name__ == "__main__":
    unittest.main()
