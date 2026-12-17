"""Vertex AI without calling Google: the sign-in is made with a key created here, and the network is replaced."""

import base64
import hashlib
import json
import os
import random
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace as Obj

from pydantic import BaseModel

from soc_factory import llm, vertex
from soc_factory.llm import LLM, Claude, Model, VertexClaude
from soc_factory.scripted import ScriptedClient, answer
from tests.test_llm import THINKING, TOOL, Wire, claude, stream, use


def prime(bits: int, rng: random.Random) -> int:
    while True:
        n = rng.getrandbits(bits) | 1 | 3 << (bits - 2)
        if all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11, 13)) and (n - 1) % 65537:
            return n


def der(tag: int, content: bytes) -> bytes:
    size = len(content)
    head = bytes([size]) if size < 128 else bytes([0x80 | (len(raw := size.to_bytes((size.bit_length() + 7) // 8, "big")))]) + raw
    return bytes([tag]) + head + content


def number(n: int) -> bytes:
    return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def key() -> tuple[str, int, int]:
    """A throwaway RSA key in the form Google's key files have."""
    rng = random.Random(7)
    p, q = prime(512, rng), prime(512, rng)
    n, e, d = p * q, 65537, pow(65537, -1, (p - 1) * (q - 1))
    inner = der(0x30, b"".join(map(number, (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)))))
    whole = der(0x30, number(0) + der(0x30, bytes.fromhex("06092a864886f70d0101010500")) + der(4, inner))
    return "-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(whole).decode() + "\n-----END PRIVATE KEY-----\n", n, e


PEM, N, E = key()


class Verdict(BaseModel):
    verdict: str


class Vertex(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.file = Path(self.folder.name) / "key.json"
        self.file.write_text(json.dumps({"project_id": "a-project", "client_email": "soc@example.com", "private_key": PEM, "private_key_id": "k1",
                                         "token_uri": "https://evil.example/token"}), encoding="utf-8")
        env = {"VERTEX_KEY_FILE": str(self.file), "LLM_BASE_URL": "", "LLM_API_KEY": "", "LLM_REVIEWER_MODELS": "", "LLM_LOOKUP_MODELS": "",
               "LLM_MODELS": "claude-sonnet-4-6,publishers/zai-org/models/glm-5.2-maas,gemini-3.5-flash-lite,openai/gpt-oss-120b-maas"}
        for p in (unittest.mock.patch.dict("os.environ", env), unittest.mock.patch.object(llm, "load_env", lambda: None)):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("LLM_MAX_TOKENS", None)

    def test_the_sign_in_is_signed_with_the_key_and_the_token_is_kept_until_it_nearly_ends(self):
        sent = []
        with unittest.mock.patch.object(vertex.VertexSignIn, "_send", staticmethod(lambda form: sent.append(form) or {"access_token": f"t{len(sent)}", "expires_in": 3600})):
            sign_in = vertex.VertexSignIn(str(self.file))
            self.assertEqual([sign_in(), sign_in()], ["t1", "t1"])
            sign_in._until -= 3400
            self.assertEqual(sign_in(), "t2")
        text, _, signature = sent[0]["assertion"].rpartition(".")
        raw = base64.urlsafe_b64decode(signature + "==")
        self.assertTrue(pow(int.from_bytes(raw, "big"), E, N).to_bytes(128, "big").endswith(hashlib.sha256(text.encode()).digest()))
        claims = json.loads(base64.urlsafe_b64decode(text.split(".")[1] + "=="))
        self.assertEqual(claims["aud"], vertex.TOKEN_URL)  # Google's, whatever address the file names
        self.assertNotIn("PRIVATE", json.dumps(sent))

    def test_each_model_goes_to_the_region_and_the_interface_that_serve_it(self):
        found = {m.name: m for m in llm.models()}
        self.assertEqual(list(found), ["claude-sonnet-4-6", "zai-org/glm-5.2-maas", "google/gemini-3.5-flash-lite", "openai/gpt-oss-120b-maas"])
        self.assertIsInstance(found["claude-sonnet-4-6"].client, VertexClaude)
        self.assertEqual(str(found["claude-sonnet-4-6"].client.api.base_url).rstrip("/"), "https://us-east5-aiplatform.googleapis.com/v1")
        self.assertIn("//aiplatform.googleapis.com/v1/projects/a-project/locations/global/", str(found["zai-org/glm-5.2-maas"].client.base_url))
        self.assertIn("//us-central1-aiplatform.googleapis.com/", str(found["openai/gpt-oss-120b-maas"].client.base_url))
        self.assertEqual(llm.provider()["host"], "aiplatform.googleapis.com")
        self.assertEqual(len(llm.key_mark()), 12)

    def test_a_bad_key_file_is_refused_without_repeating_what_is_in_it(self):
        for text in ("secret-text", json.dumps({"project_id": "p", "client_email": "e", "private_key": "secret-text", "private_key_id": "k"})):
            self.file.write_text(text, encoding="utf-8")
            llm._vertex.clear()
            with self.assertRaises(SystemExit) as refused:
                llm.models()
            self.assertNotIn("secret-text", str(refused.exception))
            self.assertEqual(llm.key_mark(), "")


class TakingOver(unittest.TestCase):
    """Claude and the others may stand in one list, so each must be able to carry on the other's conversation."""

    def ask(self, model: LLM) -> str:
        return model.ask(system="You judge alerts.", prompt="Judge ALR-1.", output=Verdict, tools=[TOOL], run_tool=lambda *_: ("critical", False)).verdict

    @staticmethod
    def call(ident: str) -> Obj:
        return Obj(choices=[Obj(finish_reason="tool_calls", message=Obj(content=None, tool_calls=[
            Obj(id=ident, function=Obj(name="asset_lookup", arguments='{"host": "portal"}'), model_extra={"extra_content": {"google": {"thought_signature": "s"}}})]))])

    def test_a_signature_on_a_tool_call_goes_back_to_the_model_that_gave_it(self):
        client = ScriptedClient([self.call("c1"), answer({"verdict": "real"})])
        self.assertEqual(self.ask(LLM([Model("gemini", client)])), "real")
        self.assertEqual(client.requests[1]["messages"][2]["tool_calls"][0]["extra_content"], {"google": {"thought_signature": "s"}})

    def test_another_model_carries_on_after_claude(self):
        wire = Wire(stream([THINKING, use("toolu_1", "portal")], "tool_use"))  # and then nothing: Claude fails
        second = ScriptedClient([answer({"verdict": "real"})])
        team = LLM([*claude(wire).models, Model("glm", second)], log=lambda _: None)
        self.assertEqual(self.ask(team), "real")
        turn = second.requests[0]["messages"][2]
        self.assertNotIn("blocks", turn)
        self.assertEqual((turn["tool_calls"][0]["id"], second.requests[0]["messages"][3]["content"]), ("toolu_1", "critical"))
        json.dumps(second.requests[0]["messages"])  # plain data that any provider takes

    def test_claude_carries_on_after_another_model(self):
        wire = Wire(stream([{"type": "text", "text": '{"verdict": "real"}'}], "end_turn"))
        team = LLM([Model("gemini", ScriptedClient([self.call("call:1.a")])), *claude(wire).models], log=lambda _: None)
        self.assertEqual(self.ask(team), "real")
        messages = wire.bodies[0]["messages"]
        self.assertEqual(messages[1]["content"], [{"type": "tool_use", "id": "call_1_a", "name": "asset_lookup", "input": {"host": "portal"}}])
        self.assertEqual(messages[2]["content"][0]["tool_use_id"], "call_1_a")
        self.assertIsInstance(team.models[1].client, Claude)


if __name__ == "__main__":
    unittest.main()
