"""The only module that calls an AI model.

Two kinds of provider work. Claude, through Anthropic's own SDK, when LLM_BASE_URL is https://api.anthropic.com
(the class `Claude` below). And any OpenAI-compatible provider: the company's enterprise gateway, NVIDIA, Groq, xAI,
OpenAI or Azure. The provider, key and models come from `.env` (LLM_BASE_URL, LLM_API_KEY, LLM_MODELS,
LLM_REVIEWER_MODELS), and environment variables with the same names win over that file. Without them, the older
Azure setup (models.yaml, Api_key.txt) is used. If a model fails or is too busy, the next carries on from the same point in the conversation,
so tools that have already run are not run again.

Every request waits its turn under LLM_MAX_PER_MINUTE, so a free tier is never flooded, and every request is
reported to `listeners` (model, tokens, seconds, outcome), which the SOC stores to show cost and enforce budgets.

Not every model enforces a reply format through the API, so the format is requested in the
prompt and checked here, for every model, instead of relying on the API to enforce it.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace as Obj
from typing import Any, Callable, TypeVar
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
KEY_FILE = ROOT / "Api_key.txt"  # never commit, print or log it
GATEWAY_KEY_FILE = ROOT / "local" / "genailab_key.txt"  # the enterprise gateway's key; only the user writes it. Never print or log it
MODELS_FILE = ROOT / "models.yaml"
ENV_FILE = ROOT / ".env"  # the provider's address, key and models; never commit, print or log it
PORTABLE_CLI = ROOT / "Azure-CLI-Portable-Setup" / "azure-cli.bat"
TIMEOUT = 120  # seconds for one reply; LLM_TIMEOUT in .env changes it
MAX_TURNS = 20
MAX_CORRECTIONS = 2  # per model, when a reply does not match the required format
ANTHROPIC_HOST = "api.anthropic.com"  # LLM_BASE_URL with this host means Claude, through Anthropic's SDK
CLAUDE_MAX_TOKENS = "32000"  # Claude's thinking counts against the limit as well as its reply; LLM_MAX_TOKENS changes it
# Claude models whose safety checks can decline a request, and for which Anthropic can run the request on another of its models.
FALLS_BACK = ("claude-opus-5", "claude-sonnet-5-5", "claude-fable-5", "claude-mythos-5")
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FINISH = {"end_turn": "stop", "stop_sequence": "stop", "tool_use": "tool_calls", "max_tokens": "length"}

T = TypeVar("T", bound=BaseModel)
# Takes a tool name and arguments; returns (content, is_error).
ToolRunner = Callable[[str, Any], tuple[str, bool]]

FORMAT_RULES = """

When your work is finished, reply with one JSON object and nothing else: no introduction, \
no code fence. It must match this JSON schema:
{schema}"""


class AgentStopped(Exception):
    """No model finished the task. Callers must fail to a human."""


@dataclass(frozen=True)
class Model:
    name: str  # the Azure deployment name
    client: Any
    takes_effort: bool = False  # whether it accepts reasoning_effort
    title: str = ""  # for people
    max_tokens: int = 12000  # counts against the deployment's limit per minute, so not higher than needed


class SignIn:
    """Short-lived access from the person's Azure CLI sign-in. Kept in memory only."""

    def __init__(self) -> None:
        self._lock, self._token, self._until, self._failed = threading.Lock(), "", 0.0, 0.0

    def __call__(self) -> str:
        with self._lock:
            if time.time() < self._until - 300:
                return self._token
            if time.time() < self._failed + 30:  # don't make every call wait for the same failure
                raise AgentStopped("not signed in to Azure. Run SETUP-AZURE.bat")
            cli = shutil.which("az") or str(PORTABLE_CLI)
            try:
                done = subprocess.run([cli, "account", "get-access-token", "--scope", "https://cognitiveservices.azure.com/.default",
                                       "--output", "json"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=90, check=True)
                reply = json.loads(done.stdout)
                self._token, self._until = reply["accessToken"], float(reply["expires_on"])
            except (OSError, subprocess.SubprocessError, ValueError, KeyError):  # the output may hold a token, so never repeat it
                self._failed = time.time()
                raise AgentStopped("not signed in to Azure. Run SETUP-AZURE.bat") from None
            return self._token


sign_in = SignIn()


def _timeout() -> float:
    try:
        return max(5.0, float(os.environ.get("LLM_TIMEOUT", TIMEOUT)))
    except ValueError:
        return float(TIMEOUT)


def _client(endpoint: str, key: Any, retries: int = 2, gateway: bool = False) -> Any:
    try:
        from openai import OpenAI  # deferred so the offline commands and tests need no SDK
    except ModuleNotFoundError as e:
        raise SystemExit(f"Missing package '{e.name}'. Run: pip install -r requirements.txt") from e
    url = urlsplit(endpoint.strip())
    if url.scheme != "https" or not url.netloc:
        raise SystemExit("A model endpoint must start with https://")
    # Certificates are always checked: the gateway's is trusted by Windows, so there is no reason to turn checking off.
    if gateway:  # an OpenAI-style gateway serves the API at its own address
        return OpenAI(base_url=f"https://{url.netloc}{url.path.rstrip('/')}", api_key=key, max_retries=retries, timeout=_timeout())
    # Azure shows several URLs for one resource; only the host matters here.
    return OpenAI(base_url=f"https://{url.netloc}/openai/v1/", api_key=key, max_retries=retries, timeout=_timeout())


def _conversation(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The conversation as Anthropic's Messages API takes it. Earlier turns always come out the same, which Claude requires."""
    out: list[dict[str, Any]] = []
    for m in messages:
        if m["role"] == "tool":
            result = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
            if m["content"].startswith("ERROR: "):
                result["is_error"] = True
            if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                out[-1]["content"].append(result)  # every result of one turn goes back in one message
            else:
                out.append({"role": "user", "content": [result]})
        elif m["role"] == "assistant" and m.get("blocks"):
            said = any(getattr(b, "type", "") in ("text", "tool_use") for b in m["blocks"])
            out.append({"role": "assistant", "content": m["blocks"] if said else [*m["blocks"], {"type": "text", "text": m["content"]}]})
        else:
            out.append({"role": m["role"], "content": m["content"]})
    return out


class Claude:
    """Claude, through Anthropic's own SDK and Messages API.

    The rest of this module keeps a conversation in one shape (system, user, assistant with tool calls, tool results).
    This class sends it in Anthropic's shape and returns the reply in the shape `LLM` reads. Claude's own content
    blocks, which include its thinking, travel with each assistant turn and go back unchanged, as the API requires.
    """

    def __init__(self, key: str, retries: int) -> None:
        try:
            import anthropic  # deferred so the offline commands and tests need no SDK
        except ModuleNotFoundError as e:
            raise SystemExit(f"Missing package '{e.name}'. Run: pip install -r requirements.txt") from e
        self.api = anthropic.Anthropic(api_key=key, base_url=f"https://{ANTHROPIC_HOST}", max_retries=retries, timeout=_timeout())
        self.chat = Obj(completions=Obj(create=self.create))

    def create(self, *, model: str, messages: list[dict[str, Any]], max_tokens: int,
               tools: list[dict[str, Any]] | None = None, effort: str = "medium") -> Any:
        request: dict[str, Any] = {"model": model, "max_tokens": max_tokens, "system": messages[0]["content"],
                                   "messages": _conversation(messages[1:]), "output_config": {"effort": effort}}
        if tools:
            request["tools"] = [{"name": t["function"]["name"], "description": t["function"]["description"],
                                 "input_schema": t["function"]["parameters"]} for t in tools]
            request["cache_control"] = {"type": "ephemeral"}  # a tool loop sends the same start again each turn: read it from cache
        if model.startswith(FALLS_BACK):  # a safety check that declines by mistake must not stop the SOC's work
            request.update(betas=[FALLBACK_BETA], fallbacks="default")
        with self.api.beta.messages.stream(**request) as stream:  # streamed, so a long reply never meets the timeout
            reply = stream.get_final_message()
        finish = FINISH.get(reply.stop_reason, reply.stop_reason or "unknown")
        if finish == "refusal" and (category := getattr(getattr(reply, "stop_details", None), "category", None)):
            finish = f"refusal ({category})"
        calls = [Obj(id=b.id, function=Obj(name=b.name, arguments=json.dumps(b.input))) for b in reply.content if b.type == "tool_use"]
        used = reply.usage
        sent = used.input_tokens + (used.cache_read_input_tokens or 0) + (used.cache_creation_input_tokens or 0)
        return Obj(served=reply.model, usage=Obj(prompt_tokens=sent, completion_tokens=used.output_tokens),
                   choices=[Obj(finish_reason=finish, message=Obj(
                       content="".join(b.text for b in reply.content if b.type == "text"),
                       tool_calls=calls or None, blocks=list(reply.content)))])


def gateway_key() -> str:
    """The enterprise gateway's key, from GENAILAB_API_KEY or local/genailab_key.txt. Empty if neither has one."""
    if key := os.environ.get("GENAILAB_API_KEY", "").strip():
        return key
    if not GATEWAY_KEY_FILE.exists():
        return ""
    text = GATEWAY_KEY_FILE.read_text(encoding="utf-8-sig")
    found = re.search(r"\bsk-[A-Za-z0-9_\-]+", text)  # the gateway's keys start with sk-
    return found.group(0) if found else ""


def read_key_file(path: Path) -> dict[str, str]:
    """The endpoint and key from a text file with lines such as 'api key:' and then the key."""
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8-sig")
    found = {
        "AZURE_OPENAI_ENDPOINT": re.search(r"openai endpoint\s*[:=]\s*(https://\S+)", text, re.I)
        or re.search(r"(https://\S+)", text),
        "AZURE_OPENAI_API_KEY": re.search(r"api[ _]key\s*[:=]\s*(\S+)", text, re.I),
    }
    return {name: match.group(1) for name, match in found.items() if match}


def load_env(file: Path = ENV_FILE) -> None:
    """Put the settings from `.env` into the environment, without replacing a variable that is already set."""
    if not file.exists():
        return
    for line in file.read_text(encoding="utf-8-sig").splitlines():
        name, sep, value = line.strip().partition("=")
        if sep and not name.startswith("#") and re.fullmatch(r"[A-Z][A-Z0-9_]*", name) and value.strip():
            os.environ.setdefault(name, value.strip())


def _names(variable: str) -> list[str]:
    return [n.strip() for n in os.environ.get(variable, "").split(",") if n.strip()]


def provider() -> dict[str, Any]:
    """What is set up, for people: the provider's host and the models of each role. Never the key."""
    load_env()
    base = os.environ.get("LLM_BASE_URL", "")
    if base and os.environ.get("LLM_API_KEY"):
        return {"host": urlsplit(base).netloc, "agents": _names("LLM_MODELS"), "reviewer": _names("LLM_REVIEWER_MODELS") or _names("LLM_MODELS")}
    return {"host": "", "agents": [], "reviewer": []}


def key_mark() -> str:
    """A short fingerprint of the key in use, so that its age can be followed. Never the key: it cannot be worked back from this."""
    load_env()
    key = os.environ.get("LLM_API_KEY", "")
    return hashlib.sha256(f"defender-soc key age {key}".encode()).hexdigest()[:12] if key else ""


def models(role: str = "agents") -> list[Model]:
    """The models for a role, best first: "agents" or "reviewer".

    From LLM_BASE_URL, LLM_API_KEY and LLM_MODELS (LLM_REVIEWER_MODELS for the Reviewer) in `.env` or the environment.
    Without those, from the older Azure setup. Raises SystemExit when nothing is set up.
    """
    load_env()
    base, key = os.environ.get("LLM_BASE_URL", ""), os.environ.get("LLM_API_KEY", "")
    if base and key:
        names = (_names("LLM_REVIEWER_MODELS") if role == "reviewer" else []) or _names("LLM_MODELS")
        if not names:
            raise SystemExit("LLM_MODELS is empty in .env. List the models to use, separated by commas.")
        claude = urlsplit(base.strip()).hostname == ANTHROPIC_HOST
        # A busy or stuck model hands over at once. The last one has nobody to hand over to, so it tries again.
        client = Claude(key, retries=0) if claude else _client(base, key, gateway=True, retries=0)
        last = Claude(key, retries=3) if claude else _client(base, key, gateway=True, retries=3)
        return [Model(n, last if i == len(names) - 1 else client, title=n.split("/")[-1],
                      max_tokens=int(os.environ.get("LLM_MAX_TOKENS", CLAUDE_MAX_TOKENS if claude else "8000")))
                for i, n in enumerate(names)]
    return azure_models(role)


def azure_models(role: str = "agents") -> list[Model]:
    """The older Azure setup: models.yaml, or one endpoint and key from Api_key.txt or the environment."""
    if MODELS_FILE.exists() and not os.environ.get("AZURE_OPENAI_ENDPOINT"):
        return _models_from_file(role)
    env = {**read_key_file(KEY_FILE), **{k: v for k, v in os.environ.items() if v}}
    missing = [n for n in ("AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_API_KEY") if not env.get(n)]
    if missing:
        raise SystemExit("No AI model is set up: put LLM_BASE_URL, LLM_API_KEY and LLM_MODELS in .env. The README explains how.")
    endpoint, key = env["AZURE_OPENAI_ENDPOINT"], env["AZURE_OPENAI_API_KEY"]
    return [
        Model(env.get("AZURE_PRIMARY_DEPLOYMENT") or "Kimi-K2.5", _client(endpoint, key)),
        Model(env.get("AZURE_BACKUP_DEPLOYMENT") or "gpt-oss-120b",
              _client(env.get("AZURE_BACKUP_ENDPOINT") or endpoint, env.get("AZURE_BACKUP_API_KEY") or key),
              takes_effort=True),
    ]


class Pace:
    """At most `per_minute` requests in any minute, across every agent in this process."""

    def __init__(self) -> None:
        self._lock, self._sent = threading.Lock(), deque()

    def wait(self) -> None:
        load_env()
        try:
            limit = max(1, int(os.environ.get("LLM_MAX_PER_MINUTE", "30")))
        except ValueError:
            limit = 30
        while True:
            with self._lock:
                now = time.monotonic()
                while self._sent and now - self._sent[0] >= 60:
                    self._sent.popleft()
                if len(self._sent) < limit:
                    self._sent.append(now)
                    return
                pause = 60 - (now - self._sent[0]) + 0.05
            time.sleep(pause)


pace = Pace()
# Called after every request with {"model", "prompt_tokens", "completion_tokens", "seconds", "ok"}. A failing listener never stops an agent.
listeners: list[Callable[[dict[str, Any]], None]] = []


def _report(record: dict[str, Any]) -> None:
    for listener in list(listeners):
        try:
            listener(record)
        except Exception:
            pass


def _models_from_file(role: str) -> list[Model]:
    config = yaml.safe_load(MODELS_FILE.read_text(encoding="utf-8"))
    keys = {"key": os.environ.get("AZURE_OPENAI_API_KEY") or read_key_file(KEY_FILE).get("AZURE_OPENAI_API_KEY"),
            "gateway": gateway_key(), "sign-in": sign_in}
    wanted = [(m, config["accounts"][m["account"]]) for m in config["roles"][role]]
    usable = [(m, a) for m, a in wanted if keys.get(a["access"])]
    if not usable:
        raise SystemExit(f"No model in {MODELS_FILE.name} can be used: put the gateway's key in {GATEWAY_KEY_FILE.relative_to(ROOT)}, "
                         "or sign in to Azure. The README explains how.")
    return [Model(m["deployment"], _client(a["endpoint"], keys[a["access"]], gateway=a["access"] == "gateway",
                                           retries=5 if i == len(usable) - 1 else 1),  # a busy model hands over quickly; the last one waits
                  takes_effort=m.get("effort", False), title=m["title"], max_tokens=int(m.get("max_tokens", 12000)))
            for i, (m, a) in enumerate(usable)]


def _own(message: Any) -> dict[str, Any]:
    """What a model must get back unchanged with its own turn."""
    own = {}
    if reasoning := getattr(message, "reasoning_content", None):
        own["reasoning_content"] = reasoning  # Kimi expects its reasoning back between tool calls
    if blocks := getattr(message, "blocks", None):
        own["blocks"] = blocks  # Claude's content blocks, thinking included
    return own


def _json_object(text: str) -> str:
    """The JSON object in a reply, ignoring any code fence or words around it."""
    start, end = text.find("{"), text.rfind("}")
    return text[start:end + 1] if 0 <= start < end else text


class LLM:
    def __init__(self, models: list[Model], log: Callable[[str], None] = print):
        self.models, self.log = models, log
        self.last_model = ""
        self.calls = self.tokens = 0  # requests made and tokens used by this LLM, for budgets

    def ask(self, *, system: str, prompt: str, output: type[T], effort: str = "medium",
            tools: list[dict[str, Any]] | None = None, run_tool: ToolRunner | None = None,
            schema: dict[str, Any] | None = None,
            problem: Callable[[T], str | None] = lambda _: None) -> T:
        """Run one agent to completion and return its checked answer.

        `problem` can reject an answer that fits the schema, by returning what is wrong.
        """
        rules = FORMAT_RULES.format(schema=json.dumps(schema or output.model_json_schema()))
        messages: list[dict[str, Any]] = [{"role": "system", "content": system + rules},
                                          {"role": "user", "content": prompt}]
        waiting = list(self.models)
        model, corrections = waiting.pop(0), 0

        for _ in range(MAX_TURNS):
            try:
                message = self._call(model, messages, effort, tools)
                calls = message.tool_calls or []
                if not calls:
                    self.last_model = model.title or model.name
                    try:
                        answer = output.model_validate_json(_json_object(message.content or ""))
                        wrong = problem(answer)
                    except ValueError as e:
                        wrong = str(e)
                    if not wrong:
                        return answer
                    if corrections == MAX_CORRECTIONS:
                        raise AgentStopped("its replies did not match the required format")
            except Exception as e:  # any failure of this model, so let the next one try
                reason = f"{type(e).__name__}: {str(e)[:300]}"
                if not waiting:
                    raise AgentStopped(f"{model.name} failed. {reason}") from e
                self.log(f"  {model.title or model.name} failed, switching to {waiting[0].title or waiting[0].name}. {reason}")
                model, corrections = waiting.pop(0), 0
                for m in messages:
                    m.pop("reasoning_content", None)  # only the model that wrote it can use it
                continue

            if not calls:
                corrections += 1
                messages += [{"role": "assistant", "content": message.content or "(empty reply)", **_own(message)},
                             {"role": "user", "content": f"That reply was rejected: {wrong}\nSend only the "
                                                         "corrected JSON object."}]
                continue
            messages += self._run_calls(message, calls, run_tool)
        raise AgentStopped(f"no answer after {MAX_TURNS} turns")

    def _call(self, model: Model, messages: list[dict[str, Any]], effort: str,
              tools: list[dict[str, Any]] | None) -> Any:
        request: dict[str, Any] = {"model": model.name, "messages": messages, "max_tokens": model.max_tokens}
        if tools:
            request["tools"] = tools
        if isinstance(model.client, Claude):
            request["effort"] = effort
        elif model.takes_effort:
            request["reasoning_effort"] = effort
        if isinstance(model.client, Claude) or type(model.client).__module__.startswith("openai"):  # a real provider; scripted test clients are not paced
            pace.wait()
        started, record = time.monotonic(), {"model": model.title or model.name, "prompt_tokens": 0, "completion_tokens": 0, "ok": False}
        try:
            reply = model.client.chat.completions.create(**request)
            if served := getattr(reply, "served", ""):
                record["model"] = served  # Anthropic may have had another of its models answer
            usage = getattr(reply, "usage", None)
            record.update(prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0, completion_tokens=getattr(usage, "completion_tokens", 0) or 0)
            choice = reply.choices[0]
            if choice.finish_reason not in ("stop", "tool_calls"):  # cut off, or declined by a safety check
                raise AgentStopped(f"stopped early: {choice.finish_reason}")
            record["ok"] = True
            return choice.message
        finally:
            record["seconds"] = round(time.monotonic() - started, 2)
            self.calls += 1
            self.tokens += record["prompt_tokens"] + record["completion_tokens"]
            _report(record)

    @staticmethod
    def _run_calls(message: Any, calls: list[Any], run_tool: ToolRunner | None) -> list[dict[str, Any]]:
        sent: dict[str, Any] = {"role": "assistant", "content": message.content or "", "tool_calls": [], **_own(message)}
        results = []
        for call in calls:
            name, raw = call.function.name, call.function.arguments
            try:
                args = json.loads(raw)
            except ValueError:
                raw, content = "{}", "ERROR: the arguments were not valid JSON."
            else:
                content, is_error = run_tool(name, args) if run_tool else ("No tools are available.", True)
                content = f"ERROR: {content}" if is_error else content
            sent["tool_calls"].append({"id": call.id, "type": "function",
                                       "function": {"name": name, "arguments": raw}})
            results.append({"role": "tool", "tool_call_id": call.id, "content": content})
        return [sent, *results]
