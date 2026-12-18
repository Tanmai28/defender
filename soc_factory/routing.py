"""Which model does which work, and what each request costs. Code decides both; no model chooses its own price.

Weight of the work (WEIGHTS):
- code:   no model at all. Blocking, verdicts, scores, patches, predictions and every safety limit.
- small:  sub-agents that only read: look something up, report it with evidence. Code checks that the evidence exists. If it does not after a
          correction, the same conversation goes on with the main model.
- medium: agents that gather and hand over (Identify, Monitor, reporting) and the Orchestrator, whose choices code limits to the allowed ones.
- heavy:  whoever judges an attack, contains, repairs, proves or closes; and the factory, which writes agents and rules.

The models of each weight come from `.env`: LLM_MODELS (heavy), LLM_MEDIUM_MODELS, LLM_LOOKUP_MODELS (small). With Claude's own API, the two that
are not set have the defaults below; LLM_ROUTING=off gives all work to the heavy models. Behind each small or medium model stand the heavy ones.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import threading
from typing import Any, Iterator

WEIGHTS = ("code", "small", "medium", "heavy")
SMALL, MEDIUM = "claude-haiku-5-5", "claude-sonnet-5-5"  # defaults with Claude's own API
PRICES_FROM = "2026-11-03"  # the day of Anthropic's price list that PRICES repeats
CACHE_WRITE = 1.25          # what writing to the five-minute cache costs, against the price of input


@dataclass(frozen=True)
class Price:
    """US dollars for a million tokens."""
    input: float
    output: float
    cache_read: float


# Anthropic's own list prices. Another provider, Vertex AI included, sets its own: for those no cost is shown, only tokens.
PRICES = {"claude-opus-5-5": Price(4, 20, .20), "claude-sonnet-5-5": Price(2, 10, .10), "claude-haiku-5-5": Price(.10, .50, .01)}
LONG_HAIKU, LONG_FROM = Price(.50, 2.50, .05), 100_000  # Haiku 5.5 costs more for a prompt above this many tokens


def price(model: str, prompt: int = 0) -> Price | None:
    name = model.split("/")[-1].split("@")[0]
    if name == "claude-haiku-5-5" and prompt > LONG_FROM:
        return LONG_HAIKU
    return PRICES.get(name)


def cost(model: str, prompt: int, completion: int, read: int = 0, written: int = 0) -> float | None:
    """Dollars for one request. `prompt` holds all input, with what was read from and written to the cache. None when the price is not known."""
    p = price(model, prompt)
    if p is None:
        return None
    fresh = max(0, prompt - read - written)
    return (fresh * p.input + read * p.cache_read + written * p.input * CACHE_WRITE + completion * p.output) / 1e6


_now = threading.local()


@contextmanager
def doing(who: str, weight: str) -> Iterator[None]:
    """Who the requests of this thread are for, until the block ends. For the record of what was spent."""
    before = working()
    _now.value = (who, weight)
    try:
        yield
    finally:
        _now.value = before


def working() -> tuple[str, str]:
    return getattr(_now, "value", ("", ""))


def weigh(tools_change: bool = False, phase: str = "", closes: bool = False, sub_agent: bool = False) -> str:
    """The weight of one agent's work."""
    if sub_agent:
        return "heavy" if tools_change else "small"
    return "medium" if phase in ("identify", "monitor", "manage") and not closes else "heavy"


def describe(provider: dict[str, Any]) -> list[dict[str, Any]]:
    """For people: the models of each weight, with their prices."""
    rows = [("small", provider.get("lookup") or provider["agents"]), ("medium", provider.get("medium") or provider["agents"]), ("heavy", provider["agents"])]
    return [{"weight": w, "models": m, "price": vars(p) if m and (p := price(m[0])) else None} for w, m in rows]
