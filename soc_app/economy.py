"""What the AI costs, what keeps it low, and what it would cost at a customer's size.

1. Which work needs an AI at all (WORKLOADS). Each part of the SOC is named with the least costly thing that can do it safely: code, a small, a
   medium or a heavy model, and with what keeps the result safe. Code does everything that every event passes through, so the bill grows with the
   number of attacks and not with the amount of data.
2. The ledger: every request with its tokens, what the cache served, its agent, its case and its price (soc_factory/routing.py holds the price list).
3. The daily limit a person sets. It is checked before every request, so a case under way stops too and goes to a person. Defense in code goes on.
4. The projection: the cost of a customer's volume, 1 TB for example, in four ways of building a SOC. Every figure says whether it was measured here
   or assumed, and a person can change the assumed ones.

Nothing here reads a prompt or a reply.
"""

import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from soc_factory import routing

from . import state
from .telemetry import Store

DEFAULT_LIMIT = 25.0       # dollars a day, until a person sets another
MOST = 10_000.0
LETTERS_PER_TOKEN = 4      # assumed: the usual rule of thumb for English text; log lines often need more tokens, so this is the low side
SAMPLE = 5000              # stored events whose size is measured
TERABYTE = 1e12
ATTACKS = 50               # assumed campaigns in the projected volume, until a person says otherwise

# feature, weight, why this is enough, what keeps it safe
WORKLOADS = (
    ("Clean, normalise and de-duplicate data", "code", "Fixed rules; every event passes here", "What cannot be read stays empty and is counted"),
    ("Refuse known attacks at the gateway", "code", "Signatures and a small local model, in milliseconds", "Stop mode only by a person; customers are never held"),
    ("Detect, and group alerts into campaigns", "code", "Rules, thresholds and behavior profiles", "New rules are replayed and run in shadow first"),
    ("Real or false alarm", "code", "Scored evidence with reasons", "What stays unclear goes to agents or a person"),
    ("Predict the next step", "code", "An attack graph with measured accuracy", "Hardens only under the approved plan"),
    ("Contain, patch, rebuild and prove", "code", "Fixed actions with checks", "Approved plan, change limit, stop switch, undo"),
    ("Settle an early attack that is contained and proven", "code", "Nothing is left for an agent to decide", "Never critical, unclear or past the door; a person can still open it"),
    ("Look something up for a case", "small", "Reads with tools and reports", "Every finding must name real evidence, or the main model takes over"),
    ("Temporary specialists that agents create", "small", "One narrow question, read-only tools", "Limits on depth, number and tools"),
    ("Assign the next agent", "medium", "Chooses from a short list", "Code offers only allowed choices"),
    ("Identify assets, monitor, report", "medium", "Gathers and summarises", "Its report is checked against the evidence"),
    ("Judge an attack, contain, repair, close", "heavy", "A mistake here costs most", "Never routed down; code checks every action and closing"),
    ("Write a new agent or detection rule", "heavy", "Rare, and used for long", "Another model reviews, code validates, a person approves"),
)


class Economy:
    def __init__(self, store: Store):
        self.store = store
        state.prepare(store)
        self._seen: tuple[float, str | None] = (0.0, None)

    # --- The daily limit ---

    def limit(self) -> float:
        return float(state.get(self.store, "ai_dollars_per_day", DEFAULT_LIMIT))

    def set_limit(self, dollars: Any) -> dict[str, Any]:
        if isinstance(dollars, bool) or not isinstance(dollars, (int, float)) or not 0 <= dollars <= MOST:
            raise ValueError(f"Give the limit in dollars a day, from 0 to {MOST:,.0f}.")
        state.put(self.store, "ai_dollars_per_day", round(float(dollars), 2))
        self._seen = (0.0, None)
        return {"limit": self.limit(), "today": self.today()}

    def today(self) -> float:
        midnight = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        return round(sum(self._cost(r) or 0 for r in self._rows("WHERE at >= ?", midnight)), 4)

    def stop(self) -> str | None:
        """Why no request may be sent now, or None. Asked before every request (soc_factory.llm.limits)."""
        try:
            spent, limit = self.today(), self.limit()
        except sqlite3.ProgrammingError:
            return None  # this SOC has been stopped and its database closed: it has nothing to say about another's requests
        except sqlite3.Error as e:
            return f"The AI spending could not be read ({type(e).__name__}), so nothing more is spent."
        return f"The AI limit for today is reached: ${spent:.2f} of ${limit:.2f}. A person can raise it on the AI Cost page." if spent >= limit else None

    # --- The ledger ---

    def _rows(self, where: str = "", *args: Any) -> list[dict[str, Any]]:
        """Requests summed by what decides their price. Prompts of more than LONG_FROM tokens cost more with one model, so they stay apart."""
        return state.rows(self.store, f"""SELECT model, weight, agent, purpose, cache_read IS NULL AS unmeasured, prompt_tokens > {routing.LONG_FROM} AS long,
            COUNT(*) AS calls, SUM(prompt_tokens) AS prompt, SUM(completion_tokens) AS completion, SUM(COALESCE(cache_read, 0)) AS read,
            SUM(COALESCE(cache_write, 0)) AS written FROM llm_calls {where} GROUP BY 1, 2, 3, 4, 5, 6""", *args)

    @staticmethod
    def _cost(r: dict[str, Any], model: str = "", cached: bool = True) -> float | None:
        name = model or r["model"] or ""
        p = routing.LONG_HAIKU if r["long"] and routing.price(name) is routing.PRICES.get(routing.SMALL) else routing.price(name)
        if p is None:
            return None
        read, written = (r["read"], r["written"]) if cached else (0, 0)
        return (max(0, r["prompt"] - read - written) * p.input + read * p.cache_read + written * p.input * routing.CACHE_WRITE + r["completion"] * p.output) / 1e6

    def _sum(self, rows: list[dict[str, Any]], by: str) -> list[dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            one = out.setdefault(r[by] or "", {"name": r[by] or "", "calls": 0, "prompt": 0, "completion": 0, "read": 0, "dollars": 0.0, "priced": True})
            for k in ("calls", "prompt", "completion", "read"):
                one[k] += r[k] or 0
            cost = self._cost(r)
            one["dollars"] += cost or 0
            one["priced"] = one["priced"] and (cost is not None or not (r["prompt"] or r["completion"]))
        for one in out.values():
            one["dollars"] = round(one["dollars"], 4)
        return sorted(out.values(), key=lambda o: -o["dollars"])

    def ledger(self) -> dict[str, Any]:
        rows = self._rows()
        tracked = [r for r in rows if not r["unmeasured"]]
        main = next((r["name"] for r in sorted(self._sum([r for r in tracked if r["weight"] == "heavy" and self._cost(r) is not None], "model"),
                                               key=lambda r: -r["calls"])), next(iter(routing.PRICES)))
        spent = sum(self._cost(r) or 0 for r in tracked)
        same = sum(self._cost(r, main, cached=False) or 0 for r in tracked if self._cost(r) is not None)
        no_cache = sum(self._cost(r, cached=False) or 0 for r in tracked)
        prompt = sum(r["prompt"] for r in tracked)
        return {
            "models": self._sum(rows, "model"), "weights": self._sum(tracked, "weight"), "agents": self._sum(tracked, "agent")[:20], "purposes": self._sum(rows, "purpose")[:30],
            "tokens": sum((r["prompt"] or 0) + (r["completion"] or 0) for r in rows), "calls": sum(r["calls"] for r in rows),
            "dollars": round(sum(self._cost(r) or 0 for r in rows), 4),
            # Before the ledger noted the cache, a request's cached part is unknown: its price is the most it can have been.
            "upper_bound_calls": sum(r["calls"] for r in rows if r["unmeasured"]),
            "saving": {"calls": sum(r["calls"] for r in tracked), "dollars": round(spent, 4), "main_model": main, "all_main_no_cache": round(same, 4),
                       "by_cache": round(no_cache - spent, 4), "by_routing": round(same - no_cache, 4), "cache_share": round(100 * sum(r["read"] for r in tracked) / prompt, 1) if prompt else None}}

    def cases(self) -> dict[str, Any]:
        """What a case took, from the ledger. A case of few requests ended early; all are counted as they were."""
        done = [p for p in self._sum(self._rows("WHERE purpose LIKE 'case %'"), "purpose")]
        tracked = [p for p in self._sum(self._rows("WHERE purpose LIKE 'case %' AND cache_read IS NOT NULL"), "purpose")]
        mean = lambda rows, key: round(sum(r[key] for r in rows) / len(rows), 4) if rows else None  # noqa: E731
        basis = tracked or done
        try:
            ended = {r["id"] for r in state.rows(self.store, "SELECT id FROM campaigns WHERE status = 'closed'")}
        except sqlite3.OperationalError:  # a store without campaigns
            ended = set()
        return {"cases": done, "count": len(basis), "finished": sum(r["name"].removeprefix("case ") in ended for r in basis), "tracked": bool(tracked), "dollars": mean(basis, "dollars"),
                "tokens": round(sum(r["prompt"] + r["completion"] for r in basis) / len(basis)) if basis else None}

    # --- What code settled without an AI ---

    def settled(self) -> dict[str, Any]:
        rows = state.get(self.store, "settled_in_code", {})
        return {"campaigns": [{"campaign": c, **r} for c, r in sorted(rows.items(), reverse=True)][:50], "count": len(rows)}

    # --- A customer's size ---

    def projection(self, terabytes: float = 1, attacks: int = ATTACKS) -> dict[str, Any]:
        sizes = state.rows(self.store, "SELECT AVG(n) AS mean, COUNT(*) AS n FROM (SELECT LENGTH(CAST(data AS BLOB)) AS n FROM events WHERE kind != 'heartbeat' "
                                       "ORDER BY id DESC LIMIT ?)", SAMPLE)[0]
        size = sizes["mean"] or 0
        alerts = state.rows(self.store, "SELECT COUNT(*) AS n, COUNT(DISTINCT campaign) AS c FROM alerts WHERE campaign IS NOT NULL")[0]
        per_attack = alerts["n"] / alerts["c"] if alerts["c"] else None
        case, settled = self.cases(), self.settled()["count"]
        worked = case["count"]
        share = settled / (settled + worked) if settled + worked >= 10 else 0.0
        tokens = terabytes * TERABYTE / LETTERS_PER_TOKEN
        heavy, small = routing.PRICES["claude-opus-5-5"], routing.PRICES[routing.SMALL]
        each = case["dollars"]
        known = lambda value, digits=2: None if value is None else round(value, digits)  # noqa: E731
        return {
            "terabytes": terabytes, "attacks": attacks,
            "ways": [
                {"name": "Every event read by the main model", "tokens": round(tokens), "dollars": known(tokens * heavy.input / 1e6)},
                {"name": "Every event read by the smallest model", "tokens": round(tokens), "dollars": known(tokens * small.input / 1e6)},
                {"name": "One AI case for every alert", "tokens": known(case["tokens"] * attacks * per_attack, 0) if case["tokens"] and per_attack else None,
                 "dollars": known(each * attacks * per_attack) if each is not None and per_attack else None},
                {"name": "This SOC: code reads every event, AI one case per attack", "ours": True,
                 "tokens": known(case["tokens"] * attacks * (1 - share), 0) if case["tokens"] else None, "dollars": known(each * attacks * (1 - share)) if each is not None else None}],
            "figures": [
                {"name": "Size of a stored event", "value": round(size), "unit": "bytes", "basis": "measured", "from": f"the newest {sizes['n']} events here"},
                {"name": "Events in this volume", "value": round(terabytes * TERABYTE / size) if size else None, "unit": "events", "basis": "measured", "from": "volume divided by that size"},
                {"name": "Characters in a token", "value": LETTERS_PER_TOKEN, "unit": "", "basis": "assumed", "from": "rule of thumb; logs often need more tokens"},
                {"name": "Attacks in this volume", "value": attacks, "unit": "campaigns", "basis": "assumed", "from": "set it to the customer's own number"},
                {"name": "Alerts for one attack", "value": known(per_attack, 1), "unit": "alerts", "basis": "measured", "from": f"{alerts['n']} alerts in {alerts['c']} campaigns here"},
                {"name": "Cost of one case", "value": each, "unit": "dollars", "basis": "measured", "from": f"{case['count']} cases here, {case['finished']} of them worked to the end" + (
                    "" if case["tracked"] else "; all on the main model; for what was sent this is an upper bound, because the cache was not noted then")},
                {"name": "Attacks settled in code", "value": round(100 * share, 1), "unit": "%", "basis": "measured" if share else "assumed",
                 "from": f"{settled} settled, {worked} worked by agents" + ("" if share else "; counted as none until there are 10")}]}

    def overview(self, terabytes: float = 1, attacks: int = ATTACKS, provider: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"limit": self.limit(), "today": self.today(), "stopped": self.stop(), "ledger": self.ledger(), "cases": self.cases(), "settled": self.settled(),
                "projection": self.projection(terabytes, attacks), "prices_from": routing.PRICES_FROM,
                "models": routing.describe(provider) if provider and provider.get("agents") else [],
                "workloads": [dict(zip(("feature", "weight", "why", "safe"), w)) for w in WORKLOADS],
                "by_weight": [{"weight": w, "features": sum(x[1] == w for x in WORKLOADS)} for w in routing.WEIGHTS]}
