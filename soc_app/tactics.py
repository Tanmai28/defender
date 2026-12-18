"""Prediction for attacks that connected tools report (CrowdStrike, Palo Alto, any MCP server), where this SOC's own attack graph does not reach.

The graph in predict.py knows this company's Portal. An attack on an endpoint shows itself as tactics of MITRE ATT&CK that the tool names with each alert. For
every campaign with such alerts this works out, in code:
- the tactics seen so far, in the order in which they happened, those of this SOC's own alerts in the same campaign included,
- the tactics that come next, from what followed the same tactic in earlier campaigns here, mixed with the order of ATT&CK's matrix while there is little history.

Every prediction is stored and marked against what came, and only one made before the attacker's own act counts as right. A tool is asked every half minute, so some
come too late, and the page says so. What follows from it is in connect.py: an attack that moved on to a second tactic asks a person to isolate the host, before a third.
"""

import json
import statistics
import time
from collections import Counter, defaultdict
from typing import Any

from . import state
from .telemetry import Store

# The matrix for enterprises, in its own order. The first two happen outside a company's sight, so they are never predicted.
MATRIX = ("reconnaissance", "resource development", "initial access", "execution", "persistence", "privilege escalation", "defense evasion", "credential access",
          "discovery", "lateral movement", "collection", "command and control", "exfiltration", "impact")
PLACE = {t: i for i, t in enumerate(MATRIX)}
PRIOR = 2.0        # how much the matrix' order counts against what was seen here
QUIET = 30 * 60    # seconds after which a campaign's open predictions end
OUTSIDE = "DET-127"


def tactic_of(event: dict[str, Any], stage: str) -> str:
    """The tactic an event shows: the one its tool named, or the stage of this SOC's own alert. Empty when it is none of the matrix."""
    named = str(event.get("tactic") or "").lower().replace("_", " ").strip()
    if event.get("component") == "connector":
        return named if named in PLACE else ""
    stage = stage.replace("_", " ")
    return stage if stage in PLACE else ""


class Tactics:
    def __init__(self, store: Store):
        self.store = store
        self._known: tuple[Any, Any] = (None, None)
        with store.lock, store.db:
            store.db.execute("""CREATE TABLE IF NOT EXISTS tactic_predictions (number INTEGER PRIMARY KEY, at REAL NOT NULL, campaign TEXT NOT NULL, after TEXT NOT NULL,
                                tactic TEXT NOT NULL, probability REAL NOT NULL, rank INTEGER NOT NULL, basis TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', lead REAL)""")
            store.db.execute("CREATE TABLE IF NOT EXISTS tactic_outcomes (number INTEGER PRIMARY KEY, at REAL NOT NULL, campaign TEXT NOT NULL, tactic TEXT NOT NULL, rank INTEGER NOT NULL, lead REAL)")

    # --- What was seen ---

    def campaigns(self) -> dict[str, list[dict[str, Any]]]:
        """Every campaign with an alert of a connected tool: its tactics in the order they happened. Worked out again when there is something new."""
        mark = state.rows(self.store, "SELECT COUNT(*) AS n, MAX(updated) AS u FROM alerts WHERE rule = ?", OUTSIDE)[0]
        mark = (mark["n"], mark["u"], state.rows(self.store, "SELECT COUNT(*) AS n FROM alerts")[0]["n"])
        if self._known[0] != mark:
            self._known = (mark, self._read())
        return self._known[1]

    def _read(self) -> dict[str, list[dict[str, Any]]]:
        alerts = state.rows(self.store, "SELECT id, campaign, stage, evidence FROM alerts WHERE campaign IN (SELECT DISTINCT campaign FROM alerts WHERE rule = ? AND campaign IS NOT NULL)", OUTSIDE)
        wanted = sorted({i for a in alerts for i in json.loads(a["evidence"]) if isinstance(i, int)})
        events: dict[int, dict[str, Any]] = {}
        for at in range(0, len(wanted), 500):
            some = wanted[at:at + 500]
            for r in state.rows(self.store, f"SELECT id, time, data FROM events WHERE id IN ({','.join('?' * len(some))})", *some):
                events[r["id"]] = {**json.loads(r["data"]), "time": r["time"]}
        first: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        for a in alerts:
            for i in json.loads(a["evidence"]):
                e = events.get(i)
                if e is None or not (tactic := tactic_of(e, a["stage"] or "")):
                    continue
                when, known = state.seconds(e["time"]), first[a["campaign"]].get(tactic)
                if known is None or when < known["at"]:
                    first[a["campaign"]][tactic] = {"tactic": tactic, "at": when, "time": e["time"], "by": str(e.get("tool") or "this SOC")[:60], "alert": a["id"]}
        return {c: sorted(found.values(), key=lambda t: t["at"]) for c, found in first.items()}

    # --- What comes next ---

    def next(self, seen: list[dict[str, Any]], campaign: str = "") -> list[dict[str, Any]]:
        if not seen:
            return []
        done, last = {t["tactic"] for t in seen}, seen[-1]["tactic"]
        follows: Counter = Counter()
        for ident, steps in self.campaigns().items():
            if ident != campaign:
                follows.update(b["tactic"] for a, b in zip(steps, steps[1:]) if a["tactic"] == last)
        scored, likely = [], {}  # an earlier tactic that never came after this here is a guess without a ground: it is weighed, and not named
        for tactic in MATRIX[2:]:
            if tactic in done:
                continue
            ahead = PLACE[tactic] - PLACE[last]
            likely[tactic] = ahead > 0 or follows[tactic] > 0
            scored.append((follows[tactic] + PRIOR * (1 / ahead if ahead > 0 else 0.1), tactic))
        total, after = sum(s for s, _ in scored) or 1.0, sum(follows.values())
        return [{"tactic": tactic, "probability": round(score / total, 3), "rank": rank,
                 "basis": f"Came after {last} in {follows[tactic]} of {after} earlier campaigns here." if follows[tactic] else
                          f"From the order of MITRE ATT&CK; {'not seen after this here' if after else 'no earlier campaign here went on from this yet'}."}
                for rank, (score, tactic) in enumerate(sorted((s for s in scored if likely[s[1]]), key=lambda s: -s[0]), 1)][:5]

    def step(self, now: float | None = None) -> None:
        """Mark the open predictions against what came, and predict from each new position."""
        now, known = time.time() if now is None else now, state.get(self.store, "tactic_positions", {})
        changed = False
        for campaign, seen in self.campaigns().items():
            before = known.get(campaign, [])
            new = [t for t in seen if t["tactic"] not in before]
            if not new:
                if now - seen[-1]["at"] > QUIET:
                    with self.store.lock, self.store.db:
                        self.store.db.execute("UPDATE tactic_predictions SET status = 'did_not_happen' WHERE campaign = ? AND status = 'open'", (campaign,))
                continue
            for t in new:
                self._resolve(campaign, t, now)
            ahead = self.next(seen, campaign)  # before the lock: it reads the store itself
            with self.store.lock, self.store.db:
                self.store.db.executemany("INSERT INTO tactic_predictions (at, campaign, after, tactic, probability, rank, basis) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                          [(now, campaign, seen[-1]["tactic"], p["tactic"], p["probability"], p["rank"], p["basis"]) for p in ahead])
            known[campaign], changed = [t["tactic"] for t in seen], True
        if changed:
            state.put(self.store, "tactic_positions", known)

    def _resolve(self, campaign: str, came: dict[str, Any], now: float) -> None:
        open_ = state.rows(self.store, "SELECT * FROM tactic_predictions WHERE campaign = ? AND status = 'open'", campaign)
        if not open_:
            return  # the first thing seen of it, or several at once: nothing was predicted before
        named = next((p for p in open_ if p["tactic"] == came["tactic"]), None)
        hit = named if named and named["at"] < came["at"] else None
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO tactic_outcomes (at, campaign, tactic, rank, lead) VALUES (?, ?, ?, ?, ?)",
                                  (now, campaign, came["tactic"], hit["rank"] if hit else 0, round(came["at"] - hit["at"], 1) if hit else None))
            for p in open_:
                self.store.db.execute("UPDATE tactic_predictions SET status = ?, lead = ? WHERE number = ?",
                                      ("came_true" if p is hit else "named_too_late" if p is named else "something_else_came",
                                       round(came["at"] - p["at"], 1) if p is hit else None, p["number"]))

    # --- Reading ---

    def of(self, campaign: str) -> dict[str, Any] | None:
        seen = self.campaigns().get(campaign)
        return {"seen": [{k: t[k] for k in ("tactic", "time", "by", "alert")} for t in seen], "next": self.next(seen, campaign)} if seen else None

    def accuracy(self) -> dict[str, Any]:
        found = state.rows(self.store, "SELECT rank, lead FROM tactic_outcomes")
        leads = [r["lead"] for r in found if r["lead"] is not None]
        return {"checked": len(found), "first": sum(r["rank"] == 1 for r in found), "in_top_three": sum(1 <= r["rank"] <= 3 for r in found),
                "too_late_or_missed": sum(r["rank"] == 0 for r in found), "median_lead": round(statistics.median(leads), 1) if leads else None}
