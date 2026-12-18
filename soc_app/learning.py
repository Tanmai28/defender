"""The learning loop: what every finished attack teaches, and whether the SOC gets better.

When an attack the Verifier rated real is over (recovered, or quiet for QUIET seconds), it is reviewed in code, without an AI:

1. What was predicted against what came, how fast it was noticed and contained, and what still got through.
2. What the SOC changed by itself because of it: the attacker's marks that are watched for from now on, the steps that the next prediction counts, the
   weak points that were closed.
3. What should change beyond that. Each is a proposal that waits for a person. A yes makes it a lesson: the agents of the next case read it
   (get_lessons). The same proposal from several attacks is one proposal with more evidence, and one that comes back after it was learned is
   counted as such: a lesson that did not help can be seen.

Why a person decides: an attacker who knows that the SOC learns could attack in order to teach it something wrong. For the same reason a proposal is
made only of the SOC's own words and ids, never of text that a sender chose.
"""

import json
import statistics
import threading
import time
from typing import Any

from . import state
from .predict import APP_IDS, BY_ID
from .recovery import CONTAINING
from .state import seconds
from .telemetry import Store

EVERY = 15.0
QUIET = 15 * 60        # seconds without a new alert after which an attack that was not recovered counts as over
BATCH = 20             # attacks reviewed in one round
SLOW_NOTICE = 60       # seconds from the first suspicious event to the first alert, above which it is proposed to look at the rule
SLOW_CONTAIN = 300     # seconds from the first alert to the first containing action
COMPARE_FROM = 6       # attacks needed before earlier and later ones are compared
FOR = {"expect": "Threat Investigator", "weak": "Exposure Analyst", "door": "SOC Manager", "slow": "Detection Engineer", "late": "SOC Manager",
       "through": "Exposure Analyst"}


class Learning:
    def __init__(self, store: Store, detector: Any, responder: Any = None, every: float = EVERY):
        self.store, self.detector, self.responder, self.every = store, detector, responder, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        state.prepare(store)
        with store.lock, store.db:
            store.db.executescript("""
                CREATE TABLE IF NOT EXISTS reviews (campaign TEXT PRIMARY KEY, time TEXT NOT NULL, started TEXT NOT NULL, alerts INTEGER NOT NULL, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS proposals (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, lesson TEXT NOT NULL, who TEXT NOT NULL, page TEXT NOT NULL, campaigns TEXT NOT NULL,
                    status TEXT NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL, decided TEXT, again INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS lessons (number INTEGER PRIMARY KEY, time TEXT, for TEXT, lesson TEXT, reason TEXT, approved_by TEXT, campaign TEXT);
            """)

    # --- Running ---

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        while not self.stopped.wait(self.every):
            try:
                self.step()
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1

    def _has(self, table: str) -> bool:
        return bool(state.rows(self.store, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", table))

    # --- Reviewing ---

    def step(self, now: float | None = None) -> list[str]:
        """Review the attacks that are over and were not reviewed yet, or that went on after their review. Returns their ids."""
        now, done = time.time() if now is None else now, []
        recovered = {r["campaign"] for r in state.rows(self.store, "SELECT campaign FROM recovery WHERE recovered_at IS NOT NULL")} if self._has("recovery") else set()
        found = state.rows(self.store, """SELECT c.id, c.first_time, c.last_time, c.severity, c.subjects, COUNT(a.id) AS alerts, r.alerts AS reviewed
                                          FROM campaigns c JOIN alerts a ON a.campaign = c.id LEFT JOIN reviews r ON r.campaign = c.id
                                          WHERE c.status != 'joined' AND EXISTS (SELECT 1 FROM alerts x JOIN verdicts v ON v.alert = x.id
                                                                                 WHERE x.campaign = c.id AND v.verdict = 'real')
                                          GROUP BY c.id HAVING reviewed IS NULL OR reviewed != COUNT(a.id) ORDER BY c.number""")
        for c in found:
            if len(done) >= BATCH:
                break
            if c["id"] not in recovered and not (c["last_time"] and now - seconds(c["last_time"]) > QUIET):
                continue
            self._save(c, self.review(c))
            done.append(c["id"])
        return done

    def review(self, c: dict[str, Any]) -> dict[str, Any]:
        ident, subjects = c["id"], json.loads(c["subjects"]) if isinstance(c["subjects"], str) else c["subjects"]
        alerts = state.rows(self.store, "SELECT id, rule, name, stage, first_time, created FROM alerts WHERE campaign = ? ORDER BY number", ident)
        recovery = (state.rows(self.store, "SELECT * FROM recovery WHERE campaign = ?", ident) if self._has("recovery") else []) or [{}]
        started = recovery[0].get("started") or min(a["first_time"] for a in alerts)
        noticed = max(0.0, alerts[0]["created"] - seconds(started))
        marks = ",".join("?" * len(CONTAINING))
        held = state.rows(self.store, f"SELECT time, action FROM actions WHERE campaign = ? AND outcome = 'done' AND action IN ({marks}) ORDER BY number LIMIT 1",
                          ident, *CONTAINING) if self._has("actions") else []
        contained = max(0.0, seconds(held[0]["time"]) - alerts[0]["created"]) if held else None
        outcomes = state.rows(self.store, "SELECT step, rank FROM prediction_outcomes WHERE campaign = ? AND measured = 'request' ORDER BY number",
                              ident) if self._has("prediction_outcomes") else []
        steps = []
        for r in (state.rows(self.store, "SELECT after_step, step FROM predictions WHERE campaign = ? ORDER BY number", ident) if self._has("predictions") else []):
            if r["after_step"] in BY_ID and r["after_step"] not in steps:
                steps.append(r["after_step"])
        return {"severity": c["severity"], "first_rule": alerts[0]["rule"], "first_name": alerts[0]["name"], "noticed": round(noticed, 1),
                "contained": round(contained, 1) if contained is not None else None, "recovered": recovery[0].get("seconds"),
                "steps": [{"id": s, "title": BY_ID[s].title} for s in steps],
                "predictions": [{"title": BY_ID[o["step"]].title if o["step"] in BY_ID else o["step"], "step": o["step"], "rank": o["rank"]} for o in outcomes],
                "door": self._door(state.addresses(subjects), alerts[0]["created"]), "changed": self._changed(ident, steps)}

    def _door(self, senders: list[str], noticed: float) -> dict[str, int]:
        """What the gateway did with this attacker's requests, and what it recognized and still let through because it only watches."""
        if not senders:
            return {"asked": 0, "answered": 0, "answered_after": 0, "recognized": 0}
        who = ",".join("?" * len(senders[:200]))
        r = state.rows(self.store, f"""SELECT COALESCE(SUM(kind = 'request'), 0) AS asked,
                COALESCE(SUM(kind = 'request' AND json_extract(data, '$.outcome') = 'forwarded' AND status < 400), 0) AS answered,
                COALESCE(SUM(kind = 'request' AND json_extract(data, '$.outcome') = 'forwarded' AND status < 400 AND received > ?), 0) AS answered_after,
                COALESCE(SUM(kind IN ('shield', 'prediction') AND COALESCE(json_extract(data, '$.action'), '') != 'refused'), 0) AS recognized
            FROM events WHERE component = 'gateway' AND client_address IN ({who})""", noticed + 2, *senders[:200])
        return r[0]

    def _changed(self, ident: str, steps: list[str]) -> list[str]:
        """What is different from now on, without anybody's help."""
        out = []
        if self._has("indicators") and (n := state.rows(self.store, "SELECT COUNT(*) AS n FROM indicators WHERE origin = ?", ident)[0]["n"]):
            out.append(f"{n} mark{'s' if n > 1 else ''} of this attacker: whoever shows one again raises an alert at once (DET-119).")
        if len(steps) > 1:
            out.append(f"{len(steps) - 1} move{'s' if len(steps) > 2 else ''} from one step to the next now count in every later prediction.")
        if self._has("actions"):
            closed = state.rows(self.store, "SELECT DISTINCT action, target, args FROM actions WHERE campaign = ? AND outcome = 'done' "
                                            "AND action IN ('close_weakness', 'virtual_patch', 'reset_credentials')", ident)
            weak = sorted({json.loads(a["args"]).get("weakness_id", "") for a in closed if a["action"] != "reset_credentials"} - {""})
            if weak:
                out.append(f"Closed or covered: {', '.join(weak)}.")
            if any(a["action"] == "reset_credentials" for a in closed):
                out.append("Passwords that the attacker may know were replaced.")
        if self._has("verdict_words") and (n := state.rows(self.store, "SELECT COUNT(*) AS n FROM verdict_words w JOIN alerts a ON a.id = w.alert WHERE a.campaign = ?", ident)[0]["n"]):
            out.append(f"{n} answer{'s' if n > 1 else ''} of a person about it now teach the false-alarm model.")
        return out

    def proposals_of(self, r: dict[str, Any]) -> list[tuple[str, str, str, str]]:
        """(id, kind, lesson, page where it is acted on). Only the SOC's own titles, rules and numbers."""
        out = []
        steps = [s["id"] for s in r["steps"]]
        for p in r["predictions"]:
            if p["rank"] == 0 and p["step"] in BY_ID:
                before = steps[steps.index(p["step"]) - 1] if p["step"] in steps[1:] else ""
                after = f" after \"{BY_ID[before].title}\"" if before else ""
                out.append((f"expect:{before}>{p['step']}", "expect", f"\"{BY_ID[p['step']].title}\" came{after} without being predicted. Look for it early when an attack begins this way.",
                            "trajectory"))
        for s in steps:
            for weak in BY_ID[s].weakness:
                out.append((f"weak:{weak}", "weak", f"\"{BY_ID[s].title}\" works only while {weak} is open. Check after every restore or update that it is still closed.", "readiness"))
            if s in APP_IDS:
                out.append((f"cover:{s}", "weak", f"\"{BY_ID[s].title}\" is only refused by the gateway, with a virtual patch that ends after 24 hours. "
                            "The application's owner has to repair it, and the Applications page then checks the repair.", "applications"))
        if r["door"]["recognized"]:
            out.append(("door:watch", "door", "The gateway recognized requests of an attack and let them through, because it only watches. Turn stopping on.", "response"))
        if r["noticed"] > SLOW_NOTICE:
            out.append((f"slow:{r['first_rule']}", "slow", f"More than {SLOW_NOTICE} seconds passed between the first suspicious event and the first alert ({r['first_rule']}). "
                        "Look for an earlier sign of this attack.", "detection"))
        if r["contained"] is not None and r["contained"] > SLOW_CONTAIN:
            out.append(("late:contain", "late", f"Containing an attack took more than {SLOW_CONTAIN // 60} minutes after its first alert. See which request waited for a person, "
                        "and decide whether the plan may do it.", "response"))
        if r["contained"] is None and r["door"]["answered_after"]:
            out.append(("late:never", "late", "An attack was never contained, and its requests were answered after the first alert. See why no action was allowed.", "response"))
        return out

    def _save(self, c: dict[str, Any], r: dict[str, Any]) -> None:
        now, proposals = state.stamp(), self.proposals_of(r)
        with self.store.lock, self.store.db:
            self.store.db.execute("INSERT INTO reviews VALUES (?, ?, ?, ?, ?) ON CONFLICT (campaign) DO UPDATE SET time = excluded.time, alerts = excluded.alerts, data = excluded.data",
                                  (c["id"], now, c["first_time"] or now, c["alerts"], json.dumps(r)))
            for ident, kind, lesson, page in dict((p[0], p) for p in proposals).values():
                old = self.store.db.execute("SELECT * FROM proposals WHERE id = ?", (ident,)).fetchone()
                if old is None:
                    self.store.db.execute("INSERT INTO proposals VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, 0)",
                                          (ident, kind, lesson, FOR[kind], page, json.dumps([c["id"]]), now, now))
                    continue
                known = json.loads(old["campaigns"])
                if c["id"] in known:
                    continue
                later = old["status"] == "learned" and (c["first_time"] or "") > (old["decided"] or "")
                self.store.db.execute("UPDATE proposals SET campaigns = ?, last = ?, again = again + ? WHERE id = ?",
                                      (json.dumps([*known, c["id"]][-200:]), now, int(later), ident))

    # --- A person decides ---

    def decide(self, ident: str, yes: bool) -> dict[str, Any]:
        with self.store.lock, self.store.db:
            row = self.store.db.execute("SELECT * FROM proposals WHERE id = ?", (ident,)).fetchone()
            if row is None or row["status"] != "open":
                raise ValueError("There is no such open proposal.")
            now, first = state.stamp(), json.loads(row["campaigns"])[-1]
            self.store.db.execute("UPDATE proposals SET status = ?, decided = ? WHERE id = ?", ("learned" if yes else "declined", now, ident))
            if yes:
                self.store.db.execute("INSERT INTO lessons (time, for, lesson, reason, approved_by, campaign) VALUES (?, ?, ?, ?, 'person', ?)",
                                      (now, row["who"], row["lesson"], f"From the review of {len(json.loads(row['campaigns']))} attack(s).", first))
        if self.responder is not None:
            self.responder._record("person", "record_lesson" if yes else "lesson_declined", row["who"], {"lesson": ident}, "", "person", "done", row["lesson"], first)
        return {"status": "learned" if yes else "declined"}

    # --- Reading ---

    def overview(self) -> dict[str, Any]:
        rows = state.rows(self.store, "SELECT * FROM reviews WHERE campaign NOT IN (SELECT id FROM campaigns WHERE status = 'joined') ORDER BY started DESC, campaign DESC LIMIT 60")
        reviews = [{"campaign": r["campaign"], "time": r["time"], "started": r["started"], **json.loads(r["data"])} for r in rows]
        order = {"open": 0, "learned": 1, "declined": 2}
        proposals = state.rows(self.store, "SELECT * FROM proposals ORDER BY last DESC LIMIT 100")
        for p in proposals:
            p["campaigns"] = json.loads(p["campaigns"])
        lessons = state.rows(self.store, "SELECT time, for, lesson, approved_by, campaign FROM lessons ORDER BY number DESC LIMIT 50")
        return {"reviews": reviews, "reviewed": state.rows(self.store, "SELECT COUNT(*) AS n FROM reviews WHERE campaign NOT IN (SELECT id FROM campaigns WHERE status = 'joined')")[0]["n"],
                "proposals": sorted(proposals, key=lambda p: (order.get(p["status"], 3), -len(p["campaigns"]))), "lessons": lessons,
                "trend": trend(reviews[::-1]), "compare_from": COMPARE_FROM, "quiet_minutes": QUIET // 60,
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}


def trend(reviews: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The earlier half of the attacks against the later half, oldest first. None while there are too few to say anything."""
    if len(reviews) < COMPARE_FROM:
        return None
    middle = len(reviews) // 2

    def figures(some: list[dict[str, Any]]) -> dict[str, Any]:
        ranks = [p["rank"] for r in some for p in r["predictions"]]
        held = [r["contained"] for r in some if r["contained"] is not None]
        return {"attacks": len(some), "steps_checked": len(ranks), "predicted": round(100 * sum(1 <= r <= 3 for r in ranks) / len(ranks)) if ranks else None,
                "noticed": round(statistics.median(r["noticed"] for r in some), 1), "contained": round(statistics.median(held), 1) if held else None,
                "contained_count": len(held)}
    return {"earlier": figures(reviews[:middle]), "later": figures(reviews[middle:])}
