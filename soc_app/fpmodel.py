"""The false-alarm model: machine learning that predicts, from an alert's score and pattern, how likely it is to be a false alarm.

The Verifier (soc_app/verify.py) scores each alert by fixed rules a person can read. This model learns from what was actually
decided, and gives the Verifier one more reason, bounded and explained, once it has shown on held-out alerts that it is right.

What it learns from (no AI, no text from events: only numbers the SOC worked out itself):

- Features (FEATURES), stored by the Verifier for every alert it judges, in `fp_features`: the rule's reliability, the severity,
  how often it fired, whether the client is an established customer or new, decoys touched, failed sign-ins to several accounts,
  other rules and sensors in the same campaign, an earlier attack from the same client, the share of refused requests, a program
  instead of a browser, behaviour risk, whether failed sign-ins came from the account's usual place, how long the client is known.
- Labels, in order of weight:
  1. What a person said about an alert (the owner's answer or an analyst on the Signals page): weight STRONG.
  2. Alerts from decoy rules, which no customer can raise: real.
  3. What an alert on an established customer would look like, for the count rules a busy customer can reach (REPLAYED): false
     alarm. These are worked out from the stored events of every client that is an established customer now.
  The Verifier's own verdicts are never labels, so the model cannot learn to repeat the Verifier.

How it learns: logistic regression in plain Python, with class weights balanced so the rarer class counts as much, L2
regularization, and 5-fold cross-validation for its measured precision, recall and accuracy. It trains again every TRAIN_EVERY
seconds on whatever has been labelled since.

When it counts (`trusted`): at least MIN_PEOPLE labels from a person, at least MIN_LABELS labels with MIN_EACH of each class, and cross-validated precision on false alarms
of at least MIN_PRECISION. Until then it is shown, measured and not used. Used, it moves the Verifier's score by at most
MAX_POINTS, never for a decoy rule or a critical alert on the Records/Payments data, and never against what a person said.
"""

import json
import math
import random
import threading
import time
from typing import Any

from . import state
from .telemetry import Store

FEATURES = ("fidelity", "severity", "hits", "established", "new_client", "decoys", "failed_accounts", "other_rules", "sensors",
            "seen_before", "refused_share", "all_served", "tool_agent", "risk", "usual_place", "known_hours")
DECOY_RULES = ("DET-001", "DET-002", "DET-007", "DET-008")
REPLAYED = ("DET-003", "DET-004", "DET-006", "DET-018")  # count rules a busy or forgetful customer can reach
STRONG = 3.0
TRAIN_EVERY = 300
MIN_LABELS, MIN_EACH, MIN_PRECISION = 30, 8, 0.9
MIN_PEOPLE = 10  # labels from a person: decoys and customer replays alone only teach what the rules already know
MAX_POINTS = 15
FOLDS = 5


def fit(rows: list[list[float]], labels: list[int], weights: list[float] | None = None, rounds: int = 400, rate: float = 0.5,
        l2: float = 0.01) -> list[float]:
    """Logistic regression by gradient descent. Returns the bias first, then one weight per feature."""
    n, width = len(rows), len(rows[0]) if rows else len(FEATURES)
    weights = weights or [1.0] * n
    pos = sum(w for w, y in zip(weights, labels) if y) or 1.0
    neg = sum(w for w, y in zip(weights, labels) if not y) or 1.0
    total = pos + neg
    sample = [w * (total / (2 * pos) if y else total / (2 * neg)) for w, y in zip(weights, labels)]  # balanced classes
    norm = sum(sample) or 1.0
    beta = [0.0] * (width + 1)
    for _ in range(rounds):
        grad = [0.0] * (width + 1)
        for x, y, w in zip(rows, labels, sample):
            err = (probability(beta, x) - y) * w
            grad[0] += err
            for i, v in enumerate(x):
                grad[i + 1] += err * v
        beta[0] -= rate * grad[0] / norm
        for i in range(1, width + 1):
            beta[i] -= rate * (grad[i] / norm + l2 * beta[i])
    return beta


def probability(beta: list[float], x: list[float]) -> float:
    z = beta[0] + sum(b * v for b, v in zip(beta[1:], x))
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def vector(features: dict[str, Any]) -> list[float]:
    return [float(features.get(name, 0) or 0) for name in FEATURES]


def cross_validate(rows: list[list[float]], labels: list[int], weights: list[float], folds: int = FOLDS, seed: int = 7) -> dict[str, Any]:
    """Stratified k-fold: each alert is predicted by a model that never saw it. Measures the false-alarm class (label 1)."""
    order = {0: [i for i, y in enumerate(labels) if not y], 1: [i for i, y in enumerate(labels) if y]}
    rng = random.Random(seed)
    for group in order.values():
        rng.shuffle(group)
    fold_of = {}
    for group in order.values():
        for k, i in enumerate(group):
            fold_of[i] = k % folds
    tp = fp = fn = tn = 0
    for k in range(folds):
        train = [i for i in range(len(rows)) if fold_of[i] != k]
        test = [i for i in range(len(rows)) if fold_of[i] == k]
        if not test or len({labels[i] for i in train}) < 2:
            continue
        beta = fit([rows[i] for i in train], [labels[i] for i in train], [weights[i] for i in train])
        for i in test:
            said = probability(beta, rows[i]) >= 0.5
            tp, fp = tp + (said and labels[i] == 1), fp + (said and labels[i] == 0)
            fn, tn = fn + (not said and labels[i] == 1), tn + (not said and labels[i] == 0)
    tested = tp + fp + fn + tn
    return {"tested": tested, "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None, "accuracy": round((tp + tn) / tested, 3) if tested else None,
            "confusion": {"false_alarm_said_false_alarm": tp, "real_said_false_alarm": fp, "false_alarm_missed": fn, "real_said_real": tn}}


class FalseAlarmModel:
    def __init__(self, store: Store, verifier: Any = None, every: float = TRAIN_EVERY):
        self.store, self.verifier, self.every = store, verifier, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.model: dict[str, Any] | None = None
        self.lock = threading.Lock()
        prepare(store)

    def start(self) -> None:
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        while not self.stopped.is_set():
            try:
                self.train()
            except Exception:  # noqa: BLE001  the next round tries again
                self.errors += 1
            self.stopped.wait(self.every)

    # --- Labels ---

    def labelled(self) -> list[tuple[list[float], int, float, str]]:
        """(features, 1 for false alarm, weight, where the label came from)."""
        found: list[tuple[list[float], int, float, str]] = []
        self._backfill()
        for r in state.rows(self.store, "SELECT f.features, o.said FROM fp_features f JOIN verdict_overrides o ON o.alert = f.alert"):
            found.append((vector(json.loads(r["features"])), int(r["said"] == "false_alarm"), STRONG, "a person"))
        marks = ",".join("?" * len(DECOY_RULES))
        for r in state.rows(self.store, f"""SELECT f.features FROM fp_features f JOIN alerts a ON a.id = f.alert
                                            LEFT JOIN verdict_overrides o ON o.alert = f.alert
                                            WHERE a.rule IN ({marks}) AND o.alert IS NULL ORDER BY a.number DESC LIMIT 200""", *DECOY_RULES):
            found.append((vector(json.loads(r["features"])), 0, 1.0, "decoy rule"))
        found += [(vector(f), 1, 1.0, "customer replay") for f in self.replayed()]
        return found

    def _backfill(self, limit: int = 100) -> None:
        """Alerts that can be labels (a person's word, a decoy rule) but were judged before features were kept: judged again, which keeps
        them. The Verifier's verdict is deterministic, so judging again changes nothing else."""
        if self.verifier is None:
            return
        marks = ",".join("?" * len(DECOY_RULES))
        for a in state.rows(self.store, f"""SELECT a.* FROM alerts a LEFT JOIN fp_features f ON f.alert = a.id
                                            WHERE f.alert IS NULL AND a.status != 'shadow'
                                              AND (a.rule IN ({marks}) OR a.id IN (SELECT alert FROM verdict_overrides))
                                            ORDER BY a.number DESC LIMIT ?""", *DECOY_RULES, limit):
            a["evidence"], a["subjects"] = json.loads(a["evidence"]), json.loads(a["subjects"])
            self.verifier.judge(a)

    def replayed(self, limit: int = 60) -> list[dict[str, Any]]:
        """What an alert from a count rule would look like on each client that is an established customer now."""
        if self.verifier is None:
            return []
        from .verify import FIDELITY, DEFAULT, TOOL_AGENT, WEIGHT  # the Verifier's own scale, so replayed and real alerts compare
        now = state.stamp()
        clients = [r["client_address"] for r in state.rows(
            self.store, """SELECT client_address FROM events WHERE kind = 'login_success' AND client_address IS NOT NULL
                           GROUP BY client_address HAVING COUNT(*) >= 2 AND COUNT(DISTINCT username) = 1 ORDER BY MAX(id) DESC LIMIT 40""")]
        severity = {r.id: r.severity for r in self.verifier.detector.rules}
        found = []
        for client in clients:
            p = self.verifier.profile(client, now)
            if not p["established"]:
                continue
            requests = state.rows(self.store, "SELECT status, data FROM events WHERE client_address = ? AND kind = 'request' ORDER BY id DESC LIMIT 50",
                                  client)
            refused = sum(r["status"] in (401, 403, 404) for r in requests)
            agents = {str(json.loads(r["data"] or "{}").get("user_agent", "")) for r in requests}
            risk = self.verifier.behavior.risk(client) if self.verifier.behavior is not None else 0
            for rule in REPLAYED:
                found.append({"fidelity": FIDELITY.get(rule, DEFAULT)[0] / 100, "severity": WEIGHT.get(severity.get(rule, "medium"), 0.5),
                              "hits": 0.0, "established": 1, "new_client": 0, "decoys": 0, "failed_accounts": int(p["accounts_failed"] >= 3),
                              "other_rules": 0.0, "sensors": 1 / 3, "seen_before": 0,
                              "refused_share": refused / len(requests) if len(requests) >= 5 else 0.0,
                              "all_served": int(len(requests) >= 5 and not refused),
                              "tool_agent": int(bool(agents) and all(TOOL_AGENT.search(a) for a in agents)), "risk": min(1.0, risk / 100),
                              "usual_place": int(rule == "DET-006"), "known_hours": min(1.0, p["known_for"] / 86400)})
                if len(found) >= limit:
                    return found
        return found

    # --- Training and predicting ---

    def train(self) -> dict[str, Any]:
        data = self.labelled()
        sources: dict[str, int] = {}
        for _, _, _, source in data:
            sources[source] = sources.get(source, 0) + 1
        counts = {"false_alarm": sum(y for _, y, _, _ in data), "real": sum(1 - y for _, y, _, _ in data)}
        result: dict[str, Any] = {"trained": state.stamp(), "labels": len(data), "classes": counts, "sources": sources, "beta": None,
                                  "validation": None, "trusted": False, "why_not": ""}
        if min(counts.values()) < 2:
            result["why_not"] = "It needs examples of both real attacks and false alarms."
        else:
            rows, labels, weights = [d[0] for d in data], [d[1] for d in data], [d[2] for d in data]
            result["beta"] = fit(rows, labels, weights)
            result["validation"] = cross_validate(rows, labels, weights)
            precision = result["validation"]["precision"]
            if sources.get("a person", 0) < MIN_PEOPLE:
                result["why_not"] = f"{sources.get('a person', 0)} alerts rated by a person; it needs {MIN_PEOPLE}. Rate alerts on this page to teach it."
            elif len(data) < MIN_LABELS or min(counts.values()) < MIN_EACH:
                result["why_not"] = f"Too few labels: {len(data)} ({counts['real']} real, {counts['false_alarm']} false alarms); " \
                                    f"it needs {MIN_LABELS}, at least {MIN_EACH} of each."
            elif precision is None or precision < MIN_PRECISION:
                result["why_not"] = f"Measured precision on false alarms is {precision}; it needs {MIN_PRECISION}."
            else:
                result["trusted"] = True
        with self.lock:
            self.model = result
        return result

    def predict(self, features: dict[str, Any]) -> dict[str, Any] | None:
        """The probability that an alert with these features is a false alarm, and the features that pushed it most. None untrained."""
        with self.lock:
            model = self.model
        if not model or not model["beta"]:
            return None
        x, beta = vector(features), model["beta"]
        parts = sorted(((b * v, name) for b, v, name in zip(beta[1:], x, FEATURES) if v), key=lambda p: -abs(p[0]))
        return {"false_alarm": round(probability(beta, x), 3), "trusted": model["trusted"], "labels": model["labels"],
                "precision": (model["validation"] or {}).get("precision"),
                "because": [{"feature": n, "pushes": "false alarm" if c > 0 else "real", "weight": round(c, 2)} for c, n in parts[:3]]}

    def points(self, features: dict[str, Any]) -> tuple[int, str] | None:
        """What the Verifier adds: at most MAX_POINTS either way, and only from a trusted model."""
        said = self.predict(features)
        if not said or not said["trusted"]:
            return None
        p = said["false_alarm"]
        points = max(-MAX_POINTS, min(MAX_POINTS, round((0.5 - p) * 2 * MAX_POINTS)))
        if not points:
            return None
        because = ", ".join(f"{b['feature'].replace('_', ' ')} ({b['pushes']})" for b in said["because"])
        return points, (f"The false-alarm model, trained on {said['labels']} labelled alerts with a measured precision of {said['precision']}, "
                        f"puts the chance of a false alarm at {round(100 * p)} in 100. Mostly from: {because}.")

    def overview(self) -> dict[str, Any]:
        with self.lock:
            model = dict(self.model) if self.model else None
        if model and model["beta"]:
            model["weights"] = dict(zip(("bias", *FEATURES), (round(b, 3) for b in model["beta"])))
        recent = state.rows(self.store, """SELECT f.alert, f.features, a.rule FROM fp_features f JOIN alerts a ON a.id = f.alert
                                           ORDER BY a.number DESC LIMIT 20""")
        scored = []
        for r in recent:
            said = self.predict(json.loads(r["features"]))
            scored.append({"alert": r["alert"], "rule": r["rule"], "false_alarm": said["false_alarm"] if said else None})
        return {"model": model, "features": FEATURES, "limits": {"min_labels": MIN_LABELS, "min_each": MIN_EACH,
                "min_precision": MIN_PRECISION, "max_points": MAX_POINTS, "min_people": MIN_PEOPLE}, "recent": scored, "every_seconds": self.every,
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}


def prepare(store: Store) -> None:
    with store.lock, store.db:
        store.db.execute("CREATE TABLE IF NOT EXISTS fp_features (alert TEXT PRIMARY KEY, features TEXT NOT NULL, updated REAL NOT NULL)")
