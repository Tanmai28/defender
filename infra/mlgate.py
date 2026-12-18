"""The model in front of the SOC: it reads each request at the gateway and predicts an attack before an application or the SOC sees it.

The shield (shield.py) knows fixed signs of an attack. This model learned from many examples what path traversal, cross-site scripting and
SQL injection look like, so it also recognizes forms nobody wrote a sign for. It is Kit-1 Lite, a public model under the MIT licence
(infra/model/README.md); nobody trained anything here. It runs inside the gateway, in about two milliseconds, and sends nothing anywhere.

It has the same two modes as the shield, and a person chooses (soc_app/response.py):

- watch: the request goes through and the prediction is reported. This is how it starts.
- stop:  a request the model is nearly certain about (STOP_AT) is refused. One it only suspects (REPORT_AT) still goes through and is
         reported, so the SOC judges it. The sender is not held: a prediction closes one door, it does not judge a person.

If NumPy or the model is missing or changed, the gateway works on without it and says so: the model is an extra filter, never the
only one. What it predicts is its own wording: nothing a sender wrote is copied into the log beyond the path.
"""

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote_plus

FOLDER = Path(__file__).resolve().parent / "model"
FILES = {"kit1_lite.npz": "1290af06bcc2d8879e7a401697dc711e43b75ee4bc5b59daa80c9522bd04897b",
         "kit1_lite_vocab.json": "e799e3740292e647c15be6b315d26f724189c7a3b2cd28babdfe266ffc105162"}
NAME = "Kit-1 Lite"
REPORT_AT, STOP_AT = 0.90, 0.99
MODES = ("watch", "stop")
WINDOW, STEP, MOST = 200, 150, 3000  # the model reads 200 characters at a time; longer text is read in overlapping pieces, up to MOST characters
SECRET = ("pass", "pwd", "secret", "token", "code", "otp", "pin", "card", "cvv")  # fields whose values are never read
FIELDS, PIECES = 40, 60  # fields read of one body, and pieces of text read of one request, so that a huge request cannot slow the gateway
ELEMENT = re.compile(r"<([\w:.-]{1,60})[^<>]{0,200}>[^<]{0,2000}</\1>")
WHAT = {"traversal": "a path that climbs out of its folder", "xss": "a script for another visitor's browser", "sqli": "a command for the database"}


class NoModel(Exception):
    """The model cannot be used here. The text says why, for people."""


def plain(text: str) -> str:
    for _ in range(2):
        text = unquote_plus(text, errors="replace")
    return text


def _secret(name: str) -> bool:
    return any(s in name.lower() for s in SECRET)


def fields(kind: str, body: bytes | None) -> list[str]:
    """What a form, a JSON or an XML body says: all of it, then each field by itself, without the values of secret fields. Other bodies
    (files, scripts) are not what the model learned from, and are not read."""
    if not body or len(body) > 100_000:
        return []
    found: list[str] = []
    if kind.startswith("application/x-www-form-urlencoded"):
        found = [f"{k}={v}" for k, v in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)[:FIELDS] if not _secret(k)]
    elif "json" in kind:
        def walk(value: Any, name: str = "", depth: int = 0) -> None:
            if len(found) >= FIELDS or depth > 6 or _secret(name):
                return
            if isinstance(value, dict):
                for k, v in value.items():
                    walk(v, str(k), depth + 1)
            elif isinstance(value, list):
                for v in value[:20]:
                    walk(v, name, depth + 1)
            elif isinstance(value, str):
                found.append(f"{name}={value}")
        try:
            walk(json.loads(body))
        except (ValueError, RecursionError):
            return []
    elif "xml" in kind:
        return [ELEMENT.sub(lambda m: "" if _secret(m[1]) else m[0], body.decode("utf-8", "replace"))]
    return ["&".join(found), *found] if len(found) > 1 else found


class Model:
    def __init__(self, folder: Path = FOLDER):
        try:
            import numpy as np  # here, so that the gateway starts without it
        except ImportError:
            raise NoModel("NumPy is not installed. Run setup.ps1 again.") from None
        raw = {}
        for name, wanted in FILES.items():
            try:
                raw[name] = (folder / name).read_bytes()
            except OSError:
                raise NoModel(f"{name} is missing from infra/model.") from None
            if hashlib.sha256(raw[name]).hexdigest() != wanted:
                raise NoModel(f"{name} is not the file that was chosen, so it is not opened.")
        self.np = np
        with np.load(folder / "kit1_lite.npz", allow_pickle=False) as data:
            self.data = {k: data[k] for k in data.files}
        vocabulary = json.loads(raw["kit1_lite_vocab.json"])
        self.letters, self.labels = vocabulary["char_to_int"], vocabulary["label_names"]
        if vocabulary["max_len"] != WINDOW or "safe" not in self.labels:
            raise NoModel("The model's files do not fit together.")
        self.kernels = [(self.data[f"conv{i}_w"], self.data[f"conv{i}_b"]) for i in range(4)]
        self.lock = threading.Lock()

    def read(self, texts: list[str]) -> Any:
        """For each text, how likely the model holds each label."""
        np = self.np
        ids = np.zeros((len(texts), WINDOW), dtype=np.int64)
        for row, text in enumerate(texts):
            known = [self.letters.get(c, 1) for c in text[:WINDOW]]
            ids[row, :len(known)] = known
        embedded, found = self.data["embedding"][ids], []
        for weights, bias in self.kernels:
            size = weights.shape[2]
            padded = np.pad(embedded, ((0, 0), (size // 2, size // 2), (0, 0)))
            length = min(padded.shape[1] - size + 1, WINDOW)
            out = np.zeros((len(texts), length, weights.shape[0]), dtype=np.float32)
            for j in range(size):
                out += padded[:, j:j + length, :] @ weights[:, :, j].T
            found.append(np.maximum(out + bias, 0).max(1))
        scores = np.concatenate(found, 1) @ self.data["fc_w"].T + self.data["fc_b"]
        scores = np.exp(scores - scores.max(1, keepdims=True))
        return scores / scores.sum(1, keepdims=True)

    def predict(self, path: str, query: str, kind: str = "", body: bytes | None = None) -> tuple[str, float]:
        """What this request most likely is, and how sure the model is that it is an attack (0 to 1)."""
        pieces: list[str] = []
        for text in (plain(path + ("?" + query if query else "")), *("/?" + plain(said) for said in fields(kind, body))):
            pieces += [text[i:i + WINDOW] for i in range(0, min(len(text), MOST), STEP)] if len(text) > WINDOW else [text]
        pieces = list(dict.fromkeys(pieces))[:PIECES]
        with self.lock:
            scores = self.read(pieces)
        safe = self.labels.index("safe")
        worst = max(range(len(scores)), key=lambda i: 1 - scores[i][safe])
        attack = {name: float(scores[worst][i]) for i, name in enumerate(self.labels) if i != safe}
        return max(attack, key=attack.__getitem__), float(1 - scores[worst][safe])


class Gate:
    """The model, its mode and what it did since the gateway started."""

    def __init__(self, saved: dict[str, Any], folder: Path = FOLDER):
        self.mode: str = saved.get("mode") if saved.get("mode") in MODES else "watch"
        self.counts = {"read": 0, "reported": 0, "refused": 0}
        self.spent = 0.0
        self.model: Model | None = None
        self.problem = ""
        try:
            self.model = Model(folder)
            self.model.read(["/"])  # the first use is slow: not for a visitor
        except NoModel as e:
            self.problem = str(e)
        except Exception as e:  # noqa: BLE001  a broken file must not stop the gateway
            self.problem = f"The model could not be opened ({type(e).__name__})."

    def predict(self, path: str, query: str, kind: str = "", body: bytes | None = None) -> tuple[str, float] | None:
        """The prediction for a request worth reporting, or None."""
        if self.model is None:
            return None
        started = time.perf_counter()
        try:
            label, sure = self.model.predict(path, query, kind, body)
        except Exception as e:  # noqa: BLE001  one strange request must not stop the gateway
            self.problem = f"The last request could not be read ({type(e).__name__})."
            return None
        self.counts["read"] += 1
        self.spent += time.perf_counter() - started
        return (label, sure) if sure >= REPORT_AT else None

    def saved(self) -> dict[str, Any]:
        return {"mode": self.mode}

    def status(self) -> dict[str, Any]:
        return {"name": NAME, "mode": self.mode, "ready": self.model is not None, "problem": self.problem, "counts": dict(self.counts),
                "ms": round(1000 * self.spent / self.counts["read"], 2) if self.counts["read"] else None,
                "report_at": REPORT_AT, "stop_at": STOP_AT, "labels": WHAT}
