"""The repository self-scan: real secrets in the project's own files, where a commit or a copy would publish them.

An AI-driven attacker looks for keys in code and repositories first (ARTEX: secrets in repositories). Every REPO_EVERY seconds,
in code, the SOC reads the project's text files and looks for what a real key looks like. It never reads the places where
secrets are kept on purpose and must stay unread: `.env` files, `local/`, `runs/`, and it skips tools and builds (`.git`,
`.venv`, `node_modules`, `web/dist`) and the tests, whose secrets are made up.

A finding is an alert, DET-117, with the file, the line and the kind of secret, and a short fingerprint of the value so that the
same secret is reported once. The value itself is never stored, logged or shown. Nothing is changed: moving a key out of the code
and replacing it is a person's work.
"""

import hashlib
import math
import os
import re
import threading
from collections import Counter
from pathlib import Path
from typing import Any

from . import state
from .detection import REPO_SECRET_RULE
from .telemetry import Store

REPO_EVERY = 600        # seconds between scans
ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "runs", "local", "tests", "__pycache__", ".claude", "site-packages"}
SKIP_NAMES = re.compile(r"^\.env", re.I)  # .env, .env.local, .env.example: never opened
SUFFIXES = {".py", ".js", ".jsx", ".ts", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".md", ".txt", ".ps1", ".sh", ".html", ".css", ".conf"}
MAX_BYTES = 512 * 1024
MAX_FILES = 3000
KINDS = (
    ("an Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("an OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}")),
    ("a GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("an AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("a Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}")),
    ("a private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("a password or key in a setting", re.compile(r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['\"]([A-Za-z0-9/+_\-]{16,})['\"]")),
)
PLACEHOLDER = re.compile(r"(?i)your|example|changeme|placeholder|dummy|xxxx|test|sample|fake|redacted")
REPO_TEXT = ("{key} holds {kind} on line {line}. Whoever gets a copy of the project can use it. Found by the SOC's repository scan; the value "
             "is not shown here.")


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def scan(root: Path = ROOT) -> list[dict[str, Any]]:
    """Every likely real secret in the project's text files: file, line, kind and fingerprint, never the value."""
    found, files, paths = [], 0, []
    for folder, dirs, names in os.walk(root):  # skipped folders are never entered
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".") or d == ".github")
        paths += [Path(folder) / n for n in sorted(names) if not SKIP_NAMES.match(n) and Path(n).suffix.lower() in SUFFIXES]
    for path in paths:
        rel = path.relative_to(root)
        files += 1
        if files > MAX_FILES:
            break
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for kind, pattern in KINDS:
                match = pattern.search(line)
                if not match:
                    continue
                value = match.group(1) if pattern.groups else match.group(0)
                if PLACEHOLDER.search(value) or (kind.startswith("a password") and _entropy(value) < 3.5):
                    continue
                found.append({"file": rel.as_posix(), "line": number, "kind": kind, "fingerprint": hashlib.sha256(value.encode()).hexdigest()[:12]})
                break
    return found


class RepoScan:
    def __init__(self, store: Store, detector: Any = None, root: Path = ROOT, every: float = REPO_EVERY):
        self.store, self.detector, self.root, self.every = store, detector, root, every
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.last: dict[str, Any] = {}
        state.prepare(store)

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
                self.step()
            except Exception:  # noqa: BLE001  the next scan tries again
                self.errors += 1
            self.stopped.wait(self.every)

    def step(self) -> list[dict[str, Any]]:
        findings = scan(self.root)
        told = set(state.get(self.store, "repo_secrets_told", []))
        for f in findings:
            key = f"{f['file']}#{f['fingerprint']}"
            if key in told:
                continue
            told.add(key)
            if self.detector is not None:
                self.detector.raise_in_code(REPO_SECRET_RULE, "file", f["file"], {"component": "soc", "kind": f["kind"], "line": f["line"]}, [], 1,
                                            REPO_TEXT)
        state.put(self.store, "repo_secrets_told", sorted(told)[-500:])
        self.last = {"time": state.stamp(), "findings": findings}
        return findings

    def overview(self) -> dict[str, Any]:
        return {"last": self.last, "every_seconds": self.every, "skipped": sorted(SKIP_DIRS | {".env*"}),
                "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
