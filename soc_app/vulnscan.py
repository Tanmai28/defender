"""Known vulnerabilities: Trivy compares the packages this project is built from with the public lists of published vulnerabilities.

Trivy (Aqua Security, open source) is a program of its own in `tools/trivy/`, which is never committed; `ASSETS.md` says how to put it there.
This part runs it every SCAN_EVERY seconds and whenever a package list changes. The asset register shows the answer on each software asset.

- Only a file whose SHA-256 is in CHOSEN is ever started. A Trivy that was changed is refused, with the alert DET-120.
- It gets copies of the two package lists in a temporary folder, and an environment without this project's settings, keys or sign-ins.
- It compares on this computer. Only the list of vulnerabilities is downloaded (from Trivy's own address); no package name is sent.
- Every scan also holds CONTROL, two old packages with well-known vulnerabilities. A scan that misses them is not believed: "nothing found"
  means something only from a scanner that finds what is there.
- What it says is untrusted data: ids, names and versions are cleaned, and the titles other people wrote never reach an agent.

Nothing is changed or installed here: moving to a fixed version is a person's work. Not compared: container images (Trivy would first have to
download them), Python and Windows themselves, and packages that are installed without being on a list (supplychain.py names those).
"""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import state
from .detection import DEPENDENCY_RULE
from .supplychain import pins, plain
from .telemetry import Store

ROOT = Path(__file__).resolve().parent.parent
SCAN_EVERY = 6 * 3600        # seconds between scans
LOOK_EVERY = 60              # seconds between looks at whether a list changed
AGAIN_AFTER = 30 * 60        # seconds until a scan that failed is tried again
TIMEOUT = 300                # the first run downloads about 150 MB
STALE = 3 * 86400            # seconds after which a scan, or its list of vulnerabilities, is too old to say that nothing is known
MAX_OUTPUT = 20 * 1024 * 1024
MAX_FOUND = 200
CHOSEN = {"74620b113b62939febd6c6665a211edec41ad9692d5685ec19c474eef3c161a6": "Trivy 0.77.0 for Windows"}
LISTS = {"python": "requirements.txt", "web": "web/package-lock.json"}
CONTROL = {
    "control/requirements.txt": "jinja2==2.4.1\n",
    "control/package-lock.json": json.dumps({"name": "control", "version": "1.0.0", "lockfileVersion": 3, "packages": {
        "": {"name": "control", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}}, "node_modules/lodash": {"version": "4.17.4"}}}),
}
SEVERITY = ("critical", "high", "medium", "low", "unknown")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,59}")
PACKAGE = re.compile(r"[@A-Za-z0-9][A-Za-z0-9._/@-]{0,99}")
NOT_VERSION = re.compile(r"[^A-Za-z0-9.,+_<>=~^ -]")
TEXT = "The scanner {key} is not the file that was chosen: {why}. It was not started."


class ScanError(Exception):
    """The scan gave no answer that can be believed. Its text is shown to people."""


def version(value: Any) -> str:
    return NOT_VERSION.sub("?", str(value or ""))[:60]


def enough(found: list[dict[str, Any]]) -> str:
    """The version from which every vulnerability with a fix is closed: the highest of the fixed versions. Empty when they cannot be compared."""
    fixes = [f.strip() for v in found for f in v["fixed_in"].split(",") if f.strip()]
    if not fixes or not all(re.fullmatch(r"v?\d+(\.\d+)*", f) for f in fixes):
        return ""
    return max(fixes, key=lambda f: [int(n) for n in f.lstrip("v").split(".")])


def read(report: Any) -> dict[str, dict[str, Any]]:
    """Trivy's report by the list it is about: the packages it read, and what is known about them. Anything misshapen is left out."""
    out: dict[str, dict[str, Any]] = {}
    for result in report.get("Results") or [] if isinstance(report, dict) else []:
        if not isinstance(result, dict):
            continue
        here = out.setdefault(str(result.get("Target", "")).replace("\\", "/"), {"packages": set(), "found": []})
        here["packages"] |= {p["Name"] for p in result.get("Packages") or [] if isinstance(p, dict) and isinstance(p.get("Name"), str)}
        for v in result.get("Vulnerabilities") or []:
            if not isinstance(v, dict) or not IDENT.fullmatch(str(v.get("VulnerabilityID", ""))) or not PACKAGE.fullmatch(str(v.get("PkgName", ""))):
                continue
            severity = str(v.get("Severity", "")).lower()
            here["found"].append({"id": v["VulnerabilityID"], "package": v["PkgName"], "version": version(v.get("InstalledVersion")),
                                  "fixed_in": version(v.get("FixedVersion")), "severity": severity if severity in SEVERITY else "unknown",
                                  "title": "".join(c for c in str(v.get("Title") or "") if c.isprintable())[:160]})
    for here in out.values():
        here["found"].sort(key=lambda v: (SEVERITY.index(v["severity"]), v["package"], v["id"]))
    return out


class VulnScan:
    def __init__(self, store: Store, folder: Path | None, detector: Any = None, root: Path = ROOT):
        self.store, self.folder, self.detector, self.root = store, folder, detector, root  # no folder: this part is off
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        self.busy, self.error, self.tried = threading.Lock(), "", 0.0
        state.prepare(store)
        self.last: dict[str, Any] = state.get(store, "vulnscan_last", {})  # the last scan that could be believed, kept over a restart

    # --- Running ---

    def start(self) -> None:
        if self.folder is None:
            return
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=10)

    def _loop(self) -> None:
        self.stopped.wait(30)  # after the start, which has more urgent work
        while not self.stopped.is_set():
            try:
                if self.due():
                    self.step()
            except Exception:  # noqa: BLE001  the next look tries again
                self.errors += 1
            self.stopped.wait(LOOK_EVERY)

    @property
    def tool(self) -> Path | None:
        found = self.folder / "trivy.exe" if self.folder else None
        return found if found and found.is_file() else None

    def _lists(self) -> dict[str, bytes]:
        out = {}
        for ident, name in LISTS.items():
            try:
                out[ident] = (self.root / name).read_bytes()
            except OSError:
                pass
        return out

    def due(self) -> bool:
        if not self.tool or (self.error and time.time() - self.tried < AGAIN_AFTER):
            return False
        prints = {k: hashlib.sha256(v).hexdigest() for k, v in self._lists().items()}
        return prints != self.last.get("prints") or time.time() - state.seconds(self.last["time"]) > SCAN_EVERY

    def step(self) -> dict[str, Any]:
        """One scan. When it cannot be believed, the earlier answer stays, with its own date, and the reason is shown."""
        with self.busy:
            self.tried = time.time()
            try:
                self.last = self._scan()
                self.error = ""
                state.put(self.store, "vulnscan_last", self.last)
            except ScanError as e:
                self.error = str(e)
            except Exception as e:  # noqa: BLE001  a full disk, a file in use
                self.errors += 1
                self.error = f"The scan failed ({type(e).__name__})."
        return self.last

    def _scan(self) -> dict[str, Any]:
        tool = self.tool
        if tool is None:
            raise ScanError("Trivy is not on this computer.")
        name, lists, began = self._chosen(tool), self._lists(), time.time()
        if not lists:
            raise ScanError("There is no package list to compare.")
        home = self.folder / "home"  # an empty home, so that Trivy finds nobody's sign-ins there
        home.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="soc-scan-") as work:
            given = Path(work) / "lists"
            for path, content in [*((LISTS[k], v) for k, v in lists.items()), *((k, v.encode()) for k, v in CONTROL.items())]:
                (given / path).parent.mkdir(parents=True, exist_ok=True)
                (given / path).write_bytes(content)
            renewed, out = True, Path(work) / "report.json"
            code = self._run(tool, home, given, out)
            if code and self._database():  # most likely the list of vulnerabilities could not be renewed: compare with the one that is here
                renewed, code = False, self._run(tool, home, given, out, "--skip-db-update")
            if code:
                raise ScanError("Trivy stopped without an answer. The first scan needs the internet, for the list of vulnerabilities.")
            if not out.is_file() or out.stat().st_size > MAX_OUTPUT:
                raise ScanError("Trivy's answer is missing or too large.")
            try:
                said = read(json.loads(out.read_text(encoding="utf-8")))
            except ValueError:
                raise ScanError("Trivy's answer cannot be read.") from None
        blind = [path for path in CONTROL if not said.get(path, {}).get("found")]
        if blind:
            raise ScanError("Trivy did not find the known vulnerabilities it was tested with, so its answer is not believed.")
        answers = {}
        for ident, content in lists.items():
            here = said.get(LISTS[ident], {"packages": set(), "found": []})
            missed = sorted(self._names(ident, content) - {plain(p) if ident == "python" else p for p in here["packages"]})
            answers[ident] = {"list": LISTS[ident], "compared": len(here["packages"]), "missed": missed[:20], "all": len(here["found"]), "found": here["found"][:MAX_FOUND]}
        return {"time": state.stamp(), "tool": name, "seconds": round(time.time() - began, 1), "database": self._database(), "renewed": renewed,
                "tested": sum(len(said[path]["found"]) for path in CONTROL), "answers": answers,
                "prints": {k: hashlib.sha256(v).hexdigest() for k, v in lists.items()}}

    def _chosen(self, tool: Path) -> str:
        with tool.open("rb") as f:
            found = hashlib.file_digest(f, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else hashlib.sha256(f.read()).hexdigest()
        if found in CHOSEN:
            return CHOSEN[found]
        if self.detector is not None and state.get(self.store, "vulnscan_refused") != found:
            self.detector.raise_in_code(DEPENDENCY_RULE, "package", "trivy.exe", {"component": "soc", "why": "its SHA-256 is another one"}, [], 1, TEXT)
            state.put(self.store, "vulnscan_refused", found)
        raise ScanError("The file tools/trivy/trivy.exe is not the one that was chosen, so it was not started.")

    def _names(self, ident: str, content: bytes) -> set[str]:
        """The packages a list names, read without Trivy, to see whether it left any out."""
        if ident == "python":
            return set(pins(content.decode("utf-8", "replace")))
        try:
            packages = json.loads(content).get("packages", {})
        except (ValueError, AttributeError):
            return set()
        return {p.get("name") or n.rsplit("node_modules/", 1)[-1] for n, p in packages.items() if n and not p.get("link")}

    def _database(self) -> str | None:
        """When the list of vulnerabilities was made."""
        try:
            made = json.loads((self.folder / "cache" / "db" / "metadata.json").read_text(encoding="utf-8"))["UpdatedAt"]
            return state.stamp(state.seconds(re.sub(r"(\.\d{1,6})\d*Z?$", r"\1+00:00", made).replace("Z", "+00:00")))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _run(self, tool: Path, home: Path, given: Path, out: Path, *more: str) -> int:
        env = {k: str(home) for k in ("LOCALAPPDATA", "APPDATA", "USERPROFILE", "HOME", "DOCKER_CONFIG", "TEMP", "TMP")}
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
        command = [str(tool), "fs", "--cache-dir", str(self.folder / "cache"), "--scanners", "vuln", "--include-dev-deps", "--list-all-pkgs", "--offline-scan",
                   "--disable-telemetry", "--skip-version-check", "--quiet", "--format", "json", "--output", str(out), *more, str(given)]
        process = subprocess.Popen(command, cwd=given, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        until = time.time() + TIMEOUT
        while True:
            try:
                return process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                if self.stopped.is_set() or time.time() > until:
                    process.kill()
                    process.wait()
                    raise ScanError("The scan was stopped, as the SOC is stopping." if self.stopped.is_set() else "The scan took too long and was stopped.") from None

    # --- Reading ---

    def about(self, ident: str) -> dict[str, Any]:
        """For the asset register: what is known about one list (`vulnerable`), what keeps the answer from being complete (`unchecked`), and
        by what it was compared (`by`). Cleaned ids, names and versions only: agents read this."""
        answer = self.last.get("answers", {}).get(ident)
        if answer is None:
            why = "this part is off" if self.folder is None else "Trivy is not on this computer (ASSETS.md)" if not self.tool else "the first scan has not finished"
            return {"vulnerable": [], "unchecked": f"Not compared with any public list of known vulnerabilities: {self.error or why + '.'}", "by": ""}
        packages: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for v in answer["found"]:
            packages.setdefault((v["package"], v["version"]), []).append(v)
        vulnerable = []
        for (name, installed), found in packages.items():
            ids = ", ".join(v["id"] for v in found[:3]) + (f" and {len(found) - 3} more" if len(found) > 3 else "")
            fixable, to = sum(bool(v["fixed_in"]) for v in found), enough(found)
            fix = "No fixed version is published yet." if not fixable else f"{fixable} of them can be fixed" if fixable < len(found) else "All can be fixed"
            if fixable:
                fix += f" with version {to} or newer." if to else "; the Known vulnerabilities tab names the version for each."
            vulnerable.append(f"{name} {installed} has {len(found)} known vulnerabilit{'y' if len(found) == 1 else 'ies'}, the worst {found[0]['severity']}: {ids}. {fix}")
        database, problems = self.last.get("database"), []
        old = [what for what, when in (("scan", self.last["time"]), ("list of vulnerabilities", database)) if not when or time.time() - state.seconds(when) > STALE]
        if old:
            problems.append(f"The last {' and the '.join(old)} is too old to say that nothing is known.")
        if hashlib.sha256(self._lists().get(ident, b"")).hexdigest() != self.last["prints"].get(ident):
            problems.append("The package list changed since it was compared; the next scan follows by itself.")
        if answer["missed"]:
            problems.append(f"Trivy did not compare {len(answer['missed'])} of the packages, such as {answer['missed'][0]}.")
        return {"vulnerable": vulnerable, "unchecked": " ".join(problems),
                "by": f"{self.last['tool']} compared {answer['compared']} packages with the public lists of {(database or '?')[:10]}"}

    def overview(self) -> dict[str, Any]:
        return {"on": self.folder is not None, "installed": self.tool is not None, "scanning": self.busy.locked(), "error": self.error, "errors": self.errors,
                "last": {k: v for k, v in self.last.items() if k != "prints"}, "every_seconds": SCAN_EVERY,
                "not_compared": ["container images, which Trivy would first have to download", "Python and Windows themselves"]}
