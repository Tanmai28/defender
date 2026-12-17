"""The supply-chain check: the packages and images the SOC runs on are the ones that were chosen, and nobody changed them since.

`requirements.txt` names every Python package with its exact version and the SHA-256 of each file it may be installed from, so `pip
install --require-hashes` (setup.ps1) refuses anything else. That covers the moment of installing. This check covers the time after it,
every CHECK_EVERY seconds, in code and without the network:

- each pinned package is installed, in the pinned version, and each of its files still has the hash its own installation recorded;
- what is installed beside them is named, as nobody chose it;
- each package of the web build's lock file carries an integrity hash, and each container image is named by its digest.

A package in another version, or a file changed after it was installed, is DET-120. The rest is shown on the Readiness page as work for
a person. Its limits: whoever can change a package's files can also change the record of their hashes beside them, and a package that
was already bad when it was chosen passes. Nothing is changed or installed here.
"""

import base64
import hashlib
import importlib.metadata as metadata
import json
import re
import threading
from pathlib import Path
from typing import Any

from . import state
from .detection import DEPENDENCY_RULE
from .telemetry import Store

ROOT = Path(__file__).resolve().parent.parent
CHECK_EVERY = 900
PIN = re.compile(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)\s*(?:;\s*([^\\]+?))?\s*(?:\\|$)")
IMAGE = re.compile(r"^\s*image:\s*(\S+)", re.M)
BESIDE = {"pip", "setuptools", "wheel"}  # what a virtual environment itself brings
TEXT = "The Python package {key} is not what was chosen: {why}. A changed dependency runs with everything the SOC may do."


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(text: str) -> dict[str, dict[str, Any]]:
    """The packages of a requirements file: version, how many hashes, and the condition under which each is needed."""
    found: dict[str, dict[str, Any]] = {}
    for line in text.replace("\\\n", "\\ ").splitlines():
        if match := PIN.match(line.strip()):
            found[plain(match[1])] = {"name": match[1], "version": match[2], "only_if": (match[3] or "").strip(), "hashes": line.count("--hash=sha256:")}
    return found


def changed_files(package: metadata.Distribution, most: int = 5) -> list[str]:
    """Files of an installed package that no longer have the hash recorded when it was installed, or are gone."""
    bad = []
    for file in package.files or []:
        if file.hash is None or file.hash.mode != "sha256":
            continue  # compiled files and the record itself carry none
        try:
            found = base64.urlsafe_b64encode(hashlib.sha256(Path(file.locate()).read_bytes()).digest()).rstrip(b"=").decode()
        except OSError:
            found = ""
        if found != file.hash.value:
            bad.append(str(file).replace("\\", "/")[:120])
            if len(bad) >= most:
                break
    return bad


class SupplyChain:
    def __init__(self, store: Store, detector: Any = None, root: Path = ROOT, every: float = CHECK_EVERY, installed: Any = None):
        self.store, self.detector, self.root, self.every = store, detector, root, every
        self.installed = installed or metadata.distributions  # replaceable in tests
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
        self.stopped.wait(20)  # after the start, which has more urgent work
        while not self.stopped.is_set():
            try:
                self.step()
            except Exception:  # noqa: BLE001  the next check tries again
                self.errors += 1
            self.stopped.wait(self.every)

    def _read(self, name: str) -> str:
        try:
            return (self.root / name).read_text(encoding="utf-8")
        except OSError:
            return ""

    def step(self) -> dict[str, Any]:
        wanted, problems, items = pins(self._read("requirements.txt")), [], []
        here = {}
        for package in self.installed():
            here.setdefault(plain(package.metadata["Name"] or ""), package)
        for name, pin in wanted.items():
            if not pin["hashes"]:
                items.append(f"{pin['name']} is pinned without a hash.")
            package = here.get(name)
            if package is None:
                if not pin["only_if"]:
                    items.append(f"{pin['name']} is pinned and not installed.")
                continue
            if package.version != pin["version"]:
                problems.append({"package": pin["name"], "why": f"version {package.version} is installed, {pin['version']} was chosen"})
            elif bad := changed_files(package):
                problems.append({"package": pin["name"], "why": f"{len(bad)} file(s) changed after it was installed, such as {bad[0]}"})
            if self.stopped.is_set():
                return self.last
        if not wanted:
            items.append("No Python package is pinned to an exact version.")
        items += [f"{here[n].metadata['Name']} is installed and nobody chose it." for n in sorted(set(here) - set(wanted) - BESIDE - {""})]
        web = self._web(items)
        images = self._images(items)
        told = set(state.get(self.store, "supply_told", []))
        now = {f"{p['package']}: {p['why']}" for p in problems}
        for p in problems:
            if f"{p['package']}: {p['why']}" not in told and self.detector is not None:
                self.detector.raise_in_code(DEPENDENCY_RULE, "package", p["package"], {"component": "soc", "why": p["why"]}, [], 1, TEXT)
        if now != told:
            state.put(self.store, "supply_told", sorted(now))
        self.last = {"time": state.stamp(), "problems": problems, "items": items[:40], "packages": len(wanted), "web_packages": web, "images": images}
        return self.last

    def _web(self, items: list[str]) -> int:
        try:
            packages = json.loads(self._read("web/package-lock.json") or "{}").get("packages", {})
        except ValueError:
            items.append("web/package-lock.json cannot be read.")
            return 0
        fetched = {n: p for n, p in packages.items() if n and not p.get("link")}
        items += [f"{n.removeprefix('node_modules/')} in web/package-lock.json has no integrity hash." for n, p in fetched.items() if not p.get("integrity")][:10]
        return len(fetched)

    def _images(self, items: list[str]) -> int:
        count = 0
        for file in sorted(self.root.glob("infra/**/docker-compose*.yml")):
            for image in IMAGE.findall(self._read(file.relative_to(self.root).as_posix())):
                count += 1
                if "@sha256:" not in image:
                    items.append(f"The image {image} in {file.relative_to(self.root).as_posix()} is not pinned by its digest.")
        return count

    def overview(self) -> dict[str, Any]:
        return {"last": self.last, "every_seconds": self.every, "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
