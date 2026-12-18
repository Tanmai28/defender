"""The packages of a protected application: found in its folder, compared with the published vulnerabilities, and patched with a person's yes.

A person gives the application's folder. Its lists of packages are read: requirements.txt (Python) and package-lock.json or package.json (npm).
When a person asks for it, their names and versions, and nothing else, are sent to OSV (https://osv.dev, a public database run by Google), which answers
with the known vulnerabilities and the versions that fix them.

A fix for a Python package is written into requirements.txt itself, after a person's yes: the old file is kept beside the SOC's other evidence, and the new version is
asked about again, so that the fix is proven before it is believed. Changing the list does not install anything: the application's owner installs and
restarts, and the page says with which command. For npm only that command is shown, because its lock file must be written by npm itself.
"""

import json
import re
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .wire import ConnectorError, Http

OSV = "https://api.osv.dev/v1"
MAX_PACKAGES = 1000
MAX_DETAILS = 80
SKIP = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__", "site-packages"}
PINNED = re.compile(r"^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([0-9][^\s;#\\]*)(.*)$")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+!_-]{0,40}")
LEVELS = ("low", "medium", "high", "critical")


def lists(folder: Path) -> list[Path]:
    """The lists of packages in an application's folder, at most two folders deep."""
    found = []
    for depth in ("", "*/", "*/*/"):
        for name in ("requirements.txt", "package-lock.json", "package.json"):
            found += [p for p in folder.glob(depth + name) if p.is_file() and not SKIP & set(p.relative_to(folder).parts) and p.stat().st_size < 20_000_000]
    locked = {p.parent for p in found if p.name == "package-lock.json"}
    return [p for p in found if not (p.name == "package.json" and p.parent in locked)][:20]


def read(file: Path) -> list[dict[str, str]]:
    """The packages one list names in an exact version. A range says nothing about what is installed, so it is left out."""
    if file.name == "requirements.txt":
        rows = [PINNED.match(line) for line in file.read_text(encoding="utf-8-sig", errors="replace").splitlines()]
        return [{"name": m[2], "version": m[4], "ecosystem": "PyPI"} for m in rows if m]
    try:
        said = json.loads(file.read_text(encoding="utf-8-sig", errors="replace"))
    except (ValueError, RecursionError):
        return []
    found = {}
    if file.name == "package-lock.json":
        for where, about in (said.get("packages") or {}).items() if isinstance(said, dict) else ():
            if where and isinstance(about, dict) and isinstance(about.get("version"), str) and not about.get("link"):
                name = about.get("name") or where.rsplit("node_modules/", 1)[-1]
                found[name, about["version"]] = None
        for name, about in (said.get("dependencies") or {}).items() if isinstance(said, dict) and not found else ():  # npm 6 and older
            if isinstance(about, dict) and isinstance(about.get("version"), str):
                found[name, about["version"]] = None
    elif isinstance(said, dict):
        for part in ("dependencies", "devDependencies"):
            for name, version in (said.get(part) or {}).items() if isinstance(said.get(part), dict) else ():
                if isinstance(version, str) and re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", version):
                    found[name, version] = None
    return [{"name": n, "version": v, "ecosystem": "npm"} for n, v in found if re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", n)]


def order(version: str) -> tuple:
    """For comparing versions: numbers as numbers, and a version before its release (rc, beta) below the release."""
    main = re.split(r"[-+]|(?<=\d)(?=(?:a|b|rc|dev|alpha|beta)\d*)", version, maxsplit=1)
    numbers = [int(n) if n.isdecimal() else 0 for n in re.split(r"[._]", main[0])]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return (*numbers, -1) if len(main) > 1 and main[1] else (*numbers, 0) if numbers else (0,)


def _fixed(vuln: dict[str, Any], name: str, version: str) -> str:
    """The first version after ours that this vulnerability is fixed in."""
    plain = lambda n: re.sub(r"[-_.]+", "-", str(n)).lower()  # noqa: E731
    found = [e["fixed"] for a in vuln.get("affected", []) if plain((a.get("package") or {}).get("name")) == plain(name)
             for r in a.get("ranges", []) if r.get("type") != "GIT" for e in r.get("events", []) if VERSION.fullmatch(str(e.get("fixed", "")))]
    later = [f for f in found if order(f) > order(version)]
    return min(later, key=order) if later else ""


def ask(packages: list[dict[str, str]], http: Http | None = None) -> list[dict[str, Any]]:
    """Each vulnerable package with its vulnerabilities and the version that fixes all of them. Raises ConnectorError when OSV does not answer."""
    http, packages = http or Http(), packages[:MAX_PACKAGES]
    if not packages:
        return []
    got = http.send("POST", OSV + "/querybatch", body={"queries": [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
                                                                  for p in packages]}).json().get("results", [])
    if len(got) != len(packages):
        raise ConnectorError("OSV did not answer for every package, so its answer is not used.")
    hits = [(p, [v["id"] for v in (r or {}).get("vulns", []) if re.fullmatch(r"[\w.-]{3,60}", str(v.get("id")))]) for p, r in zip(packages, got)]
    wanted = list(dict.fromkeys(i for _, ids in hits for i in ids))[:MAX_DETAILS]
    with ThreadPoolExecutor(8) as pool:
        details: dict[str, dict[str, Any]] = dict(zip(wanted, pool.map(lambda i: http.send("GET", f"{OSV}/vulns/{i}").json(), wanted)))
    out = []
    for p, ids in hits:
        seen, vulns = set(), []
        for i in ids:
            if (d := details.get(i)) is None or d.get("withdrawn"):
                continue
            names = {i, *map(str, d.get("aliases", []))}
            if names & seen:
                continue  # the same vulnerability under another database's number
            seen |= names
            level = str((d.get("database_specific") or {}).get("severity", "")).lower().replace("moderate", "medium")
            vulns.append({"id": next((n for n in sorted(names) if n.startswith("CVE-")), i), "what": str(d.get("summary") or d.get("details") or "")[:160],
                          "severity": level if level in LEVELS else "not rated", "fixed": _fixed(d, p["name"], p["version"])})
        if vulns:
            fixes = [v["fixed"] for v in vulns]
            out.append({**p, "vulnerabilities": vulns, "unread": sum(i not in details for i in ids), "fix": max(fixes, key=order) if all(fixes) else ""})
    return out


def command(package: dict[str, Any]) -> str:
    return f"npm install {package['name']}@{package['fix']}" if package["ecosystem"] == "npm" else "python -m pip install -r requirements.txt"


def fix(file: Path, name: str, version: str, fixed: str, keep: Path, http: Http | None = None) -> dict[str, str]:
    """Write one fixed version into a requirements.txt, proven first and kept undoable. Raises ValueError with words for a person."""
    if file.name != "requirements.txt":
        raise ValueError("Only a requirements.txt is changed here. For npm, run the command that is shown.")
    if not VERSION.fullmatch(fixed) or order(fixed) <= order(version):
        raise ValueError("There is no fixed version to write.")
    if left := ask([{"name": name, "version": fixed, "ecosystem": "PyPI"}], http):
        raise ValueError(f"{name} {fixed} has known vulnerabilities of its own ({left[0]['vulnerabilities'][0]['id']}), so it is not written.")
    raw = file.read_bytes()
    lines, done = raw.decode("utf-8").splitlines(keepends=True), 0
    for i, line in enumerate(lines):
        if (m := PINNED.match(line.rstrip("\r\n"))) and m[2] == name and m[4] == version:
            if "--hash" in m[5] or m[5].rstrip().endswith("\\"):
                raise ValueError("This list pins each file by its hash, so its owner must renew it with their own tool.")
            lines[i] = f"{m[1]}{m[2]}{m[3] or ''}=={fixed}{m[5]}" + line[len(line.rstrip("\r\n")):]
            done += 1
    if not done:
        raise ValueError("The list has changed since it was read. Check the packages again.")
    keep.mkdir(parents=True, exist_ok=True)
    copy = keep / f"requirements-{time.strftime('%Y%m%dT%H%M%S')}-{name}.txt"
    shutil.copyfile(file, copy)
    part = file.with_suffix(".txt.part")
    part.write_bytes("".join(lines).encode("utf-8"))
    part.replace(file)
    return {"file": str(file), "before": f"{name}=={version}", "after": f"{name}=={fixed}", "copy": str(copy)}
