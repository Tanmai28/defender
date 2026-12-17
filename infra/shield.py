"""The gateway's shield: requests that no customer sends, recognized at the door, before any application sees them.

The SOC needs events to add up before it can judge. The shield needs one request. It knows a small number of things that
are an attack whoever sends them (the list is SIGNATURES), and has two modes:

- watch: the request goes through, and the gateway reports what it saw. This is how it starts.
- stop:  the request is refused, and its sender is refused everything for HOLD_MINUTES. A longer block is the SOC's
         decision, under the plan a person approved.

Only the SOC can change the mode, through the gateway's admin port, and the SOC does so only on a person's yes. The
limits are here in code: an address the SOC names as an established customer is never held, only that one request is
refused; and at most MAX_HOLDS senders are held in ten minutes, so the shield cannot shut the company off by itself.

What the shield reports is its own wording. A password is never read, and nothing a sender wrote is copied into the log
beyond the path, which the gateway logs for every request.
"""

import re
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import parse_qsl, unquote_plus

MODES = ("watch", "stop")
HOLD_MINUTES = 15
MAX_HOLDS = 30  # senders the shield may hold in WINDOW seconds
WINDOW = 600
GUESSES = (8, 30)  # pages that do not exist, and the seconds they count over: nobody mistypes eight addresses in half a minute
SECRET_FIELDS = {"password", "code", "token"}  # never read

# Programs made to find weak points. Each names itself in its requests unless the attacker hides it.
SCANNERS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "dirb", "feroxbuster", "ffuf", "wfuzz", "wpscan",
            "nuclei", "hydra", "medusa", "acunetix", "nessus", "openvas", "arachni", "whatweb", "metasploit")
SCANNER = re.compile(r"(?<![a-z])(" + "|".join(SCANNERS) + r")(?![a-z])")
# Pages for developers that must never answer the internet.
DEVELOPER_PAGES = ("/debug", "/server-status", "/server-info", "/actuator", "/phpinfo.php", "/console", "/_profiler")
SCRIPTS = {".php", ".phtml", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".py", ".sh", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".vbs", ".pl", ".cgi"}
TRAVERSAL = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
INJECTION = tuple(re.compile(p) for p in (
    r"\bunion\b.{0,40}\bselect\b", r"'\s*(or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+", r"\b(sleep|benchmark|pg_sleep)\s*\(\s*\d", r"\bxp_cmdshell\b",
    r";\s*(drop|delete|insert|update)\s", r"<\s*script\b", r"\bjavascript\s*:", r"\bon(error|load|mouseover)\s*=", r"/etc/(passwd|shadow)\b",
    r"\b(cmd\.exe|powershell)\b", r"[;|&`]\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b", r"\$\{\s*jndi\s*:", r"<\?php"))
FILE_NAME = re.compile(rb'filename="([^"\r\n]{0,300})"')

# id: (what it is, in the shield's own words; the weak point of the Portal it covers, if any)
SIGNATURES: dict[str, tuple[str, str]] = {
    "scanner": ("a request from a scanning tool, which named itself", ""),
    "guessing": (f"{GUESSES[0]} requests in {GUESSES[1]} seconds for pages that do not exist", ""),
    "traversal": ("an address that climbs out of its folder with ../", ""),
    "injection": ("text made to be run by a database, a browser or a command line", ""),
    "developer_page": ("a request for a developers' page that must never answer the internet", "W-DEBUG-PAGE"),
    "script_upload": ("an upload of a script", "W-UPLOAD-TYPE"),
    "upload_path": ("an upload whose file name holds a folder, to place the file somewhere else", "W-UPLOAD-NAME"),
}


def plain(text: str) -> str:
    """Text as the application would finally read it: URL encoding undone, also when done twice, in lower case."""
    for _ in range(2):
        text = unquote_plus(text)
    return text.lower()


def content(path: str, query: str, agent: str, kind: str, body: bytes | None) -> str:
    """The signature this request matches, or an empty string. Looks only at the request itself."""
    if SCANNER.search(agent.lower()):
        return "scanner"
    address = plain(path)
    if TRAVERSAL.search(address):
        return "traversal"
    if any(address == p or address.startswith(p + "/") for p in DEVELOPER_PAGES):
        return "developer_page"
    # The query name by name and value by value: read as one text, the & between two fields looks like a command.
    written = [address, *(plain(part) for pair in parse_qsl(query, keep_blank_values=True) for part in pair)]
    if body and kind.startswith("multipart/form-data"):
        for raw in FILE_NAME.findall(body):
            name = plain(raw.decode("utf-8", "replace"))
            if "/" in name or "\\" in name:
                return "upload_path"
            if "." in name and "." + name.rsplit(".", 1)[1] in SCRIPTS:
                return "script_upload"
            written.append(name)
    elif body and kind.startswith("application/x-www-form-urlencoded"):
        written += [v.lower() for k, v in parse_qsl(body.decode("utf-8", "replace")) if k.lower() not in SECRET_FIELDS]
    if any(TRAVERSAL.search(w) for w in written[1:]):
        return "traversal"
    if any(p.search(w) for w in written for p in INJECTION):
        return "injection"
    return ""


class Shield:
    """The mode, whom never to hold, and what was counted. The gateway's Enforcement keeps the holds themselves."""

    def __init__(self, saved: dict[str, Any]):
        self.mode: str = saved.get("mode") if saved.get("mode") in MODES else "watch"
        self.trusted: set[str] = set(saved.get("trusted", []))
        self.not_found: dict[str, deque[float]] = defaultdict(deque)
        self.holds: deque[float] = deque()
        self.counts = {"recognized": 0, "refused": 0, "senders_held": 0}  # since the gateway started

    def saved(self) -> dict[str, Any]:
        return {"mode": self.mode, "trusted": sorted(self.trusted)}

    def status(self) -> dict[str, Any]:
        return {"mode": self.mode, "trusted": len(self.trusted), "hold_minutes": HOLD_MINUTES, "max_holds": MAX_HOLDS, "window_minutes": WINDOW // 60,
                "counts": dict(self.counts), "signatures": [{"id": i, "what": what, "covers": covers} for i, (what, covers) in SIGNATURES.items()]}

    def guessed(self, address: str) -> bool:
        """Count a page that did not exist. True when this sender has now asked for too many."""
        now, seen = time.time(), self.not_found[address]
        seen.append(now)
        while seen and seen[0] < now - GUESSES[1]:
            seen.popleft()
        if len(seen) < GUESSES[0]:
            return False
        seen.clear()
        return True

    def may_hold(self, address: str) -> str:
        """Why this sender is not held, or an empty string when it is. Counts the hold."""
        if address in self.trusted:
            return "an established customer is never held without a person"
        now = time.time()
        while self.holds and self.holds[0] < now - WINDOW:
            self.holds.popleft()
        if len(self.holds) >= MAX_HOLDS:
            return f"the shield already held {MAX_HOLDS} senders in {WINDOW // 60} minutes, which is its limit"
        self.holds.append(now)
        return ""
