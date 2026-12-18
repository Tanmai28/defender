"""Sends incident messages to a phone through ntfy.

Anyone who knows a topic's name on the public ntfy.sh server can read it. So messages carry
only the alert ID, severity and what to do: never hosts, accounts, log text or AI output.
"""

import json
import os
import re
import secrets
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

PRIORITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}


@dataclass(frozen=True)
class Ntfy:
    topic: str
    server: str = "https://ntfy.sh"
    label: str = ""  # such as "DEMO", shown at the start of the title

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.topic):
            raise ValueError("A topic may contain only letters, digits, _ and -, up to 64 characters.")
        if not self.server.startswith(("https://", "http://")):
            raise ValueError("The server must start with https:// or http://")

    def send(self, title: str, message: str, severity: str = "medium") -> None:
        """Raises OSError if the message could not be delivered to the ntfy server."""
        body = {"topic": self.topic, "title": f"{self.label} {title}".strip(), "message": message,
                "priority": PRIORITY[severity], "tags": ["rotating_light"]}
        headers = {"Content-Type": "application/json"}
        if token := os.environ.get("NTFY_TOKEN"):  # only for servers that require sign-in
            if not self.server.startswith("https://") and urllib.parse.urlsplit(self.server).hostname not in ("127.0.0.1", "localhost", "::1"):
                raise ValueError("NTFY_TOKEN is sent only over https, or to this computer.")
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.server, json.dumps(body).encode(), headers, method="POST")
        with urllib.request.urlopen(request, timeout=10):
            pass


def load(path: Path, label: str = "") -> Ntfy | None:
    """The saved settings, or None if ntfy has not been set up."""
    return Ntfy(**json.loads(path.read_text(encoding="utf-8")), label=label) if path.exists() else None


def save(path: Path, topic: str | None, server: str) -> Ntfy:
    """Save the topic, making up a hard-to-guess one if none is given."""
    settings = Ntfy(topic or f"soc-{secrets.token_hex(8)}", server.rstrip("/"))
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"topic": settings.topic, "server": settings.server}), encoding="utf-8")
    return settings
