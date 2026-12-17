"""The egress watch: what it means that one of the company's services connected out.

The sensor inside each service (infra/netwatch.py) reports where it connected. Here, in code, each report is put into one of five kinds:

- a place that exists to catch what is sent to it, a paste or file-drop site, a tunnel, or a chat service's bot and webhook addresses:
  DET-122. No company service talks to these, and they are how stolen data and an attacker's own alerts leave (ARTEX: exfiltration
  through capture services and chat).
- a public DNS resolver, or any DNS sent past the company's own resolver: DET-121. Data can leave inside the names that are asked for.
- a host on the indicator feed: DET-119.
- anywhere else: DET-116, as for the connections read from the operating system (soc_app/assets.py).
A resolver the company itself runs is left alone only when a person named its address in DNS_ALLOWED.

The lists below hold services anyone can use, with the reason each is here. They are about the service, not about an attack tool.
"""

import json
import os
import threading
from typing import Any

from . import state
from .detection import DNS_RULE, DROP_RULE, EGRESS_RULE, INDICATOR_RULE
from .telemetry import Store

EVERY = 2.0
CAPTURE = ("webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "requestcatcher.com", "beeceptor.com", "hookbin.com", "mockbin.org", "interact.sh",
           "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "burpcollaborator.net", "oastify.com", "dnslog.cn", "canarytokens.com")
DROP = ("pastebin.com", "paste.ee", "dpaste.org", "dpaste.com", "hastebin.com", "ghostbin.com", "rentry.co", "transfer.sh", "file.io", "0x0.st", "gofile.io", "temp.sh",
        "catbox.moe", "anonfiles.com", "bashupload.com", "gist.githubusercontent.com", "mega.nz", "mega.co.nz")
TUNNEL = ("ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok.com", "trycloudflare.com", "serveo.net", "localhost.run", "loca.lt", "localtunnel.me", "bore.pub", "pagekite.me",
          "portmap.io", "playit.gg")
CHAT = ("api.telegram.org", "discord.com", "discordapp.com", "hooks.slack.com", "slack.com", "webhook.office.com", "logic.azure.com", "chat.googleapis.com", "ntfy.sh",
        "api.pushover.net", "matrix.org", "api.whatsapp.com", "graph.facebook.com")
KINDS = (("a request-capture service", CAPTURE), ("a paste or file-drop service", DROP), ("a tunnel service", TUNNEL), ("a chat or push service", CHAT))
RESOLVERS = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
             "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard", "77.88.8.8": "Yandex", "114.114.114.114": "114DNS",
             "223.5.5.5": "AliDNS", "223.6.6.6": "AliDNS", "119.29.29.29": "DNSPod", "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
             "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google", "2620:fe::fe": "Quad9"}
OVER_HTTPS = {"cloudflare-dns.com": "Cloudflare", "one.one.one.one": "Cloudflare", "dns.google": "Google", "dns.quad9.net": "Quad9", "doh.opendns.com": "OpenDNS",
              "dns.adguard-dns.com": "AdGuard", "dns.nextdns.io": "NextDNS", "doh.pub": "DNSPod", "dns.alidns.com": "AliDNS"}
DROP_TEXT = "The company's service {service} connected to {key}: {kind_of_place}. No service here has a reason to. Data and an attacker's own alerts leave this way."
DNS_TEXT = "The company's service {service} asked {key} for names itself ({resolver}), past the company's own resolver. Data can leave inside the names asked for."
FEED_TEXT = "The company's service {service} connected to {key}, a host listed as an attack tool's by {listed_by}."
OTHER_TEXT = "The company's service {service} connected out to {key}. No service here is declared to connect out. Data leaves a company this way."


def under(host: str, names: tuple[str, ...] | dict[str, str]) -> str:
    """The listed name this host is, or is below; empty when none."""
    return next((n for n in names if host == n or host.endswith("." + n)), "")


def judge(host: str, address: str, port: int, allowed: frozenset[str] = frozenset(), marks: dict[str, Any] | None = None) -> tuple[dict[str, Any], str, dict[str, str]] | None:
    """What one place is: the rule, its text, and the words to fill in. None for a resolver a person allowed."""
    for kind, names in KINDS:
        if under(host, names):
            return DROP_RULE, DROP_TEXT, {"kind_of_place": kind}
    if marks and (mark := marks.get(under(host, tuple(marks)))):
        return INDICATOR_RULE, FEED_TEXT, {"listed_by": str(mark["source"])}
    if port in (53, 853) or address in RESOLVERS or under(host, OVER_HTTPS):
        if address in allowed and port in (53, 853):
            return None
        who = RESOLVERS.get(address) or OVER_HTTPS.get(under(host, OVER_HTTPS))
        return DNS_RULE, DNS_TEXT, {"resolver": f"a public resolver of {who}" if who else f"DNS on port {port}"}
    return EGRESS_RULE, OTHER_TEXT, {}


class Egress:
    def __init__(self, store: Store, detector: Any = None, feed: Any = None, every: float = EVERY):
        self.store, self.detector, self.feed, self.every = store, detector, feed, every
        self.allowed = frozenset(a.strip() for a in os.environ.get("DNS_ALLOWED", "").split(",") if a.strip())
        self.stopped, self.thread, self.errors = threading.Event(), None, 0
        state.prepare(store)
        self.last = int(state.get(store, "egress_last_event", 0))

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
            except Exception:  # noqa: BLE001  the next round reads from the same event
                self.errors += 1

    def step(self) -> int:
        """Judge the reports since the last round. Returns how many there were."""
        found = state.rows(self.store, "SELECT id, time, component, data FROM events WHERE kind = 'outbound_connection' AND id > ? ORDER BY id LIMIT 500", self.last)
        for e in found:
            self._take(e)
            self.last = e["id"]
        if found:
            state.put(self.store, "egress_last_event", self.last)
        return len(found)

    def _take(self, e: dict[str, Any]) -> None:
        data = json.loads(e["data"])
        host, address = str(data.get("remote_host", "")).lower().strip(".")[:253], str(data.get("remote_address", ""))[:45]
        port = data.get("remote_port") if isinstance(data.get("remote_port"), int) else 0
        said = judge(host, address, port, self.allowed, self.feed.hosts() if self.feed is not None else None)
        if said is None or self.detector is None:
            return
        rule, text, words = said
        self.detector.raise_in_code(rule, "remote", f"{host or address}:{port}", {"component": "soc", "service": e["component"], "time": e["time"], **words}, [e["id"]], 1, text)

    def overview(self) -> dict[str, Any]:
        rows = state.rows(self.store, "SELECT time, component, data FROM events WHERE kind = 'outbound_connection' ORDER BY id DESC LIMIT 50")
        places = []
        for r in rows:
            d = json.loads(r["data"])
            places.append({"time": r["time"], "service": r["component"], "host": d.get("remote_host", ""), "address": d.get("remote_address", ""), "port": d.get("remote_port")})
        return {"places": places, "resolvers_allowed": sorted(self.allowed), "running": bool(self.thread and self.thread.is_alive()), "errors": self.errors}
