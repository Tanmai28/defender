"""The catalog of outside security tools this SOC can be connected to: one adapter for each, in the tool's own API.

Each adapter only translates: the engine (soc_app/connect.py) decides what is exchanged and when, and soc_app/wire.py holds the limits
on how. `checked` says how the calls were checked when they were written: against the vendor's published documentation, or only from
knowledge of the API. None has run against a real product here: the first connection to each needs its own check, which is what
the Test button on the Settings page is for.
"""

import json
import re
import socket
import uuid
from typing import Any
from urllib.parse import quote

from soc_factory.tools import Refused

from .wire import (CA, HOST, MARK, TIMEOUT, USER, Adapter, ConnectorError, Field, Mcp, address, basic, dig, items_of, loose, millis, outside, resolve,
                   severity, text, tls, zulu)

DOCS, KNOWN = "the vendor's documentation, 2026-12-17", "knowledge of the API only"
MARKS = {"ip-src": "address", "ip-dst": "address", "domain": "host", "hostname": "host", "sha256": "hash", "user-agent": "program"}
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
part = lambda value: quote(str(value), safe="")  # noqa: E731  one piece of a path


def a_host(value: str) -> str:
    if not HOST.fullmatch(value):
        raise Refused("A host is a plain computer name.")
    return value


def a_user(value: str) -> str:
    if not USER.fullmatch(value):
        raise Refused("A user is a sign-in name or an e-mail address.")
    return value


def rows(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


# --- SIEM ---

class Splunk(Adapter):
    id, title, kind, checked = "splunk", "Splunk", "SIEM", KNOWN
    about = "Notable events in; this SOC's real alerts out through the HTTP Event Collector; verdicts back as a comment on the notable."
    fields = (Field("url", "Management address", hint="https://splunk.example.com:8089"), Field("key", "Authentication token", secret=True),
              Field("search", "Search that returns the alerts", default="search `notable`", hint="Runs over the time since the last pull."),
              Field("hec_url", "HTTP Event Collector address", required=False, hint="https://splunk.example.com:8088. Needed to send alerts."),
              Field("hec_key", "HTTP Event Collector token", secret=True, required=False), CA)
    can = ("alerts_in", "alerts_out", "verdict_out")

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.s['key']}"}

    def test(self) -> str:
        got = self.ask("GET", "/services/server/info", query={"output_mode": "json"})
        return f"Splunk {text(dig(got, 'generator.version'), 20)} answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        answer = self.http.send("POST", self.base + "/services/search/v2/jobs/export", self.auth(), form={
            "search": self.s["search"] + " | head 200", "output_mode": "json", "earliest_time": millis(since) / 1000, "latest_time": "now"})
        found = []
        for line in answer.body.splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict) and isinstance(r.get("result"), dict) and not r.get("preview"):
                r = r["result"]
                found.append({**loose(r), "id": text(r.get("event_id") or r.get("_cd"), 200), "title": text(r.get("rule_title") or r.get("search_name") or r.get("_raw"), 200),
                              "severity": severity(r.get("urgency") or r.get("severity"))})
        return found

    def send_alert(self, alert: dict[str, Any]) -> str:
        if not self.s["hec_url"] or not self.s["hec_key"]:
            raise ConnectorError("Sending alerts needs the HTTP Event Collector's address and token.")
        self.http.send("POST", self.s["hec_url"].rstrip("/") + "/services/collector/event", {"Authorization": f"Splunk {self.s['hec_key']}"},
                       {"event": alert, "source": "defender-soc", "sourcetype": "defender:soc:alert", "time": millis(alert["time"]) / 1000})
        return alert["id"]

    def say(self, ident: str, words: str) -> None:
        self.http.send("POST", self.base + "/services/notable_update", self.auth(), form={"ruleUIDs": ident, "comment": words, "output_mode": "json"})


class Microsoft(Adapter):
    """What the Microsoft adapters share: an app registration's token."""
    scope = ""
    login = "https://login.microsoftonline.com"
    app_fields = (Field("tenant", "Directory (tenant) id"), Field("client", "Application (client) id"), Field("key", "Client secret", secret=True))

    def auth(self) -> dict[str, str]:
        got = self.oauth(f"{self.login}/{part(self.s['tenant'])}/oauth2/v2.0/token",
                         {"client_id": self.s["client"], "client_secret": self.s["key"], "scope": self.scope})
        return {"Authorization": f"Bearer {got}"}


class Sentinel(Microsoft):
    id, title, kind, checked = "sentinel", "Microsoft Sentinel", "SIEM", DOCS
    about = "Incidents in, with their addresses and accounts; one incident for each real campaign out, with notes; verdicts back as comments."
    scope, api = "https://management.azure.com/.default", "https://management.azure.com"
    fields = (*Microsoft.app_fields, Field("subscription", "Subscription id"), Field("group", "Resource group"), Field("workspace", "Log Analytics workspace"))
    can = ("alerts_in", "case_out", "verdict_out")

    def _to(self, rest: str) -> str:
        s = self.s
        return (f"{self.api}/subscriptions/{part(s['subscription'])}/resourceGroups/{part(s['group'])}/providers/Microsoft.OperationalInsights/workspaces/"
                f"{part(s['workspace'])}/providers/Microsoft.SecurityInsights/incidents{rest}")

    def _ask(self, method: str, rest: str, body: Any = None, **query: Any) -> Any:
        return self.ask(method, self._to(rest), body, {"api-version": "2025-09-01", **query})

    def test(self) -> str:
        return f"The workspace answered with {len(rows(self._ask('GET', '', **{'$top': 1}).get('value')))} incident(s)."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self._ask("GET", "", **{"$filter": f"properties/createdTimeUtc gt {zulu(since)}", "$orderby": "properties/createdTimeUtc asc", "$top": 50})
        found = []
        for i in rows(got.get("value")):
            about, ident = i.get("properties") or {}, text(i.get("name"), 80)
            if MARK in str(about.get("title", "")):
                continue  # this SOC's own incident: no reason to ask for its entities
            entities = rows(self._ask("POST", f"/{part(ident)}/entities").get("entities"))
            one = lambda kind, field: next((dig(e, f"properties.{field}") for e in entities if str(e.get("kind", "")).lower() == kind), "")  # noqa: E731,B023
            found.append(outside(ident, about.get("title"), severity(about.get("severity")), about.get("createdTimeUtc"), one("ip", "address"),
                                 one("account", "accountName"), one("host", "hostName"), tactic=dig(about, "additionalData.tactics")))
        return found

    def open(self, case: dict[str, Any]) -> str:
        ident = str(uuid.uuid4())
        self._ask("PUT", f"/{ident}", {"properties": {"title": case["title"], "description": case["text"], "severity": self._level(case), "status": "New"}})
        return ident

    @staticmethod
    def _level(case: dict[str, Any]) -> str:
        return {"critical": "High"}.get(case["severity"], case["severity"].capitalize())

    def note(self, ident: str, words: str) -> None:
        self._ask("PUT", f"/{part(ident)}/comments/{uuid.uuid4()}", {"properties": {"message": words[:3000]}})

    say = note

    def close(self, ident: str, words: str) -> None:
        now = self._ask("GET", f"/{part(ident)}")
        about = now.get("properties") or {}
        self._ask("PUT", f"/{part(ident)}", {"etag": now.get("etag"), "properties": {
            "title": about.get("title"), "severity": about.get("severity"), "description": about.get("description", ""), "status": "Closed",
            "classification": "TruePositive", "classificationReason": "SuspiciousActivity", "classificationComment": words[:900]}})

    def state(self, ident: str) -> str:
        return text(dig(self._ask("GET", f"/{part(ident)}"), "properties.status"), 40)


class QRadar(Adapter):
    id, title, kind, checked = "qradar", "IBM QRadar", "SIEM", DOCS
    about = "Offenses in; verdicts back as a note on the offense; addresses of real campaigns into a reference set, when you name one."
    fields = (Field("url", "Console address", hint="https://qradar.example.com"), Field("key", "Authorized service token", secret=True),
              Field("set", "Reference set for addresses", required=False, hint="An existing reference set of type IP."), CA)
    can = ("alerts_in", "indicators_out", "verdict_out")

    def auth(self) -> dict[str, str]:
        return {"SEC": self.s["key"]}

    def test(self) -> str:
        return f"The console answered with {len(rows(self.ask('GET', '/api/siem/offenses', query={'fields': 'id'}, headers={'Range': 'items=0-0'})))} offense(s)."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self.ask("GET", "/api/siem/offenses", query={"filter": f"start_time > {millis(since)}", "sort": "+start_time"}, headers={"Range": "items=0-99"})
        return [outside(o.get("id"), o.get("description"), severity(o.get("severity"), 10), o.get("start_time"), o.get("offense_source"),
                        tactic="") for o in rows(got)]

    def say(self, ident: str, words: str) -> None:
        self.ask("POST", f"/api/siem/offenses/{part(ident)}/notes", query={"note_text": words})

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        if not self.s["set"]:
            raise ConnectorError("Sending addresses needs the name of a reference set.")
        addresses = [i["value"] for i in indicators if i["kind"] == "address"]
        for value in addresses:
            self.ask("POST", f"/api/reference_data/sets/{part(self.s['set'])}", query={"value": value, "source": "defender-soc"})
        return len(addresses)


class Elastic(Adapter):
    id, title, kind, checked = "elastic", "Elastic Security", "SIEM", DOCS
    about = "Detection alerts in; one case for each real campaign out, with notes."
    fields = (Field("url", "Kibana address", hint="https://kibana.example.com:5601 (with /s/name for a space)"), Field("key", "API key (encoded)", secret=True), CA)
    can = ("alerts_in", "case_out")

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"ApiKey {self.s['key']}", "kbn-xsrf": "defender-soc"}

    def _search(self, since: str, size: int) -> list[dict[str, Any]]:
        got = self.ask("POST", "/api/detection_engine/signals/search", {
            "query": {"bool": {"filter": [{"range": {"@timestamp": {"gt": since}}}]}}, "size": size, "sort": [{"@timestamp": "asc"}]})
        return rows(dig(got, "hits.hits"))

    def test(self) -> str:
        return f"Kibana answered with {len(self._search('now-1d', 1))} alert(s) of the last day."

    def pull(self, since: str) -> list[dict[str, str]]:
        found = []
        for hit in self._search(zulu(since), 100):
            s = hit.get("_source") or {}
            get = lambda path: dig(s, path)  # noqa: E731,B023
            found.append(outside(hit.get("_id"), get("kibana.alert.rule.name") or get("kibana.alert.reason"), severity(get("kibana.alert.severity")),
                                 get("@timestamp"), get("source.ip"), get("user.name"), get("host.name"), get("threat.technique.id"), get("threat.tactic.name")))
        return found

    def open(self, case: dict[str, Any]) -> str:
        got = self.ask("POST", "/api/cases", {"title": case["title"], "description": case["text"], "tags": ["defender-soc"], "severity": case["severity"],
                                              "owner": "securitySolution", "settings": {"syncAlerts": False},
                                              "connector": {"id": "none", "name": "none", "type": ".none", "fields": None}})
        return text(got.get("id"), 80)

    def note(self, ident: str, words: str) -> None:
        self.ask("POST", f"/api/cases/{part(ident)}/comments", {"type": "user", "comment": words, "owner": "securitySolution"})

    def close(self, ident: str, words: str) -> None:
        self.note(ident, words)
        now = self.ask("GET", f"/api/cases/{part(ident)}")
        self.ask("PATCH", "/api/cases", {"cases": [{"id": ident, "version": now.get("version"), "status": "closed"}]})

    def state(self, ident: str) -> str:
        return text(self.ask("GET", f"/api/cases/{part(ident)}").get("status"), 40)


class WazuhIndexer(Adapter):
    id, title, kind, checked = "wazuh", "Wazuh (indexer)", "SIEM", KNOWN
    about = "Alerts of level 7 and above in. Use this for a Wazuh on another machine; one on this computer is read from its alert file already."
    fields = (Field("url", "Indexer address", hint="https://wazuh.example.com:9200"), Field("user", "User"), Field("key", "Password", secret=True), CA)
    can = ("alerts_in",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": basic(self.s["user"], self.s["key"])}

    def _search(self, since: str, size: int) -> list[dict[str, Any]]:
        got = self.ask("POST", "/wazuh-alerts-*/_search", {"size": size, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gt": since}}}, {"range": {"rule.level": {"gte": 7}}}]}}})
        return rows(dig(got, "hits.hits"))

    def test(self) -> str:
        return f"The indexer answered with {len(self._search('now-1d', 1))} alert(s) of the last day."

    def pull(self, since: str) -> list[dict[str, str]]:
        found = []
        for hit in self._search(zulu(since), 200):
            s = hit.get("_source") or {}
            found.append(outside(hit.get("_id"), dig(s, "rule.description"), severity(dig(s, "rule.level"), 15), s.get("timestamp"), dig(s, "data.srcip"),
                                 dig(s, "data.dstuser"), dig(s, "agent.name"), dig(s, "rule.mitre.id"), dig(s, "rule.mitre.tactic")))
        return found


# --- Cases and tickets ---

class ServiceNow(Adapter):
    id, title, kind, checked = "servicenow", "ServiceNow", "Cases and tickets", KNOWN
    about = "One incident for each real campaign, a work note for each action the SOC took, resolved when the campaign closes."
    fields = (Field("url", "Instance address", hint="https://example.service-now.com"), Field("user", "User"), Field("key", "Password", secret=True),
              Field("table", "Table", default="incident", hint="incident, or sn_si_incident for Security Incident Response"),
              Field("closed", "State that means closed", default="7"), Field("code", "Close code", default="Solution provided"), CA)
    can = ("case_out",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": basic(self.s["user"], self.s["key"])}

    def _at(self, ident: str = "") -> str:
        return f"/api/now/table/{part(self.s['table'])}" + (f"/{part(ident)}" if ident else "")

    def test(self) -> str:
        return f"The table answered with {len(rows(self.ask('GET', self._at(), query={'sysparm_limit': 1, 'sysparm_fields': 'sys_id'}).get('result')))} record(s)."

    def open(self, case: dict[str, Any]) -> str:
        level = {"critical": "1", "high": "1", "medium": "2"}.get(case["severity"], "3")
        got = self.ask("POST", self._at(), {"short_description": case["title"], "description": case["text"], "urgency": level, "impact": level,
                                            "correlation_id": f"defender-soc/{case['campaign']}"})
        return text(dig(got, "result.sys_id"), 80)

    def note(self, ident: str, words: str) -> None:
        self.ask("PATCH", self._at(ident), {"work_notes": words})

    def close(self, ident: str, words: str) -> None:
        self.ask("PATCH", self._at(ident), {"state": self.s["closed"], "close_code": self.s["code"], "close_notes": words})

    def state(self, ident: str) -> str:
        got = self.ask("GET", self._at(ident), query={"sysparm_fields": "number,state", "sysparm_display_value": "true"})
        return f"{text(dig(got, 'result.number'), 40)} {text(dig(got, 'result.state'), 40)}".strip()


class Jira(Adapter):
    id, title, kind, checked = "jira", "Jira", "Cases and tickets", "partly the vendor's documentation, 2026-12-17"
    about = "One issue for each real campaign, a comment for each action the SOC took, moved to done when the campaign closes."
    fields = (Field("url", "Site address", hint="https://example.atlassian.net"), Field("user", "E-mail address of the account"),
              Field("key", "API token", secret=True), Field("project", "Project key"), Field("type", "Issue type", default="Task"), CA)
    can = ("case_out",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": basic(self.s["user"], self.s["key"])}

    @staticmethod
    def _doc(words: str) -> dict[str, Any]:
        return {"version": 1, "type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in words.splitlines() if line.strip()]}

    def test(self) -> str:
        return f"The project {text(self.ask('GET', '/rest/api/3/project/' + part(self.s['project'])).get('name'), 80)} answered."

    def open(self, case: dict[str, Any]) -> str:
        got = self.ask("POST", "/rest/api/3/issue", {"fields": {"project": {"key": self.s["project"]}, "issuetype": {"name": self.s["type"]},
                                                                "summary": case["title"][:250], "description": self._doc(case["text"])}})
        return text(got.get("key"), 80)

    def note(self, ident: str, words: str) -> None:
        self.ask("POST", f"/rest/api/3/issue/{part(ident)}/comment", {"body": self._doc(words)})

    def close(self, ident: str, words: str) -> None:
        self.note(ident, words)
        moves = rows(self.ask("GET", f"/rest/api/3/issue/{part(ident)}/transitions").get("transitions"))
        done = next((m for m in moves if dig(m, "to.statusCategory.key") == "done"), None)
        if done is None:
            raise ConnectorError("The issue has no step that leads to done. Close it in Jira.")
        self.ask("POST", f"/rest/api/3/issue/{part(ident)}/transitions", {"transition": {"id": done["id"]}})

    def state(self, ident: str) -> str:
        return text(dig(self.ask("GET", f"/rest/api/3/issue/{part(ident)}", query={"fields": "status"}), "fields.status.name"), 40)


class TheHive(Adapter):
    id, title, kind, checked = "thehive", "TheHive", "Cases and tickets", "the vendor's own client library, 2026-12-17"
    about = "Alerts in; real alerts out; one case for each real campaign with comments; verdicts back as a comment on the alert."
    fields = (Field("url", "Address", hint="https://thehive.example.com"), Field("key", "API key", secret=True), CA)
    can = ("alerts_in", "alerts_out", "case_out", "verdict_out")

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.s['key']}"}

    def test(self) -> str:
        return f"TheHive answered as {text(self.ask('GET', '/api/v1/user/current').get('login'), 80)}."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self.ask("POST", "/api/v1/query", {"query": [{"_name": "listAlert"}, {"_name": "filter", "_gt": {"_field": "_createdAt", "_value": millis(since)}},
                                                           {"_name": "sort", "_fields": [{"_createdAt": "asc"}]}, {"_name": "page", "from": 0, "to": 100}]},
                       query={"name": "alerts"})
        return [outside(a.get("_id"), a.get("title"), severity(a.get("severity"), 4.4), a.get("_createdAt")) for a in rows(got) if a.get("source") != "defender-soc"]

    def send_alert(self, alert: dict[str, Any]) -> str:
        got = self.ask("POST", "/api/v1/alert", {
            "type": "soc-alert", "source": "defender-soc", "sourceRef": alert["id"], "title": alert["title"], "severity": RANK[alert["severity"]],
            "description": alert["explanation"] or alert["title"], "observables": [{"dataType": "ip", "data": alert["address"]}] if alert["address"] else []})
        return text(got.get("_id"), 80) or alert["id"]

    def say(self, ident: str, words: str) -> None:
        self.ask("POST", f"/api/v1/alert/{part(ident)}/comment", {"message": words})

    def open(self, case: dict[str, Any]) -> str:
        return text(self.ask("POST", "/api/v1/case", {"title": case["title"], "description": case["text"], "severity": RANK[case["severity"]],
                                                      "tags": ["defender-soc", case["campaign"]]}).get("_id"), 80)

    def note(self, ident: str, words: str) -> None:
        self.ask("POST", f"/api/v1/case/{part(ident)}/comment", {"message": words})

    def close(self, ident: str, words: str) -> None:
        self.ask("PATCH", f"/api/v1/case/{part(ident)}", {"status": "TruePositive", "impactStatus": "NotApplicable", "summary": words})

    def state(self, ident: str) -> str:
        return text(self.ask("GET", f"/api/v1/case/{part(ident)}").get("status"), 40)


class Xsoar(Adapter):
    id, title, kind, checked = "xsoar", "Cortex XSOAR", "Cases and tickets", KNOWN
    about = "One incident for each real campaign, an entry for each action the SOC took, closed with the campaign."
    fields = (Field("url", "API address", hint="https://xsoar.example.com, with /xsoar/public/v1 for version 8"), Field("key", "API key", secret=True),
              Field("key_id", "API key id (version 8)", required=False), Field("type", "Incident type", default="Unclassified"), CA)
    can = ("case_out",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": self.s["key"], **({"x-xdr-auth-id": self.s["key_id"]} if self.s["key_id"] else {})}

    def test(self) -> str:
        self.ask("POST", "/incidents/search", {"filter": {"page": 0, "size": 1}})
        return "XSOAR answered."

    def open(self, case: dict[str, Any]) -> str:
        got = self.ask("POST", "/incident", {"name": case["title"], "type": self.s["type"], "severity": RANK[case["severity"]], "details": case["text"],
                                             "createInvestigation": True})
        return text(got.get("id"), 80)

    def note(self, ident: str, words: str) -> None:
        self.ask("POST", "/entry", {"investigationId": ident, "data": words})

    def close(self, ident: str, words: str) -> None:
        self.ask("POST", "/incident/close", {"id": ident, "closeReason": "Resolved", "closeNotes": words})

    def state(self, ident: str) -> str:
        found = rows(self.ask("POST", "/incidents/search", {"filter": {"id": [ident]}}).get("data"))
        return {0: "Pending", 1: "Active", 2: "Closed", 3: "Archived"}.get(found[0].get("status"), "unknown") if found else "not found"


# --- Paging and chat. These carry the campaign's id, severity, stage and counts only: the engine writes the text ---

class PagerDuty(Adapter):
    id, title, kind, checked = "pagerduty", "PagerDuty", "Paging and chat", DOCS
    about = "Pages for each real campaign, resolved when the campaign closes."
    api = "https://events.pagerduty.com"
    fields = (Field("key", "Integration (routing) key", secret=True, hint="From an Events API v2 integration on the service to page."),)
    can = ("message_out",)

    def _event(self, body: dict[str, Any]) -> None:
        self.ask("POST", self.api + "/v2/enqueue", {"routing_key": self.s["key"], **body})

    def test(self) -> str:
        self._event({"event_action": "trigger", "dedup_key": "defender-soc-test", "payload": {"summary": f"{MARK} Connection test", "source": "defender-soc", "severity": "info"}})
        self._event({"event_action": "resolve", "dedup_key": "defender-soc-test"})
        return "PagerDuty accepted a test event, which was resolved at once."

    def message(self, note: dict[str, Any]) -> None:
        self._event({"event_action": "trigger", "dedup_key": f"defender-soc-{note['campaign']}", "payload": {
            "summary": note["text"], "source": "defender-soc", "severity": {"critical": "critical", "high": "error", "medium": "warning"}.get(note["severity"], "info")}})

    def message_end(self, note: dict[str, Any]) -> None:
        self._event({"event_action": "resolve", "dedup_key": f"defender-soc-{note['campaign']}"})


class Opsgenie(Adapter):
    id, title, kind, checked = "opsgenie", "Opsgenie", "Paging and chat", DOCS
    about = "An alert for each real campaign, closed when the campaign closes."
    fields = (Field("url", "Region", default="https://api.opsgenie.com", choices=("https://api.opsgenie.com", "https://api.eu.opsgenie.com")),
              Field("key", "API key of an integration", secret=True))
    can = ("message_out",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"GenieKey {self.s['key']}"}

    def test(self) -> str:
        self.ask("GET", "/v2/alerts", query={"limit": 1})
        return "Opsgenie answered."

    def message(self, note: dict[str, Any]) -> None:
        self.ask("POST", "/v2/alerts", {"message": note["text"][:130], "alias": f"defender-soc-{note['campaign']}", "source": "defender-soc",
                                        "priority": {"critical": "P1", "high": "P2", "medium": "P3"}.get(note["severity"], "P4")})

    def message_end(self, note: dict[str, Any]) -> None:
        self.ask("POST", f"/v2/alerts/{part('defender-soc-' + note['campaign'])}/close", {"source": "defender-soc", "note": note["text"]}, {"identifierType": "alias"})


class Slack(Adapter):
    id, title, kind, checked = "slack", "Slack", "Paging and chat", KNOWN
    about = "A message to one channel for each real campaign, and one when it closes."
    fields = (Field("hook", "Incoming webhook address", secret=True, hint="https://hooks.slack.com/services/... It works like a password."),)
    can = ("message_out",)

    def _say(self, words: str) -> None:
        self.http.send("POST", self.s["hook"], body={"text": re.sub(r"[<>&]", " ", words)})

    def test(self) -> str:
        self._say(f"{MARK} Connection test.")
        return "The channel got a test message."

    def message(self, note: dict[str, Any]) -> None:
        self._say(note["text"])

    message_end = message


class Teams(Slack):
    id, title, checked = "teams", "Microsoft Teams", DOCS
    fields = (Field("hook", "Workflow webhook address", secret=True, hint="From the Workflows app: post to a channel when a webhook request is received."),)

    def _say(self, words: str) -> None:
        self.http.send("POST", self.s["hook"], body={"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2",
                "body": [{"type": "TextBlock", "wrap": True, "text": words}]}}]})


# --- Endpoint ---

class CrowdStrike(Adapter):
    id, title, kind, checked = "crowdstrike", "CrowdStrike Falcon", "Endpoint", DOCS
    about = "Endpoint alerts in; verdicts back as a comment; indicators of real campaigns out, to detect only. With a person's yes: contain a host."
    fields = (Field("url", "Cloud", default="https://api.crowdstrike.com", choices=("https://api.crowdstrike.com", "https://api.us-2.crowdstrike.com",
                                                                                    "https://api.eu-1.crowdstrike.com", "https://api.laggar.gcw.crowdstrike.com")),
              Field("client", "API client id"), Field("key", "API client secret", secret=True))
    can, actions = ("alerts_in", "indicators_out", "verdict_out", "actions"), ("isolate_host",)
    # Names and fields from CrowdStrike's own server, github.com/CrowdStrike/falcon-mcp, read on 2026-12-17.
    preset = {"url": "http://127.0.0.1:8300/mcp", "header": "x-api-key",
              "note": "CrowdStrike's own server, falcon-mcp. Start it with --transport streamable-http --port 8300 --api-key (its usual port 8000 is this page's) and, "
                      "unless verdicts go back, --read-only.",
              "steps": {"alerts_in": {"tool": "falcon_search_detections", "list": "", "arguments": {"filter": "created_timestamp:>'{since}'", "sort": "created_timestamp.asc", "limit": 100},
                                      "fields": {"id": "composite_id", "title": "display_name", "severity": "severity", "time": "created_timestamp", "address": "source_ip",
                                                 "user": "user_name", "host": "device.hostname", "device": "device.device_id", "technique": "technique_id", "tactic": "tactic", "hash": "sha256",
                                                 "program": "filename", "command": "cmdline", "handled": "pattern_disposition_description"}},
                        "verdict_out": {"tool": "falcon_update_detections", "arguments": {"ids": ["{id}"], "append_comment": "{text}"}}}}

    def auth(self) -> dict[str, str]:
        return {"Authorization": "Bearer " + self.oauth(self.base + "/oauth2/token", {"client_id": self.s["client"], "client_secret": self.s["key"]})}

    def test(self) -> str:
        self.ask("GET", "/alerts/queries/alerts/v2", query={"limit": 1})
        return "Falcon answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        ids = self.ask("GET", "/alerts/queries/alerts/v2", query={"filter": f"created_timestamp:>'{zulu(since)}'", "sort": "created_timestamp.asc", "limit": 100}).get("resources")
        if not ids:
            return []
        got = self.ask("POST", "/alerts/entities/alerts/v2", {"composite_ids": ids})
        return [outside(a.get("composite_id"), a.get("display_name") or a.get("name") or a.get("description"), severity(a.get("severity"), 100), a.get("created_timestamp"),
                        a.get("source_ip") or a.get("remote_address"), a.get("user_name"), dig(a, "device.hostname"), a.get("technique_id"), a.get("tactic"),
                        hash=a.get("sha256"), program=a.get("filename"), command=a.get("cmdline"), device=dig(a, "device.device_id") or a.get("agent_id"),
                        handled=a.get("pattern_disposition_description"))
                for a in rows(got.get("resources"))]

    def say(self, ident: str, words: str) -> None:
        self.ask("PATCH", "/alerts/entities/alerts/v3", {"composite_ids": [ident], "action_parameters": [{"name": "append_comment", "value": words}]})

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        kinds = {"address": "ipv4", "hash": "sha256"}
        body = [{"type": "ipv6" if ":" in i["value"] and i["kind"] == "address" else kinds[i["kind"]], "value": i["value"], "action": "detect",
                 "severity": campaign["severity"], "source": "defender-soc", "description": campaign["id"], "applied_globally": True,
                 "platforms": ["windows", "mac", "linux"]} for i in indicators if i["kind"] in kinds]
        if body:
            self.ask("POST", "/iocs/entities/indicators/v1", {"comment": campaign["id"], "indicators": body})
        return len(body)

    def _device(self, host: str) -> str:
        found = self.ask("GET", "/devices/queries/devices/v1", query={"filter": f"hostname:'{a_host(host)}'", "limit": 2}).get("resources") or []
        if len(found) != 1:
            raise Refused(f"{len(found)} devices have this name, so none was touched.")
        return text(found[0], 80)

    def _contain(self, action: str, device: str) -> None:
        self.ask("POST", "/devices/entities/devices-actions/v2", {"ids": [device]}, {"action_name": action})

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        device = self._device(target)
        self._contain("contain", device)
        return f"Falcon was asked to contain {target}.", device

    def undo(self, action: str, target: str, reference: str) -> str:
        self._contain("lift_containment", reference)
        return f"Falcon was asked to lift the containment of {target}."


class CortexXdr(Adapter):
    id, title, kind, checked = "cortex", "Palo Alto Cortex XDR", "Endpoint", "partly the vendor's documentation, 2026-12-17"
    about = "Alerts from Palo Alto's endpoints and firewalls in. With a person's yes: isolate an endpoint."
    fields = (Field("url", "API address", hint="https://api-yourtenant.xdr.us.paloaltonetworks.com"), Field("client", "API key id"),
              Field("key", "API key", secret=True, hint="A key of the kind Standard, with a role that may view alerts."))
    can, actions = ("alerts_in", "actions"), ("isolate_host",)
    # The tool's name is from Palo Alto's documentation. Its arguments are not published there: the test shows what the server takes.
    preset = {"url": "http://127.0.0.1:8300/mcp", "header": "Authorization",
              "note": "Palo Alto's own Cortex MCP server, started with MCP_TRANSPORT set to streamable-http. Its documentation names the tool get_issues, not its arguments: "
                      "look at what the test shows and add a filter for the time, or every pull reads the same issues again (each is still taken once).",
              "steps": {"alerts_in": {"tool": "get_issues", "arguments": {}, "list": "", "fields": {}}}}

    def auth(self) -> dict[str, str]:
        return {"Authorization": self.s["key"], "x-xdr-auth-id": self.s["client"]}

    def _ask(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
        reply = self.ask("POST", f"/public_api{path}", {"request_data": data}).get("reply")
        return reply if isinstance(reply, dict) else {}

    def _alerts(self, since: int, most: int) -> list[dict[str, Any]]:
        return rows(self._ask("/v2/alerts/get_alerts_multi_events", {"filters": [{"field": "creation_time", "operator": "gte", "value": since}], "search_from": 0, "search_to": most,
                                                                      "sort": {"field": "creation_time", "keyword": "asc"}}).get("alerts"))

    def test(self) -> str:
        self._alerts(millis("2026-01-01T00:00:00+00:00"), 1)
        return "Cortex XDR answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        first = lambda v: v[0] if isinstance(v, list) and v else "" if isinstance(v, list) else v  # noqa: E731
        found = []
        for a in self._alerts(millis(since), 100):
            events = rows(a.get("events"))  # the first event of an alert holds what the alert itself leaves out
            get = lambda name: first(a.get(name)) or first(events[0].get(name) if events else "")  # noqa: E731,B023
            found.append(outside(a.get("alert_id"), a.get("name") or a.get("description"), severity(a.get("severity")),
                                 a.get("detection_timestamp"), get("action_remote_ip"), get("user_name"), get("host_name"),
                                 str(get("mitre_technique_id_and_name") or "").split(" ")[0], str(get("mitre_tactic_id_and_name") or "").split(" - ")[-1],
                                 hash=get("action_file_sha256") or get("actor_process_image_sha256"), program=get("actor_process_image_name"),
                                 command=get("actor_process_command_line"), device=get("endpoint_id"), handled=a.get("action_pretty") or a.get("action")))
        return found

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        found = self.ask("POST", "/public_api/v1/endpoints/get_endpoint", {"request_data": {"filters": [{"field": "hostname", "operator": "in", "value": [a_host(target)]}]}})
        ids = [text(e.get("endpoint_id"), 80) for e in rows(dig(found, "reply.endpoints")) if e.get("endpoint_id")]
        if len(ids) != 1:
            raise Refused(f"{len(ids)} endpoints have this name, so none was touched.")
        self._ask("/v1/endpoints/isolate", {"endpoint_id": ids[0]})
        return f"Cortex XDR was asked to isolate {target}.", ids[0]

    def undo(self, action: str, target: str, reference: str) -> str:
        self._ask("/v1/endpoints/unisolate", {"endpoint_id": reference})
        return f"Cortex XDR was asked to end the isolation of {target}."


class DefenderEndpoint(Microsoft):
    id, title, kind, checked = "mde", "Microsoft Defender for Endpoint", "Endpoint", DOCS
    about = "Endpoint alerts in; verdicts back as a comment; indicators of real campaigns out, to audit only. With a person's yes: isolate a machine."
    scope, api = "https://api.securitycenter.microsoft.com/.default", "https://api.security.microsoft.com"
    fields = Microsoft.app_fields
    can, actions = ("alerts_in", "indicators_out", "verdict_out", "actions"), ("isolate_host",)

    def _ask(self, method: str, path: str, body: Any = None, **query: Any) -> Any:
        return self.ask(method, f"{self.api}/api{path}", body, query)

    def test(self) -> str:
        self._ask("GET", "/alerts", **{"$top": 1})
        return "Defender for Endpoint answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self._ask("GET", "/alerts", **{"$filter": f"alertCreationTime gt {zulu(since)}", "$top": 100, "$expand": "evidence"})
        found = []
        for a in rows(got.get("value")):
            ip = next((e.get("ipAddress") for e in rows(a.get("evidence")) if e.get("ipAddress")), "")
            found.append(outside(a.get("id"), a.get("title"), severity(a.get("severity")), a.get("alertCreationTime"), ip, dig(a, "relatedUser.userName"),
                                 a.get("computerDnsName"), a.get("mitreTechniques"), re.sub(r"(?<=[a-z])(?=[A-Z])", " ", str(a.get("category", "")))))
        return found

    def say(self, ident: str, words: str) -> None:
        self._ask("PATCH", f"/alerts/{part(ident)}", {"comment": words})

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        kinds = {"address": "IpAddress", "hash": "FileSha256"}
        chosen = [i for i in indicators if i["kind"] in kinds]
        for i in chosen:
            self._ask("POST", "/indicators", {"indicatorValue": i["value"], "indicatorType": kinds[i["kind"]], "action": "Audit", "title": f"Defender SOC {campaign['id']}",
                                              "description": "Seen in an attack this SOC rated real.", "severity": {"critical": "High"}.get(campaign["severity"], campaign["severity"].capitalize())})
        return len(chosen)

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        found = rows(self._ask("GET", "/machines", **{"$filter": f"computerDnsName eq '{a_host(target)}'"}).get("value"))
        if len(found) != 1:
            raise Refused(f"{len(found)} machines have this name, so none was touched.")
        machine = text(found[0].get("id"), 80)
        self._ask("POST", f"/machines/{part(machine)}/isolate", {"Comment": reason, "IsolationType": "Full"})
        return f"Defender for Endpoint was asked to isolate {target}.", machine

    def undo(self, action: str, target: str, reference: str) -> str:
        self._ask("POST", f"/machines/{part(reference)}/unisolate", {"Comment": "Taken back on the SOC's Response page."})
        return f"Defender for Endpoint was asked to release {target}."


class SentinelOne(Adapter):
    id, title, kind, checked = "sentinelone", "SentinelOne", "Endpoint", KNOWN
    about = "Threats in; verdicts back as a note. With a person's yes: disconnect a computer from the network."
    fields = (Field("url", "Console address", hint="https://example.sentinelone.net"), Field("key", "API token", secret=True), CA)
    can, actions = ("alerts_in", "verdict_out", "actions"), ("isolate_host",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"ApiToken {self.s['key']}"}

    def _ask(self, method: str, path: str, body: Any = None, **query: Any) -> Any:
        return self.ask(method, "/web/api/v2.1" + path, body, query)

    def test(self) -> str:
        self._ask("GET", "/threats", limit=1)
        return "SentinelOne answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self._ask("GET", "/threats", createdAt__gt=zulu(since), sortBy="createdAt", sortOrder="asc", limit=100)
        return [outside(t.get("id") or dig(t, "threatInfo.threatId"), dig(t, "threatInfo.threatName"),
                        "high" if dig(t, "threatInfo.confidenceLevel") == "malicious" else "medium", dig(t, "threatInfo.createdAt"),
                        user=dig(t, "threatInfo.processUser"), host=dig(t, "agentRealtimeInfo.agentComputerName"),
                        device=dig(t, "agentRealtimeInfo.agentId")) for t in rows(got.get("data"))]

    def say(self, ident: str, words: str) -> None:
        self._ask("POST", "/threats/notes", {"data": {"text": words}, "filter": {"ids": [ident]}})

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        found = rows(self._ask("GET", "/agents", computerName=a_host(target)).get("data"))
        if len(found) != 1:
            raise Refused(f"{len(found)} agents have this name, so none was touched.")
        agent = text(found[0].get("id"), 80)
        self._ask("POST", "/agents/actions/disconnect", {"filter": {"ids": [agent]}, "data": {}})
        return f"SentinelOne was asked to disconnect {target}.", agent

    def undo(self, action: str, target: str, reference: str) -> str:
        self._ask("POST", "/agents/actions/connect", {"filter": {"ids": [reference]}, "data": {}})
        return f"SentinelOne was asked to reconnect {target}."


# --- Identity ---

class Okta(Adapter):
    id, title, kind, checked = "okta", "Okta", "Identity", DOCS
    about = "Security events of the sign-in log in. With a person's yes: suspend a user, or end a user's sessions."
    fields = (Field("url", "Org address", hint="https://example.okta.com"), Field("key", "API token", secret=True),
              Field("filter", "Which events", default='eventType eq "security.threat.detected" or eventType eq "user.account.report_suspicious_activity_by_enduser" '
                                                      'or eventType eq "security.attack.start"'), CA)
    can, actions = ("alerts_in", "actions"), ("suspend_user", "end_sessions")

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"SSWS {self.s['key']}"}

    def test(self) -> str:
        self.ask("GET", "/api/v1/logs", query={"limit": 1})
        return "Okta answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self.ask("GET", "/api/v1/logs", query={"since": zulu(since), "filter": self.s["filter"], "limit": 200})
        return [outside(e.get("uuid"), e.get("displayMessage") or e.get("eventType"), severity(e.get("severity")), e.get("published"), dig(e, "client.ipAddress"),
                        dig(e, "actor.alternateId"), tactic="credential access") for e in rows(got)]

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        user = part(a_user(target))
        if action == "end_sessions":
            self.ask("DELETE", f"/api/v1/users/{user}/sessions", query={"oauthTokens": "true"})
            return f"Okta ended the sessions of {target}.", ""
        self.ask("POST", f"/api/v1/users/{user}/lifecycle/suspend")
        return f"Okta suspended {target}.", target

    def undo(self, action: str, target: str, reference: str) -> str:
        self.ask("POST", f"/api/v1/users/{part(a_user(target))}/lifecycle/unsuspend")
        return f"Okta lifted the suspension of {target}."


class Entra(Microsoft):
    id, title, kind, checked = "entra", "Microsoft Entra ID", "Identity", DOCS
    about = "Risky sign-ins in. With a person's yes: disable a user, or end a user's sessions."
    scope, api = "https://graph.microsoft.com/.default", "https://graph.microsoft.com"
    fields = Microsoft.app_fields
    can, actions = ("alerts_in", "actions"), ("suspend_user", "end_sessions")

    def _ask(self, method: str, path: str, body: Any = None, **query: Any) -> Any:
        return self.ask(method, f"{self.api}/v1.0{path}", body, query)

    def test(self) -> str:
        self._ask("GET", "/identityProtection/riskDetections", **{"$top": 1})
        return "Entra ID answered."

    def pull(self, since: str) -> list[dict[str, str]]:
        got = self._ask("GET", "/identityProtection/riskDetections", **{"$filter": f"detectedDateTime gt {zulu(since)}", "$top": 100})
        return [outside(r.get("id"), f"Risky sign-in: {text(r.get('riskEventType'), 80)}", severity(r.get("riskLevel")), r.get("detectedDateTime"), r.get("ipAddress"),
                        r.get("userPrincipalName"), tactic="credential access") for r in rows(got.get("value"))]

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        user = part(a_user(target))
        if action == "end_sessions":
            self._ask("POST", f"/users/{user}/revokeSignInSessions")
            return f"Entra ID ends the sessions of {target} within minutes.", ""
        self._ask("PATCH", f"/users/{user}", {"accountEnabled": False})
        return f"Entra ID disabled {target}.", target

    def undo(self, action: str, target: str, reference: str) -> str:
        self._ask("PATCH", f"/users/{part(a_user(target))}", {"accountEnabled": True})
        return f"Entra ID enabled {target} again."


# --- Edge ---

class Cloudflare(Adapter):
    id, title, kind, checked = "cloudflare", "Cloudflare", "Edge", DOCS
    about = "With a person's yes: block an address in front of the whole zone, and take the block back."
    api = "https://api.cloudflare.com"
    fields = (Field("zone", "Zone id"), Field("key", "API token", secret=True, hint="With permission to edit the zone's firewall services."))
    can, actions = ("actions",), ("block_address",)

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.s['key']}"}

    def _ask(self, method: str, rest: str = "", body: Any = None, **query: Any) -> Any:
        return self.ask(method, f"{self.api}/client/v4/zones/{part(self.s['zone'])}{rest}", body, query)

    def test(self) -> str:
        self._ask("GET", "/firewall/access_rules/rules", per_page=5)
        return "The zone's access rules can be read."

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        got = self._ask("POST", "/firewall/access_rules/rules", {"mode": "block", "notes": f"Defender SOC: {reason}"[:200],
                                                               "configuration": {"target": "ip6" if ":" in target else "ip", "value": target}})
        return f"Cloudflare blocks {target} for the whole zone until the block is taken back.", text(dig(got, "result.id"), 80)

    def undo(self, action: str, target: str, reference: str) -> str:
        self._ask("DELETE", f"/firewall/access_rules/rules/{part(reference)}")
        return f"Cloudflare no longer blocks {target}."


# --- Threat intelligence, attack surface, AI provider ---

class Misp(Adapter):
    id, title, kind, checked = "misp", "MISP", "Threat intelligence", DOCS
    about = "Marks for detection into the indicator feed; indicators of real campaigns out, as an event only your organization sees."
    fields = (Field("url", "Address", hint="https://misp.example.com"), Field("key", "Automation key", secret=True),
              Field("tags", "Only with this tag", required=False, hint="For example tlp:amber. Empty takes everything marked for detection."), CA)
    can = ("indicators_in", "indicators_out")

    def auth(self) -> dict[str, str]:
        return {"Authorization": self.s["key"]}

    def test(self) -> str:
        return f"MISP {text(self.ask('GET', '/servers/getVersion').get('version'), 20)} answered."

    def marks(self, since: str) -> list[dict[str, Any]]:
        got = self.ask("POST", "/attributes/restSearch", {"returnFormat": "json", "type": list(MARKS), "to_ids": 1, "timestamp": millis(since) // 1000,
                                                          "limit": 2000, **({"tags": [self.s["tags"]]} if self.s["tags"] else {})})
        return [{"kind": MARKS[a["type"]], "value": text(a.get("value"), 300), "note": text(a.get("comment"), 200)}
                for a in rows(dig(got, "response.Attribute")) if a.get("type") in MARKS]

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        kinds = {"address": ("ip-src", "Network activity"), "hash": ("sha256", "Payload delivery")}
        found = [{"type": kinds[i["kind"]][0], "category": kinds[i["kind"]][1], "value": i["value"], "to_ids": True} for i in indicators if i["kind"] in kinds]
        if found:
            self.ask("POST", "/events/add", {"Event": {"info": f"{MARK} {campaign['id']}", "distribution": "0", "analysis": "1",
                                                       "threat_level_id": {"critical": "1", "high": "1", "medium": "2"}.get(campaign["severity"], "3"), "Attribute": found}})
        return len(found)


class Taxii(Adapter):
    id, title, kind, checked = "taxii", "TAXII 2.1 server", "Threat intelligence", KNOWN
    about = "STIX indicators of one collection into the indicator feed; indicators of real campaigns out as STIX."
    fields = (Field("url", "Collection address", hint="https://taxii.example.com/api1/collections/<id>"), Field("user", "User", required=False),
              Field("key", "Password or token", secret=True, required=False, hint="With a user it is a password; without one it is a bearer token."), CA)
    can = ("indicators_in", "indicators_out")
    form = "application/taxii+json;version=2.1"

    def auth(self) -> dict[str, str]:
        who = {} if not self.s["key"] else {"Authorization": basic(self.s["user"], self.s["key"]) if self.s["user"] else f"Bearer {self.s['key']}"}
        return {**who, "Accept": self.form}

    def test(self) -> str:
        return f"The collection {text(self.ask('GET', '/').get('title'), 80)} answered."

    def marks(self, since: str) -> list[dict[str, Any]]:
        from .indicators import from_stix
        found, after = [], ""
        for _ in range(10):
            got = self.ask("GET", "/objects/", query={"added_after": zulu(since), "match[type]": "indicator", **({"next": after} if after else {})})
            found += from_stix(got.get("objects"))
            after = got.get("next") if got.get("more") is True and isinstance(got.get("next"), str) else ""
            if not after:
                break
        return found

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        shapes = {"address": "[ipv6-addr:value = '{}']", "hash": "[file:hashes.'SHA-256' = '{}']"}
        objects = []
        for i in indicators:
            if i["kind"] not in shapes:
                continue
            shape = shapes[i["kind"]] if ":" in i["value"] or i["kind"] == "hash" else "[ipv4-addr:value = '{}']"
            objects.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": zulu(campaign["last_time"]),
                            "modified": zulu(campaign["last_time"]), "valid_from": zulu(campaign["first_time"]), "name": f"{MARK} {campaign['id']}",
                            "pattern_type": "stix", "indicator_types": ["malicious-activity"], "pattern": shape.format(i["value"])})
        if objects:
            self.ask("POST", "/objects/", {"objects": objects}, headers={"Content-Type": self.form}, accept=(202,))
        return len(objects)


class Shodan(Adapter):
    id, title, kind, checked = "shodan", "Shodan", "Attack surface", DOCS
    about = "What the internet sees of your own public addresses, once a day: a port you did not expect is an alert (DET-125)."
    api = "https://api.shodan.io"
    fields = (Field("key", "API key", secret=True), Field("addresses", "Your public addresses", hint="Up to 20, separated by commas. Only addresses of your own company."),
              Field("expected", "Ports that are meant to be open", default="80,443"))
    can = ("exposure_in",)

    def test(self) -> str:
        self.ask("GET", self.api + "/api-info", query={"key": self.s["key"]})
        return "Shodan answered."

    def exposed(self) -> list[dict[str, Any]]:
        expected = {int(p) for p in re.findall(r"\d{1,5}", self.s["expected"])}
        found = []
        for value in [address(a) for a in self.s["addresses"].split(",")][:20]:
            if not value:
                continue
            got = self.http.send("GET", f"{self.api}/shodan/host/{part(value)}?key={part(self.s['key'])}", accept=(404,))
            if got.status == 200:  # 404: nothing of this address was seen
                ports = got.json().get("ports")
                found.append({"address": value, "unexpected": sorted({p for p in ports if isinstance(p, int)} - expected)[:50] if isinstance(ports, list) else []})
        return found


class AnthropicUsage(Adapter):
    id, title, kind, checked = "anthropic", "Anthropic usage report", "AI provider", DOCS
    about = "Compares what Anthropic counted for the SOC's own key with what the SOC itself asked for. More there than here is an alert (DET-118)."
    api = "https://api.anthropic.com"
    fields = (Field("key", "Admin API key", secret=True, hint="Not the key the agents use: an admin key of your organization."),
              Field("key_id", "Id of the SOC's API key", hint="apikey_... from the Claude Console"))
    can = ("usage_in",)

    def auth(self) -> dict[str, str]:
        return {"x-api-key": self.s["key"], "anthropic-version": "2026-10-21"}

    def test(self) -> str:
        got = self.ask("GET", self.api + "/v1/organizations/api_keys/" + part(self.s["key_id"]))
        return f"The key {text(got.get('name'), 60)} is {text(got.get('status'), 20)}."

    def usage(self, since: str) -> list[dict[str, Any]]:
        got = self.ask("GET", self.api + "/v1/organizations/usage_report/messages", query={
            "starting_at": zulu(since), "bucket_width": "1h", "api_key_ids[]": self.s["key_id"], "limit": 168})
        return [{"start": b.get("starting_at"), "end": b.get("ending_at"), "output": sum(int(r.get("output_tokens") or 0) for r in rows(b.get("results")))}
                for b in rows(got.get("data"))]


# --- Any other tool ---

class Webhook(Adapter):
    id, title, kind, checked = "webhook", "Any tool with a webhook", "Any other tool", "its own form"
    about = "Sends each chosen exchange as JSON to one address. The tool can push alerts back to this SOC with its own token."
    fields = (Field("url", "Address"), Field("header", "Header for the key", required=False, default="Authorization"), Field("key", "Value of that header", secret=True, required=False), CA)
    can = ("alerts_out", "message_out", "case_out", "indicators_out", "verdict_out")

    def auth(self) -> dict[str, str]:
        if self.s["key"] and not re.fullmatch(r"[A-Za-z0-9-]{1,60}", self.s["header"]):
            raise ConnectorError("The header's name is not valid.")
        return {self.s["header"]: self.s["key"]} if self.s["key"] else {}

    def _send(self, what: str, body: dict[str, Any]) -> None:
        self.http.send("POST", self.s["url"], self.auth(), {"from": "defender-soc", "what": what, **body})

    def test(self) -> str:
        self._send("test", {"title": f"{MARK} Connection test"})
        return "The address accepted a test message."

    def send_alert(self, alert: dict[str, Any]) -> str:
        self._send("alert", alert)
        return alert["id"]

    def message(self, note: dict[str, Any]) -> None:
        self._send("message", note)

    def message_end(self, note: dict[str, Any]) -> None:
        self._send("message_end", note)

    def open(self, case: dict[str, Any]) -> str:
        self._send("case_open", case)
        return case["campaign"]

    def note(self, ident: str, words: str) -> None:
        self._send("case_note", {"campaign": ident, "text": words})

    def close(self, ident: str, words: str) -> None:
        self._send("case_close", {"campaign": ident, "text": words})

    def state(self, ident: str) -> str:
        return ""  # a webhook cannot be asked

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        self._send("indicators", {"campaign": campaign["id"], "severity": campaign["severity"], "indicators": indicators})
        return len(indicators)

    def say(self, ident: str, words: str) -> None:
        self._send("verdict", {"id": ident, "text": words})


class SyslogCef(Adapter):
    id, title, kind, checked = "syslog", "Syslog, in CEF", "Any other tool", "the published CEF format"
    about = "Real alerts as CEF lines, which nearly every SIEM reads."
    fields = (Field("host", "Server"), Field("port", "Port", default="6514"), Field("how_sent", "Transport", default="tls", choices=("tls", "tcp", "udp")), CA)
    can = ("alerts_out",)

    @staticmethod
    def line(alert: dict[str, Any]) -> str:
        head = lambda v: str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")  # noqa: E731
        value = lambda v: str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")  # noqa: E731
        more = {"externalId": alert["id"], "src": alert["address"], "suser": alert["user"], "cs1Label": "campaign", "cs1": alert["campaign"], "cs2Label": "technique",
                "cs2": alert["technique"], "cn1Label": "confidence", "cn1": alert["confidence"], "rt": millis(alert["time"]), "msg": alert["explanation"]}
        return (f"<{8 * 13 + {'critical': 2, 'high': 3, 'medium': 4}.get(alert['severity'], 5)}>1 {zulu(alert['time'])} defender-soc defender-soc - {alert['id']} - "
                f"CEF:0|Defender SOC|Agentic SOC|1|{head(alert['rule'])}|{head(alert['name'])}|{ {'critical': 10, 'high': 8, 'medium': 5}.get(alert['severity'], 3)}|"
                + " ".join(f"{k}={value(v)}" for k, v in more.items() if v not in ("", None)))

    def _send(self, line: str) -> None:
        host, how = self.s["host"].strip(), self.s["how_sent"]
        if not HOST.fullmatch(host) or not self.s["port"].isdecimal() or not 0 < int(self.s["port"]) < 65536:
            raise ConnectorError("The server is a host name or address, the port a number.")
        where = (resolve(host, int(self.s["port"])), int(self.s["port"]))
        data = line.encode()
        try:
            if how == "udp":
                with socket.socket(socket.AF_INET6 if ":" in where[0] else socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(data, where)
                return
            with socket.create_connection(where, TIMEOUT) as s:
                with tls(self.s["ca"]).wrap_socket(s, server_hostname=host) if how == "tls" else s as safe:
                    safe.sendall(f"{len(data)} ".encode() + data)  # each line with its length first (RFC 6587)
        except OSError as e:
            raise ConnectorError(f"{host} could not be reached ({type(e).__name__}).") from None

    def test(self) -> str:
        self._send(self.line({"id": "TEST", "time": "2026-01-01T00:00:00+00:00", "severity": "low", "rule": "TEST", "name": f"{MARK} Connection test", "address": "", "user": "",
                              "campaign": "", "technique": "", "confidence": "", "explanation": ""}))
        return "A test line was sent. " + ("UDP does not say whether it arrived: look in the tool." if self.s["how_sent"] == "udp" else "The server took the connection.")

    def send_alert(self, alert: dict[str, Any]) -> str:
        self._send(self.line(alert))
        return alert["id"]


class McpServer(Adapter):
    """Any tool behind an MCP server. The person says, for each exchange, which of the server's tools does it and with what arguments;
    words in braces are filled in by the SOC. Used for the catalog's tools too, when they are connected through MCP."""
    id, title, kind, checked = "mcp", "Any MCP server", "Any other tool", "the MCP specification 2026-07-28, 2026-12-17"
    about = "You choose which of the server's tools does which exchange. This SOC is a plain client: no AI reads what the server says."
    fields = (Field("url", "MCP server address", hint="https://mcp.example.com/mcp (Streamable HTTP)"), Field("key", "Access token", secret=True, required=False),
              Field("header", "Header for the token", required=False, default="Authorization"), CA)
    can = ("alerts_in", "indicators_in", "alerts_out", "message_out", "case_out", "indicators_out", "verdict_out", "actions")
    actions = ("block_address", "isolate_host", "suspend_user", "end_sessions")
    # What each step may be mapped to, and the words it fills in.
    STEPS = {"alerts_in": ("since",), "indicators_in": ("since",), "alerts_out": ("id", "title", "severity", "explanation", "campaign", "address", "user", "time"),
             "message_out": ("campaign", "severity", "text"), "message_end": ("campaign", "text"), "case_open": ("campaign", "title", "severity", "text"),
             "case_note": ("id", "text"), "case_close": ("id", "text"), "case_state": ("id",), "indicators_out": ("campaign", "severity", "value", "kind"),
             "verdict_out": ("id", "text"), "block_address": ("target", "reason"), "undo_block_address": ("target", "reference"), "isolate_host": ("target", "reason"),
             "undo_isolate_host": ("target", "reference"), "suspend_user": ("target", "reason"), "undo_suspend_user": ("target", "reference"),
             "end_sessions": ("target", "reason")}

    def __init__(self, settings: dict[str, str], http_: Any = None, steps: dict[str, Any] | None = None):
        super().__init__(settings, http_)
        self.steps = steps or {}
        self.mcp = Mcp(self.s["url"], self.s["key"], self.http, self.s["header"] or "Authorization")

    def test(self) -> str:
        self.seen = self.mcp.tools()
        return f"The MCP server offers {len(self.seen)} tool(s)."

    def _fill(self, value: Any, words: dict[str, Any]) -> Any:
        if isinstance(value, dict):
            return {k: self._fill(v, words) for k, v in value.items()}
        if isinstance(value, list):
            return [self._fill(v, words) for v in value]
        if isinstance(value, str):  # one pass: what is filled in is never read for braces again
            return re.sub(r"\{([a-z_]+)\}", lambda m: str(words[m[1]]) if m[1] in words else m[0], value)
        return value

    def _do(self, step: str, words: dict[str, Any], needed: bool = True) -> Any:
        chosen = self.steps.get(step)
        if not chosen:
            if needed:
                raise ConnectorError(f"No tool of the MCP server is chosen for {step.replace('_', ' ')}.")
            return None
        return self.mcp.call(chosen["tool"], self._fill(chosen.get("arguments") or {}, words))

    def pull(self, since: str) -> list[dict[str, str]]:
        chosen = self.steps.get("alerts_in") or {}
        return [loose(i, chosen.get("fields")) for i in items_of(self._do("alerts_in", {"since": zulu(since)}), chosen.get("list", ""))[:200]]

    def marks(self, since: str) -> list[dict[str, Any]]:
        from .indicators import from_stix
        got = self._do("indicators_in", {"since": zulu(since)})
        if isinstance(got, dict) and (found := from_stix(got)):
            return found
        return [{"kind": MARKS.get(str(i.get("type")), str(i.get("kind") or i.get("type") or "")), "value": text(i.get("value") or i.get("indicator"), 300)}
                for i in items_of(got)]

    def send_alert(self, alert: dict[str, Any]) -> str:
        self._do("alerts_out", alert)
        return alert["id"]

    def message(self, note: dict[str, Any]) -> None:
        self._do("message_out", note)

    def message_end(self, note: dict[str, Any]) -> None:
        self._do("message_end", note, needed=False)

    def open(self, case: dict[str, Any]) -> str:
        got = self._do("case_open", case)
        found = next((v for k in ("id", "key", "number", "case_id", "ticket_id", "result.id", "result.key") if (v := dig(got, k)) and isinstance(v, (str, int))), "") \
            if isinstance(got, dict) else ""
        return text(found, 80) or case["campaign"]

    def note(self, ident: str, words: str) -> None:
        self._do("case_note", {"id": ident, "text": words}, needed=False)

    def close(self, ident: str, words: str) -> None:
        self._do("case_close", {"id": ident, "text": words}, needed=False)

    def state(self, ident: str) -> str:
        got = self._do("case_state", {"id": ident}, needed=False)
        return text(next((v for k in ("status", "state", "status.name") if isinstance(v := dig(got, k), (str, int))), ""), 40) if isinstance(got, dict) else ""

    def share(self, campaign: dict[str, Any], indicators: list[dict[str, str]]) -> int:
        for i in indicators:
            self._do("indicators_out", {"campaign": campaign["id"], "severity": campaign["severity"], **i})
        return len(indicators)

    def say(self, ident: str, words: str) -> None:
        self._do("verdict_out", {"id": ident, "text": words})

    def act(self, action: str, target: str, reason: str) -> tuple[str, str]:
        got = self._do(action, {"target": target, "reason": reason})
        reference = text(next((v for k in ("id", "reference", "result.id") if isinstance(v := dig(got, k), (str, int))), ""), 80) if isinstance(got, dict) else ""
        return f"The MCP server's tool for {action.replace('_', ' ')} ran for {target}.", reference

    def undo(self, action: str, target: str, reference: str) -> str:
        self._do(f"undo_{action}", {"target": target, "reference": reference})
        return f"The MCP server's tool that takes back {action.replace('_', ' ')} ran for {target}."

    def can_undo(self, action: str) -> bool:
        return f"undo_{action}" in self.steps


CATALOG: dict[str, type[Adapter]] = {a.id: a for a in (
    Splunk, Sentinel, QRadar, Elastic, WazuhIndexer, ServiceNow, Jira, TheHive, Xsoar, PagerDuty, Opsgenie, Slack, Teams, CrowdStrike, CortexXdr, DefenderEndpoint,
    SentinelOne, Okta, Entra, Cloudflare, Misp, Taxii, Shodan, AnthropicUsage, Webhook, SyslogCef, McpServer)}
