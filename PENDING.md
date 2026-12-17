# What is pending

Written on 2026-12-17, when the user asked for everything still open to be put in one place. It covers the work that was stopped
part-way that day, what waits for a person, and the older open items from `AGENTS.md`, `PLAN.md` and `FIXES.md`.

When an item is done, take it out of here and record the change in `CHANGELOG.md`. An item is done only when it is built, tested
and, where it says so, seen on the live application.

## 1. Waiting for a person

Nobody but a person can do these.

1. **Push to GitHub.** The day's work is one local commit (`7beaefe`); the team's repository is still at `435f525`. Double-click
   `push-to-github.bat` in your Downloads folder and sign in to GitHub in the window that opens. After it, compare GitHub's `main`
   with this folder. Later work is in newer local commits; the same file pushes them too.
2. **Approve the response plan** on the Response page. It was approved at 05:21 UTC on 2026-12-17 and the plan changed later that day
   (the decoy step), which ends an approval. Until it is approved again the SOC detects and judges but changes nothing by itself.
3. **Say yes to a live run that uses the AI key:** a case to its end, a new agent, a new rule. It was asked for on 2026-12-17 and
   stopped before it began.
4. **Phone notifications** (to the team lead's phone) and **the company's AI gateway** (replaces Claude by changing `.env` only).
5. **`FIXES.md`:** 15 fixes are marked and not made (Attack Trajectory 7, Signals 8), and 42 wait for your word (Users and
   Entities 8, Response 6, Cases 6, Agents 6, Business Resilience 5, Evaluation 3, Detection 3, Observability 3, Command Center 2).
   `FIXES.md` has not been gone through since the ARTEX gap work, which may have closed some of them (the lesser step when nobody
   answers, unsure alerts judged again for six hours, the shield's reports as alerts). Checking it against the code is itself open.

## 2. Connectors: what is left

The connectors, the Settings page, the exchange both ways and the nine ARTEX rows were built on 2026-12-17 (`CHANGELOG.md`). Left:

- **No connector has run against the real product.** There are no accounts or licences for them here. Each is written from the vendor's
  published API and tested against a local stand-in. For Splunk, ServiceNow, Cortex XSOAR, SentinelOne, Slack, the Wazuh indexer and
  TAXII the vendor's current documentation could not be read, so check those first. To connect one: Settings, Add a tool, its address
  and key, Test, then Turn on.
- A tool on another machine can push alerts to `/hook/<connector>` only through a proxy the company runs: the collector listens on this
  computer only.
- T25 turns covered when marks are in force (a STIX file, MISP or a TAXII server), T27 when Anthropic's usage report is connected (an
  Admin API key and the id of the SOC's key, from you).
- Not in the catalog, to be reached through the webhook, syslog or an MCP server: Google Security Operations, Palo Alto and Fortinet
  firewalls, Datadog, Sumo Logic and others.

## 3. Before this can be deployed

It is a lab, and said so on 2026-12-17:

- Everything runs on one machine and listens on that machine only; there is no TLS between the parts.
- One sign-in key for the SOC's page, so people cannot be told apart: no roles and no two-person approval.
- It would sit on top of a company's SIEM and tools, not replace them. The three connections it needs (signals in, results
  out, response) are built (section 2), and none has been tried against a real product.
- Parts that work in tests have not been seen working live: section 4.

## 4. Older open items

From `AGENTS.md` (Current state) and `PLAN.md`:

- **Not proven live:** a case to its end, an agent the factory created, a rule the Rule Author wrote and a person approved.
- **Added on 2026-12-17 and covered by tests, not yet watched on the live application:** asset discovery, patching before and
  during an attack, the recovery clock, the audit trail, the flood guard, the false-alarm model; DET-104, DET-105 and DET-108 to
  DET-118; the lesser step when nobody answers; decoys planted during an attack; practice rounds scored by themselves; seals and
  retention of the events.
- **Never run:** the Wazuh manager (`infra/wazuh/`); a round against the teammate's attacker.
- **Not built:** roles and two-person approval; a brief at the start of an agent case (it would call the AI provider);
  probation for agents the factory creates; the demo script (two demo videos exist, in the Downloads folder).
- **ARTEX rows not in this lab (11):** T7, T9, T10, T12 to T16, T18, T20, T30. They need an identity provider, a directory or a
  cloud account. Connectors to Okta and Entra ID would bring a part of T30 in.
- `PLAN.md`'s status column is older than the gap work in places (it still lists event chaining, retention and decoys during an
  attack as not built). It has not been brought up to date.

## 5. Offered, not asked for

- The demo voice-over recorded again with another voice.
- A demo take with the response plan approved (only a person can approve it).
- The Defense Simulation page recorded as an MP4.

## 6. Where things stand on this machine

- Git: branch `main`, ahead of the team's repository by the commits made here since 2026-12-17.
- Tools unzipped in the user's profile, not on PATH: Node.js 24 and portable Git. `AGENTS.md` says where.
