# What is pending

Written on 2026-12-17, when the user asked for everything still open to be put in one place, and brought up to date on 2026-12-18. It covers the work that was stopped
part-way that day, what waits for a person, and the older open items from `AGENTS.md`, `PLAN.md` and `FIXES.md`.

When an item is done, take it out of here and record the change in `CHANGELOG.md`. An item is done only when it is built, tested
and, where it says so, seen on the live application.

## Next steps, in order

The order is a suggestion. "Needs" says what has to come from a person first; the numbers point to section 1.

| # | Step | Why | Needs |
|---|---|---|---|
| 0 | Add application 2, `https://ctem-devsecops-demo-platform.onrender.com`, and application 3, `https://ommkar.in`, on the Applications page (application 1, Juice Shop, is done: see below) | Only what goes through an application's guarded address is seen | A person adds each and confirms it is theirs |
| 0a | Before the demo: start Juice Shop on port 3001 (`$env:PORT=3001; node build/app` in its folder), then the SOC with `--listen` on this VM's address; check port 3000 answers | Juice Shop's process ended by itself on 2026-12-18 at about 08:40 UTC (exit code 127, cause not found), after the SOC was stopped on the user's word | Nobody: a start |
| 0b | A dynamic scan with Nuclei or ZAP as well, on a copy with its own ports | The SOC's own dynamic scan (`security/dast.py`, 133 checks) passes; an outside scanner would add its templates | A yes to download one |
| 1 | Watch one AI agent's action refused by a guardrail on the live application (a made-up target, or outside the plan) | Autonomous mode's agent guardrails are tested, not yet seen live | A live AI case (item 4) |
| 2 | Auto patching of packages: when Trivy names a vulnerable one, prepare the fixed version on a separate copy, run all the tests there, and put it on the Response page for a person to accept | Today a vulnerable package is only shown | A yes to build it |
| 3 | Decide about the two doors the register found, then close or keep them | Customer records can be asked for from outside, and uploaded documents open without a sign-in | Two decisions (item 2) |
| 4 | One live run with the AI models: a case to its end, a new agent, a new rule | The agents have not been seen finishing a case. The Vertex models are set in `.env` and answered on 2026-12-18 | A yes, as it costs money (item 3) |
| 5 | Read the assets of the Google Cloud project, read-only | The register knows this computer only: no cloud account, no other server or laptop | The project owner's yes (item 4) |
| 6 | Connect one real security tool and test it | No connector has run against a real product | An account and key for one tool (section 2) |
| 7 | A round against the teammate's attacker | All scores so far are against our own practice attackers | A time agreed with the teammate |
| 8 | Roles and two-person approval | The SOC has one sign-in key, so it cannot tell people apart | Who the people are, and which decisions need two (item 6) |

Smaller, after these: let Trivy check the Wazuh image (a download from Docker Hub, and Wazuh does not run here), and find a way to check Python and
Windows themselves; try the Trivy set-up of `ASSETS.md` on a second computer.

## 1. Waiting for a person

Nobody but a person can do these.

1. **The response plan is no longer waiting:** since 2026-12-18 the SOC runs in autonomous mode (the user's choice), so the plan is in
   force without a person. A person can turn that off on the Response page. **Mark eight alerts as false alarms** on the Signals page:
   they name this computer and came from the SOC's own self-test (an AI assistant was refused when it tried; that word is a person's).
   **Windows firewall:** an administrator must let the guarded port (3000) in, for attackers on other machines.
   **For the hosted applications:** give the address (or port, or folder, or log) of each of the three on the Applications page, and tell the attackers to use the guarded addresses. **For the vendors:** say whether there is a CrowdStrike or
   Palo Alto account or MCP address; without one, `python -m infra.practice_mcp` shows the flow with invented alerts.
2. **Two doors the asset register found** (Assets page): should the gateway pass `/records-api` on from outside at all, and should uploaded documents
   need a sign-in? Suggested: close the first (and move the decoy that lies behind it), and yes to the second.
3. **Add the Vertex lines to `.env`** (`VERTEX.md`, "Set it up"), then **say yes to a live run that uses the AI models:** a case to its end, a new
   agent, a new rule. It was asked for on 2026-12-17 and stopped before it began. The 3 findings of `FIXES.md` still open need this run. Ten
   more are partly made; `FIXES.md` says what is left of each.
4. **Reading the Google Cloud project this machine runs in**, read-only, with its owner's yes. Asked on 2026-12-17, not answered yet.
5. **Phone notifications** (to the team lead's phone) and **the company's AI gateway** (replaces Claude by changing `.env` only).
6. **Roles and two-person approval:** say who the people are and which decisions need two of them.

## 2. Connectors: what is left

The connectors, the Settings page, the exchange both ways and the nine ARTEX rows were built on 2026-12-17 (`CHANGELOG.md`). Left:

- **No connector has run against the real product.** There are no accounts or licences for them here. Each is written from the vendor's
  published API and tested against a local stand-in. For Splunk, ServiceNow, Cortex XSOAR, SentinelOne, Slack, the Wazuh indexer and
  TAXII the vendor's current documentation could not be read, so check those first. To connect one: Settings, Add a tool, its address
  and key, Test, then Turn on.
- At the first connection to CrowdStrike or Cortex XDR, check that hash, program, command line and "what the tool did" arrive: their names come from knowledge of the APIs.
- To decide: should two separate tools that agree count as a real attack by themselves? Today they raise the score and a person decides.
- Cortex XDR's MCP server does not publish the arguments of `get_issues`: check them at the first connection.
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

- The saving through routing, caching and specialists is not measured yet: it needs one live run with AI models (section 1, item 3). The five AI cases so far cost at most $5.17 each, and none reached its end.

## 4. Older open items

From `AGENTS.md` (Current state) and `PLAN.md`:

- **What lessons are worth:** the SOC now reviews each finished attack and a person accepts lessons, but no live AI case has read one yet, and nothing shows yet that the next defense gets better.
- **The meaning of "restart an entire organization"** is our reading (close, clean in order, prove, open). Ask the team lead whether they meant the same. A backup to compare the records with does not exist.
- **Not proven live:** a case to its end, an agent the factory created, a rule the Rule Author wrote and a person approved.
- **Added on 2026-12-17 and covered by tests, not yet watched on the live application:** asset discovery, patching before and
  during an attack, the recovery clock, the audit trail, the flood guard, the false-alarm model; DET-104, DET-105 and DET-108 to
  DET-118; the lesser step when nobody answers; decoys planted during an attack; practice rounds scored by themselves; seals and
  retention of the events.
- **Attacks the SOC still misses**, from the first scored practice round (100 of 3,311 actions): mostly the taking of data with a valid
  account, and the request flood. The Evaluation page lists them by technique.
- **Never run:** the Wazuh manager (`infra/wazuh/`); a round against the teammate's attacker.
- **Not built:** roles and two-person approval (item 6 of section 1); the demo script (two demo videos exist, in the Downloads folder).
- **ARTEX rows not in this lab (11):** T7, T9, T10, T12 to T16, T18, T20, T30. They need an identity provider, a directory or a
  cloud account. Connectors to Okta and Entra ID would bring a part of T30 in.

## 5. Offered, not asked for

- The demo voice-over recorded again with another voice.
- A demo take with the response plan approved (only a person can approve it).
- The Defense Simulation page recorded as an MP4.

## 6. Where things stand on this machine

- Git: branch `main`. GitHub had everything up to `dd67b73` on 2026-12-17. Commit `24d74c7` and the work of 2026-12-18 (not yet
  committed: autonomous mode, the guardrails, the security scans, the Juice Shop fixes, the README) wait for the user's word.
- Juice Shop: its source folder is in the user's Downloads folder; it runs on port 3001, guarded by the SOC on 3000.
- Optional tools in `tools/` (never committed): Trivy, the Azure CLI, and the scanners' own environment `tools/sast/`.
- Tools unzipped in the user's profile, not on PATH: Node.js 24 and portable Git. `AGENTS.md` says where.
