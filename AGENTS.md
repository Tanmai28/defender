# Agentic SOC: the defender

A live Security Operations Center run by AI agents, for a hackathon in which a teammate's agentic attacker attacks the real
gateway on port 8100. The project answers a three-part problem statement: (a) define a SOC, (b) create the agents that
represent it, (c) create the agents that create those agents. `PLAN.md` is the agreed plan and its progress.

Everything shown is live: computed from the SOC's own database, traceable to the events behind it. Nothing is simulated except
what is labelled so on purpose: the 20 customers, the practice attackers, the planted weak points of the Portal, and the
Defense Simulation page, a scripted scenario that says so on the page. What the
customers and the practice attackers send is real: requests through the gateway, logged and judged like anyone's.

There are three groups of agents, so say which one you mean:

- **Factory agents** (Architect, Builder, Reviewer) are prompts in `soc_factory/factory.py`; the **Rule Author** is in
  `soc_app/supervisor.py`. They create agents and detection rules.
- **SOC agents** (triage analyst, investigator and so on) are YAML specs in `agents/`, plus those the factory created (kept in
  `runs/`). Each leads **sub-agents**, defined in the same file. Only sub-agents have tools.
- **The Supervisor** and the **Orchestrator**: the Supervisor finds in code what the team is missing and asks the factory to fill
  it; the Orchestrator is an AI agent that assigns work between the main agents, and has no tools.

The lifecycle is Identify, Monitor, Detect, Protect, Self-heal, Manage, always in that order. Monitoring also runs continuously
underneath all phases.

## Who decides what

Code decides blocking, verdicts, scores, predictions and every safety limit. AI agents investigate, explain, choose the next
agent, and write new agents and rules. A person approves the response plan, and whatever is outside it, unless autonomous mode is
on (the user's choice on 2026-12-18, see Safety rules).

## Commands

Use the project's virtual environment, in PowerShell from the project root:

```powershell
python run.py                                           # the SOC (port 8000) and the infrastructure it protects (gateway 8100); no practice data until a person presses Start practice data
python run.py --practice                                # the practice customers and attackers at once, as before
python run.py --build                                   # build web/src first, after changing it (needs Node.js)
python run.py --no-infra                                # the SOC only
python run.py --no-attacks                              # no practice attackers: for a round the teammate's attacker plays
python run.py --real-only                               # for real applications: no practice traffic, own data in runs/live
# run.py is a launcher: when a person removes all data (Data Pipeline, Start from scratch) it starts the SOC again, empty
python run.py --listen 10.0.0.5                         # the gateway and decoys also listen there, for an attacker on another machine
.\.venv\Scripts\python.exe -m infra --reset             # the infrastructure only, put back as before any attack
.\.venv\Scripts\python.exe -m unittest discover tests   # no AI, no phone; starts the real infrastructure on free ports; about 30 minutes in one go
.\.venv\Scripts\python.exe -m soc_factory validate      # check agents/ against the charter
.\.venv\Scripts\python.exe -m soc_factory check         # calls the AI provider: one small request per model
.\.venv\Scripts\python.exe -m soc_factory build         # calls the AI provider, many requests: the factory creates a whole team
docker compose -f infra/wazuh/docker-compose.yml up -d  # the Wazuh manager (open-source SIEM); optional
```

After any change, run the tests and `validate`. The whole suite (about 450 tests) takes about 20 minutes when three parts run at the
same time (this machine has four cores; the third part is the longest): `tests.test_brain`; `tests.test_infra tests.test_response tests.test_real`; and the rest, each with
`python -m unittest <modules>`. Run long test runs in the background, and do not change files the tests load
(rules, the charter, agents) while one is running.

Ask the user before anything that calls the AI provider (`check`, `build`, opening a case, filling a gap, turning on automatic
cases or the Supervisor): the user asked for the key to be used only when needed. Ask before `notify` too: it messages a phone.
Never approve the response plan or a waiting request on the user's running application yourself: that yes is a person's (autonomous mode, which
the user chose, is the code's, not yours). To test automatic
response, write a test; tests start their own infrastructure.

## Keep a record of every change

Required by the user. A change is not finished until `CHANGELOG.md` has an entry for it: what changed, why, which files, and how it
was checked, or that it was not. This covers code, settings, installs and fixes. Put new entries first, under the date. Never rewrite
an old entry, and never include keys, topic names or account details.

Nothing is pushed to any git remote: local commits only, in this project's own repository. The home folder is a separate
repository that must never be committed to.

## Where things are

| File | Purpose |
|---|---|
| `README.md` | For someone new: what the application is, install, run, protect a real application, autonomous mode and its guardrails, the pages, practice data, troubleshooting. Keep it true when behavior changes |
| `SOC_DEFINITION.md` | What a SOC is, for people |
| `charter.yaml` | The same definition for the factory: phases, capabilities, allowed tools, separated duties |
| `PLAN.md` | The agreed plan, its phases and what is done |
| `FIXES.md` | Every fix the page-by-page review found, marked or waiting for the user's word, and the order to make them |
| `PENDING.md` | Everything still open in one place: the next steps in order, what waits for a person, older open items. Take an item out when it is done |
| `ASSETS.md` | What counts as an asset, the least to know about each, and how the SOC finds them |
| `ATTACKER_CONTRACT.md` | Scope, rules of engagement and the ground-truth log for the teammate's attacker |
| `soc_factory/factory.py` | Factory agents and the retry loop |
| `soc_factory/orchestrator.py` | The Orchestrator: assigns work to the main agents. No tools |
| `soc_factory/gate.py` | Policy checks on every proposed team and agent |
| `soc_factory/soc.py` | Runs a case: agents, sub-agents, approvals, evidence, rules for closing |
| `soc_factory/tools.py` | Tool catalog: names, parameters, `needs_approval` |
| `soc_factory/llm.py` | The only module that calls an AI model: Claude through Anthropic's SDK, or any OpenAI-compatible provider, from `.env` |
| `soc_factory/vertex.py` | Google Cloud Vertex AI: the sign-in with a service-account key file, and the region of each model |
| `VERTEX.md` | How to set up Vertex AI, which of its models work, and what to know |
| `soc_factory/scripted.py` | Scripted model replies, used by the tests only |
| `soc_factory/notify.py` | Messages to a phone through ntfy |
| `.env` | The AI provider's address, key and models. Never open, print, copy or commit it. `.env.example` explains it |
| `run.py` | Starts the application |
| `infra/` | The real company infrastructure the SOC protects: gateway, Portal, Records API, decoys, host sensor, normal customers. One process each |
| `infra/portal.py` | The Portal (sign-in, document upload) and its planted weak points (`WEAKNESSES`). Keep every weakness inside the Portal's folder |
| `infra/traffic.py` | The 20 customers: own hours, browsers, documents, a phone for some (addresses 127.0.0.11 to .30, phones .111 to .130) |
| `infra/intruders.py` | The practice attackers: 15 kinds of real attack from 127.66.x.y, held to about 15 of every 100 events. Their own record goes to `runs/infra/practice/` |
| `infra/shield.py` | The gateway's shield: what it recognizes as an attack from one request (`SIGNATURES`), watch and stop mode, and its limits |
| `infra/site/` | The approved copy of the Portal's files. Rebuilds restore it; the host sensor compares with it |
| `infra/shipper.py` | Sends every log to the SOC's collector. Moves on only after the collector confirms |
| `infra/wazuh/` | The Wazuh manager's compose file, configuration and rules for the infrastructure's logs. Not yet run |
| `runs/` | The SOC's database `soc.db`, the infrastructure's state and logs, datasets, case files. Never edit by hand, never commit |
| `local/infra.json` | The infrastructure's secrets. Never print or commit it |
| `soc_app/telemetry.py` | The collector (port 8120, token), the SQLite store, sensor health. Event content is untrusted |
| `soc_app/wazuh.py` | Follows a Wazuh manager's `alerts.json` and stores each alert as an event of the component `wazuh` |
| `soc_app/detections.yaml` | The detection rules. A new rule starts as `status: draft` and is replayed first; a person approves making it active |
| `soc_app/detection.py` | Applies the rules in code to every stored event: alerts, evidence, campaigns, replay. No AI |
| `soc_app/verify.py` | The Verifier: real, not clear or false alarm for every alert, with scored reasons. Holds and releases the response |
| `soc_app/ueba.py` | Behavior of accounts and addresses, risk over time, the forced re-check and the question to the application's owner. Also what kinds of request customers send, and the alert DET-101 for a client that behaves like no customer |
| `soc_app/predict.py` | The attack graphs: `STEPS` for the Portal, `APP_STEPS` for hosted applications. Next-step predictions, their measured accuracy, hardening in advance. An attack is predicted only on the graphs it was seen on |
| `soc_app/response_plan.yaml` | The response plan a person approves: what the SOC may do by itself, and the playbook |
| `soc_app/response.py` | The real response tools, the plan check, requests for a person, the record, repair checks, the stop switch, change limit and undo |
| `soc_app/defense.py` | The defense for each kind of attack, worked out in code, including the virtual patch before the real fix |
| `soc_app/assets.py` | Asset discovery: declared systems, listening ports, Portal accounts and sensors, swept every 20 s; DET-102 and DET-103 for what appears |
| `soc_app/register.py` | The asset register, swept every 5 s: what attackers, visitors, the SOC's own check, the sweep and the company's list each show, confirmed by the applications, with what is missing. `involved` says which assets an attack went to, by their id |
| `soc_app/vulnscan.py` | Known vulnerabilities: runs Trivy (`tools/trivy/`, never committed) on the package lists for the asset register. Off unless `run.py` turns it on, so no test runs it |
| `soc_app/patching.py` | Patching before the attack: the Portal's self-test and secret scan every 30 s, patches through the plan, proof, DET-107 |
| `soc_app/recovery.py` | The recovery clock: from the first suspicious event to contained, covered and every repair proven, within `recover_within_minutes`, and then nothing getting through for `SETTLE` seconds. An attack that comes back is opened again |
| `soc_app/guard.py` | The flood guard: DET-106 when alerts arrive faster than anyone can read, and only critical automatic cases meanwhile |
| `soc_app/fpmodel.py` | The false-alarm model: logistic regression on the Verifier's features, labels from people and decoys, cross-validated |
| `soc_app/audit.py` | The hash-chained audit trail of every action and every person's word on an alert; `GET /api/audit` checks the chain |
| `soc_app/artex.py` | The 32 behaviours of ARTEX-style attacks, how this SOC covers each, and which of its detections fired live |
| `soc_app/fallback.py` | When nobody answers: past a deadline by severity, the lesser step the plan allows (a speed limit for a block, a re-check for a lock) |
| `soc_app/operations.py` | The operations correlator: addresses that share a client, a program or targets joined into one operation, DET-110 |
| `soc_app/connect.py` | The connectors: settings, what goes in and out, the push hook, limits, person-only outside actions. Secrets in `local/connectors.json` |
| `soc_app/connectors.py` | The catalog: one adapter for each of the 27 outside tools, and any MCP server |
| `soc_app/tactics.py` | Prediction for attacks that connected tools report: the next MITRE ATT&CK tactic, checked against what came |
| `soc_app/sources.py` | Figures by source of data and by service, for Observability, Detection, Evaluation and Business Resilience. What is not known is None, never a guess |
| `soc_app/wire.py` | The careful HTTP client and the small MCP client every adapter uses: https only, no redirects, size and time limits |
| `soc_app/indicators.py` | The indicator feed: known marks from a person, a STIX file, a connected tool or this SOC's own campaigns; DET-119 |
| `infra/netwatch.py` | The outbound sensor inside each company service: where it connects, with the host name it looked up |
| `soc_app/egress.py` | What each connection out means: capture, paste, tunnel or chat service (DET-122), public resolver (DET-121), listed host, anywhere else |
| `soc_app/supplychain.py` | The pinned packages and images are still what was chosen; DET-120 for one that differs |
| `requirements.in` | The five packages the project chose. `requirements.txt` pins them and all they need by version and SHA-256 |
| `local/connectors.json` | The connected tools' settings and secrets. Never open, print or commit it |
| `web/src/settings.jsx` | The Settings page: connect a tool through its API or an MCP server, the indicator feed, what was exchanged |
| `infra/apps.py` | The applications behind the gateway: a guarded address each, the virtual patches for them (`PATCHES`), sign-ins noticed in passing |
| `infra/mlgate.py`, `infra/model/` | The pre-trained model that reads every request before the application does, with its licence. Not trained here |
| `infra/practice_mcp.py` | A stand-in for CrowdStrike's and Cortex's MCP servers, with alerts labelled as invented |
| `soc_app/applications.py` | The applications a person added: self-test, findings with proof, cover and proof, pages, attackers, packages |
| `soc_app/intake.py` | Every event in one form before it is stored; noise and repeats counted by source |
| `soc_app/logsource.py`, `soc_app/packages.py` | An application's own log file; its package lists compared with OSV on a person's click |
| `soc_factory/routing.py` | Which model for which weight of work, and the prices |
| `soc_app/economy.py` | What the AI cost, the daily limit, and what a volume of data would cost |
| `soc_app/learning.py` | Reviews every finished attack in code and proposes lessons; a person's yes writes them to `lessons`, which agents read |
| `soc_app/azurelogs.py` | An Azure Log Analytics workspace's App Service request logs and activity log, read only, on a person's toggle (Applications page); the token from the Azure CLI, in memory only |
| `soc_app/practice.py` | The practice customers and attackers, started and stopped only by a person's click (Command Center, Data Pipeline), never with `--real-only` |
| `soc_app/fresh.py` | Start from scratch: a person removes all the data (Data Pipeline page); it is moved to `runs/archive`, and `run.py`'s launcher starts the SOC again, empty |
| `soc_app/restart.py` | Restarts the whole organization: close, sign-ins, data, applications, then a person opens what was proven |
| `web/src/after.jsx` | The pages What We Learned and Restart |
| `tests/test_whole.py` | The SOC put together as `run.py` does it, asked for every page. The other tests build only the parts they need |
| `soc_app/reposcan.py` | The repository scan: real keys in the project's own files, DET-117. Never opens `.env`, `local/`, `runs/` |
| `soc_app/seals.py` | Seals on the stored events (a hash chain over the evidence) and their retention, with an anchor for what was removed |
| `infra/practice_rounds.py` | Practice rounds scored by themselves after each ends, against the practice attackers' own log, outside the SOC |
| `soc_app/real.py` | Cases: the agent team's tools on the real infrastructure (`RealEnvironment`), and the desk that opens cases (`CaseDesk`) |
| `soc_app/supervisor.py` | The Supervisor: gaps found in code, filled by the factory. The Rule Author's run |
| `soc_app/activity.py` | Every agent step, handover and AI call; the hourly AI budget |
| `soc_app/metrics.py` | The funnel, speed, business resilience, deadlines, coverage |
| `soc_app/arena.py` | Rounds of attacker against defender, scored against the attacker's own log after the round |
| `soc_app/dataset.py` | The labelled dataset of the real events |
| `soc_app/exports.py` | Rules as Sigma, a campaign's indicators as STIX 2.1, the draft of an incident report. No AI |
| `soc_app/runs.py` | Runs agent work in the background: cases, new agents, new rules |
| `soc_app/server.py` | Web server and JSON API, standard library only, this computer only. `App.attach` puts the SOC together |
| `web/src/` | The React code. `web/dist/` is built from it: never edit it |
| `web/src/simulation.jsx` | The Defense Simulation page: a scripted scenario of 320 attacker agents, played in 110 seconds in the browser only and labelled a simulation. It reads nothing from the API and sends nothing |
| `tests/` | Each test starts its own infrastructure in a temporary folder and sends real requests |
| `CHANGELOG.md` | The record of every change, newest first |
| `SECURITY_REVIEW.md`, `security/reports/` | The code scans (Bandit, Semgrep, Trivy) and the dynamic scan: what was found, fixed and accepted, and how to run them again |
| `security/dast.py` | The dynamic scan (DAST) of the SOC itself: starts its own SOC on free ports and attacks it from outside, 133 checks; also `tests/test_dast.py` |
| `soc_factory/programs.py` | `find_program`: a program by name from the absolute PATH folders only, never the current folder |

## Safety rules

These are the point of the design. Do not weaken one to make a test or a run pass; if a task seems to need that, ask the user.

- Safety limits live in code, never only in a prompt, because prompts are generated.
- Every tool that changes a real system sets `needs_approval=True` in `tools.py`. Only an explicit yes from a person counts as
  approval: to the response plan, or to one request. The one exception is autonomous mode (below), which the user chose, and
  which never covers what `Responder.only_a_person` keeps for a person.
- Responses run by themselves only inside `soc_app/response_plan.yaml`, which a person approves on the Response page (or which is in
  force by itself in autonomous mode); code checks
  every action against it, and a changed plan needs a new approval. Whatever the plan says, a person is asked for: isolating or
  reconnecting the Records/Payments API, lifting a block, a repair that failed its check three times, new detection rules and
  lessons, anything while the stop switch is on, anything past 40 automatic changes in ten minutes, and blocking the address of an
  established customer (`_why_ask`). Never let the plan loosen these, and never store, log or return a new service password.
- The gateway's shield refuses requests by itself only in stop mode, and only a person turns that on (`Responder.set_shield`,
  the Response page). Its limits are in `infra/shield.py`: it never holds an established customer, holds at most 30 senders in
  ten minutes, and a hold ends after 15 minutes. The stop switch puts it back to watching, and a gateway whose stop mode no
  person chose in the SOC's record is set back to watching (`tell_shield`). It never reads a password. Do not loosen these.
- Autonomous mode: the user chose on 2026-12-18 that the SOC acts without a person (`Responder.autonomous`, on by default from `run.py`,
  a person turns it off on the Response page; withdrawing the plan turns it off too). The plan then counts as approved, the self-scan
  patches by itself, and what the SOC's own code proposed outside the plan goes ahead after 5 s (`fallback.AUTONOMOUS_AFTER`). It never
  loosens `Responder.only_a_person`, the plan's `never` list, the change limit (which counts these changes too) or the stop switch.
  AI agents get no more: in autonomous mode an agent's action outside the plan is refused, not asked; every agent's action must name
  a target, weakness, item or path that the case's alert or a tool result already holds (`RealEnvironment.ungrounded`); and at most
  `MAX_AGENT_CHANGES` per case. New detection rules and lessons still go to a person. Do not widen it.
- When nobody answers: the user chose on 2026-12-18, for a live demo, that a person may let what the SOC proposed run after 30 s without an answer
  (`Fallback.go_ahead`, the Response page, off by default). It never loosens `Responder.only_a_person` or the plan's `never` list. Do not widen it.
- Only alerts the Verifier rates real set off the playbook. Hardening in advance changes the application for everyone, so it
  runs only for a campaign rated real and still active. The one exception, chosen by the user on 2026-12-17: patching before the
  attack (`soc_app/patching.py`, `patch_before_attack` in the plan) closes the Portal's open weak points and quarantines exposed
  secrets with no attack under way. It acts only through the approved plan, like every other action, and a person can pause it on
  the Response page (`POST /api/response/patching`), for example so that a round's attacker finds the planted weak points open.
- What an attacker asks for is only a lead: the asset register lists a door only when the application confirms it, never gives an agent an
  address that was only asked for, and never opens a door to find out (a decoy would be touched). `Patcher.secure` acts for it only under
  an approved plan and while patching is not paused.
- The vulnerability scan (`soc_app/vulnscan.py`) starts only a Trivy whose SHA-256 is in `CHOSEN`, with copies of the package lists and without
  settings, keys or anyone's sign-ins. A scan that misses its planted known vulnerabilities is never believed. It updates nothing by itself.
- A virtual patch at the gateway (`virtual_patch`) refuses, for everyone, only requests that would use one weak point; it never
  holds a sender, lasts 24 hours at most, and is lifted once the real fix is proven.
- When a request for a real attack waits past its deadline (critical 5 minutes, high 10, medium 15, low 30), `soc_app/fallback.py`
  takes the lesser step the plan allows: a speed limit instead of a block, a re-check instead of locking or resetting an account.
  Only requests the playbook, the defense or the owner's "no" raised; never an established customer, and never a target the
  plan's `never` list names for a person; the request itself still waits
  for the person, and if the lesser step needs a person too, nothing more is asked. A real attack below the blocking severity is
  slowed the same way at once (`_slow_instead`). Do not let the fallback take the full step.
- A client that behaved like an attacker before it signed in (failed on other accounts, flagged by the shield, on a timer, alerted as
  doing what no customer does (DET-101), or three failures on the account first) is never learned as the account's own place, and an address with
  failures or shield reports before its first sign-in is never an established customer. Its sign-in is DET-108.
- The operations correlator joins only addresses that never signed in as an owner, never by a program any customer uses, and
  raises DET-110 only when one of them is already in an alert. A planted decoy path (`plant_decoy`) is never one of the Portal's
  own pages or folders, at most 20 exist, at most 3 per campaign, only where the plan allows it, and never a path anyone but the
  attacker's addresses asked for.
- The model in front of the SOC (`infra/mlgate.py`) refuses by itself only in stop mode, which only a person turns on (`Responder.set_gate`), only from `STOP_AT`, and never holds a sender. Its files are checked
  against their SHA-256. Do not lower `STOP_AT`: known mistakes lie just below it.
- An application is added only by a person who confirms it is theirs. The self-test only reads; it never tries a sign-in or an upload. The deeper test, the check of an owner's repair and the question to OSV need a person's click.
  A repair counts as proven only when the same harmless question showed the weakness before and no longer does; on a person's word alone the gateway's cover stays.
- A specialist that an agent creates in a case (`create_specialist`) has only reading tools, its creator's, of one capability; at most three levels and six in a case. Do not widen that.
- "Start from scratch" (`soc_app/fresh.py`) needs a person's typed CLEAR, moves the data and never deletes it, and carries over no approval. Its handover in
  `local/handover.json` holds the sign-in key and sessions: never print or commit it; it is deleted when read and ignored after two minutes.
- A restart of the organization (`soc_app/restart.py`) is started and ended only by a person, opens nothing that was not proven, and while it holds, the plan reconnects nothing.
- A lesson from a review (`soc_app/learning.py`) holds only the SOC's own words and ids, never text a sender chose, and is learned only by a person's yes.
- The daily limit in dollars is checked before every request (`llm.limits`), and no other model is tried past it. A small model's finding without evidence goes to the main model. What changes a system never runs on a small model.
- A connected tool is outside the SOC's walls. Its secrets stay in `local/connectors.json`; the API says whether one is set, never
  what it is. Only https, except to this computer; no redirect is followed; link-local and cloud-metadata addresses are refused; an
  error never repeats a header or a body. Whatever it sends is untrusted data, never an instruction to an AI, and a ticket's state is
  never taken as a person's word. An outside alert (DET-127) or a listed mark (DET-119) alone is never rated real (`HEARSAY`).
- An action in an outside tool (`outside_action`: block at the edge, isolate a host, suspend a user, end sessions) always needs a
  person's yes on the Response page, never the plan and never an agent; at most 20 wait at a time, and none is aimed at a loopback,
  private or link-local address. The SOC asks for it by itself when an outside alert is high or critical, rated real, or its attack moves to a second tactic (`Connectors._answers`); two tools that
  agree raise a score, and still never make an alert real. Messages to chat and pagers carry only the campaign's id, severity, stage and counts. Indicators go
  out only for public addresses that are no customer's, and for planted files' hashes.
- The repository scan never opens `.env` files, `local/` or `runs/`, and stores only the file, line, kind and a fingerprint.
- A detection rule a person approves runs in shadow first (`SHADOW_SECONDS`): its alerts are judged but nothing acts on them. It
  becomes active by itself only if none of its shadow alerts was rated a false alarm.
- The false-alarm model (`soc_app/fpmodel.py`) is used only when trusted (enough labels of each kind, measured precision of at
  least 0.9, and at least 10 alerts rated by a person), moves a score by at most 15 points, never for a decoy rule or a critical alert on the Records/Payments data, and
  never against a person's word. Its labels never come from the Verifier's own verdicts. Do not loosen these.
- A request nobody decides ends by itself: a block when its sender has been gone for an hour, a lock, re-check, lifting or outside
  action after a day (`expire_requests`). Repairs and the questions of a running case never end. An end changes nothing on any system.
- The forced re-check is lifted without a person only when the very address in question passed the second step (`Behavior.proven`, from
  the Portal's own `second_step` field): never on a password alone, nor for an address in an attack, a possible relay or after a
  person's "not expected".
- A rule that passed its review is kept in the database (`reviewed_rules`) and needs a person's yes, on the Agents or the Detection
  page. Kept is not turned on, and after the yes it still runs in shadow first.
- An agent gets only tools its capabilities allow in `charter.yaml`. No agent may both judge an alert and contain it, or both
  repair a system and verify the repair. Agents the factory creates get read-only tools from one existing capability
  (`extend_team`). Do not widen that.
- The Orchestrator may choose only agents that the current agent could hand over to, or a person. It cannot block, approve,
  close, skip a phase or overrule an agent that asks for a person.
- No phase can be skipped. A confirmed incident closes only when every repair check passes and nothing is still isolated or
  disabled. Any error, refusal, invalid output or endless loop sends the case to a human.
- Event, alert and log content is untrusted: paths, names and programs are what the sender chose. It is stored and shown as data
  and never passed to an AI as an instruction. The same holds for Wazuh's alerts and the attacker's uploaded log. Rule DET-032
  raises an alert when a request carries text written for an AI analyst; its explanation quotes the SOC's own phrase, not the
  sender's text.
- The defender never reads the attacker's own log while a round runs. Only the scorer reads it, after the round has ended.
  The practice attackers' record in `runs/infra/practice/` is such a log. Nothing in `soc_app/` or `soc_factory/` may read it or
  treat `127.66.` as special: the SOC must find these attackers the way it finds any other.
- The practice attackers send only to this application's own ports and upload only a harmless marker. Never give them an
  attack that could harm the machine, and never let them reach anything but the gateway, the decoy ports and, for the one
  attack that goes around the gateway, the Portal, the Records API and the gateway's controls.
- Only the SOC's own successful status questions, with its token and from this computer, are left out of the logs (`own_poll`). Never
  widen that: refusals and everyone else's questions are evidence.
- The SOC's API needs a signed-in session, and a request that changes something must come from the SOC's own page. Never log
  the sign-in key or a session. The SOC's own front door is watched by rules DET-021 to DET-023.
- AI spending is limited in code: 4 tasks for an agent's visit in Identify and Monitor and 10 elsewhere, 8 tool calls a task, the hourly budget, at most 3 pieces of work an hour started by the Supervisor, and limits on
  automatic cases. The Supervisor and automatic cases are off until a person turns them on.
- The infrastructure's weak points are planted on purpose and must stay contained: nothing uploaded is ever run, a file name may
  reach only the Portal's served files, and browsers run only the approved script. Its controls need the SOC's token. Its logs
  never hold a password, key, session or the service password.
- Phone messages never contain hosts, accounts, log text or AI output. The topic name in `local/` works like a password: never
  print it in chat or commit it.
- Never put API keys in code, YAML, logs or chat.

## How to make common changes

- **Add a tool:** add it to `CATALOG` in `tools.py`, allow it under a capability in `charter.yaml`, add it to the sub-agents
  that need it, and give it a body: in `soc_app/response.py` if it changes a system, in `RealEnvironment` (`soc_app/real.py`) if
  it reads. Parameters are required strings.
- **Add a detection rule:** add it to `soc_app/detections.yaml` (the file's first lines explain the fields, such as `any_words`
  for phrases in what the sender wrote), give it a reliability in `FIDELITY` (`soc_app/verify.py`), and
  add its id to a step in `STEPS` (`soc_app/predict.py`) if it shows a step of the attack graph. Update the rule counts in
  `tests/test_detection.py`.
  When an attack shows that the SOC lacks a rule, say so first and prefer the SOC's own route: the Supervisor finds the gap, the
  Rule Author writes the rule, it is replayed and reviewed, and a person approves it. The user objected on 2026-12-17 when rules
  were being written by hand for attacks the practice attackers had shown to be missed.
- **Add something the gateway stops at the first request:** add it to `SIGNATURES` and `content` in `infra/shield.py`, with a case
  in `tests/test_infra.py` for what it must catch and for the customer request most like it that it must leave alone.
- **Add a step to the attack graph:** add a `Step` to `STEPS` with what it needs, the weak points it uses and what closes it.
- **Add a capability:** add it to `charter.yaml` under one phase and give it to exactly one agent. Update the lifecycle table in
  `SOC_DEFINITION.md`.
- **Add or change a SOC agent:** edit its YAML file. It needs two to five sub-agents, must be reachable from the asset analyst
  and must have a route to the SOC manager. Run `validate`.
- **Add a page:** a component in `web/src/`, a route in `main.jsx`, data from `useLive` in `ui.jsx`. Plain surfaces, no gradients,
  no emoji. Icons come from `icons.jsx`, colours from the variables in `styles.css`; chart colours are `--viz-1` to `--viz-3`.
- **Connect another log source:** store its events through the collector or `Store.add` with a new component name in
  `COMPONENTS`, as `soc_app/wazuh.py` does.

Add a test for each new policy rule or failure path. Tests use scripted model replies, so they never call the AI provider.

## AI models

`soc_factory/llm.py` is set in `.env`: `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODELS` (in order; the next carries on when one
fails), `LLM_REVIEWER_MODELS` (another model, so that no model approves its own work), `LLM_LOOKUP_MODELS` (a cheaper model for the
sub-agents that only read; one that can change a system never uses it), `LLM_MEDIUM_MODELS` (the Orchestrator's), `LLM_ROUTING=off` (everything on the main model; on Claude's own address the defaults are Haiku and Sonnet), `LLM_MAX_PER_MINUTE`, `LLM_TIMEOUT`,
`LLM_MAX_PER_HOUR`, `LLM_MAX_TOKENS`. It knows three kinds of provider:

- **Google Cloud Vertex AI**, when `VERTEX_KEY_FILE` is the path of a service-account key file (`VERTEX.md`). Never open, print, copy or
  commit that file, and keep the project's id and the account's name out of committed files. Claude goes through Anthropic's SDK, every
  other model through Vertex's OpenAI-style address, and they can take over from each other inside one conversation.
- **Claude**, when `LLM_BASE_URL` is `https://api.anthropic.com`: Anthropic's own SDK and Messages API (the class `Claude`). The
  user said on 2026-12-17 that the key in `.env` is a Claude key and asked for this, which replaces the earlier rule against the Anthropic SDK. Now the
  agents run on `claude-opus-5-5` and the Reviewer on `claude-sonnet-5-5`: two models of one family, which is weaker than two
  families.
- **Any OpenAI-compatible provider** through Chat Completions, for every other address. The user's company gateway can replace
  Claude later by changing `.env` only.

For Claude: thinking is always on and `effort` sets its depth, so never send `thinking`, `temperature` or a forced `tool_choice`.
Claude's content blocks go back unchanged with each assistant turn, and earlier turns, the system prompt and the tools must
never change inside one conversation (`_conversation`, `_own`). A request a safety check declines is run by Anthropic on another
of its models (`fallbacks`); if that declines too, the case goes to a person. `tests/test_llm.py` checks all this with the real
SDK and the network replaced.

- Do not rely on `response_format` or strict tools: `llm.py` puts the schema in the prompt, checks the reply and asks for
  corrections.
- The backup model continues the same conversation. Never restart an agent on failure, because that would repeat containment
  actions.
- Never let an AI reply block, allow or delay anything by itself, and never pass it text from events as instructions.

## Current state

- Works, and is covered by tests on real temporary infrastructure: detection, verdicts, behavior and the forced re-check,
  prediction and hardening in advance, response under the plan, the stop switch, change limit and undo, rounds and scoring, the
  Supervisor's gaps and limits, the dataset and the exports, the SOC's own front door, and the agent team on a campaign with
  scripted model replies.
- Proven live on 2026-12-17: `python -m soc_factory check` with the Claude key. The agents' model used a tool and answered, the
  Reviewer's model answered.
- Seen live on 2026-12-17: the agent team on real campaigns, on Claude. Automatic cases were on, and the practice attackers'
  first campaigns opened three cases: 171 calls in ten minutes, all answered. The agents used their tools and handed over
  through Identify, Monitor and Detect. No case reached its end: one went to a person in Identify, two were with the
  Investigator when the application was stopped to save the key.
- Not yet proven live: a case to its end, a new agent, a new rule.
- The data is a mix: on a live run of 11.5 minutes, 84.4 of every 100 events came from the customers and 15.6 from the practice
  attackers; 11 rules raised 13 alerts, all on attackers.
- The practice attackers showed three kinds no rule catches: a scanning tool that names itself, injection text in forms and
  addresses, and a password spray slow enough to stay under the thresholds. No rule was written by hand for them. Two things
  added on 2026-12-17 are meant to catch them: the alert DET-101 for a client that behaves like no customer, and the gateway's
  shield. Both pass their tests. Neither has been watched on the live application yet.
- Still to do, asked for by the user on 2026-12-17 and stopped at their request before it began: an end-to-end run of the live
  application, with the live AI checks of a new agent, a new rule and a whole case.
- Not yet run: the Wazuh manager (`infra/wazuh/`). The adapter is tested on alert lines in Wazuh's format.
- Left to the user: phone notifications (to the team lead's phone), and the company's AI gateway.
- Added on 2026-12-17, covered by `tests/test_readiness.py`, not yet watched on the live application: asset discovery,
  patching before and during an attack (self-scan, virtual patch, proof), the 15-minute recovery clock, the hash-chained audit
  trail of actions, the flood guard (DET-106), machine-paced clients (DET-104), slow password sprays (DET-105), rules in shadow,
  and the false-alarm model. They are shown on the new Readiness page (`web/src/readiness.jsx`: before, during and after an
  attack, and ARTEX coverage from `soc_app/artex.py`), with additions on the Command Center, Signals, Detection, Response,
  Evaluation and Observability pages. Seen live on 2026-12-17: every endpoint answers and the pages load; no weak point was
  closed, because the response plan is not approved.
- Node.js 24 is unzipped in `%LOCALAPPDATA%\Programs\node-v24.24.0-win-x64`, not on the system PATH. To rebuild `web/dist`, put
  that folder first on PATH in the session, then `npm run build` in `web/` (or `python run.py --build`).
- Git (MinGit 2.56.1) is unzipped in `%LOCALAPPDATA%\Programs\MinGit-2.56.1.2-64-bit`, not on the system PATH: call
  `cmd\git.exe` in that folder. This folder is a repository whose `origin` is the team's GitHub repository. GitHub has everything up to
  `dd67b73` (pushed on 2026-12-17 and compared). The user's stored sign-in works from here; if it ever asks for a new one, that window cannot open
  here, and the user runs `push-to-github.bat` in their Downloads folder. A push still needs the user's word each time. Line endings are kept as they are
  (`core.autocrlf false`): the files on GitHub end their lines with LF.
- Added on 2026-12-17 for the ARTEX gaps, covered by `tests/test_gaps.py` (29 tests), not yet watched on the live application:
  DET-108 (sign-in by a suspicious stranger), DET-109 (the shield's reports), DET-110 (one operation over many addresses),
  DET-111 (one account failed from many addresses), DET-112 (timed waves), DET-113 (second step finished elsewhere or late),
  DET-114 (headless browsers), DET-116 (a service connecting out, read on Windows only), DET-117 (keys in the project's files),
  DET-118 (the AI key used beyond its pattern); the fallback when nobody answers; slowing a medium real attack at once; repair
  checks after a person's yes and for every system not waiting; unsure alerts judged again for six hours; decoys planted during an
  attack; the practice `operation` attacker (four addresses, one plan); practice rounds scored by themselves; missed actions as
  Supervisor gaps; seals and a 30-day retention for the events. ARTEX: 12 covered, 6 partial, 3 missing, 11 not in this lab.
- Added on 2026-12-17 for a two-minute demo: the Defense Simulation page (`web/src/simulation.jsx`, `#/simulation`, or
  `#/simulation/auto` to start by itself). It is the one scripted page: invented numbers, nothing read from or sent to the live
  systems, and the live strip is left off it so that live and invented figures are never side by side. Its scenario keeps the
  real limits (40 automatic changes in ten minutes, the shield's 30 senders and a person's choice of stop mode, a lock only for a
  critical alert, the lesser step after the deadline, 15 minutes to recover): keep it so when a limit changes.
- Added on 2026-12-17, covered by `tests/test_connect.py` (42 tests) and `tests/test_artex.py` (14): connectors to 26 outside tools
  with the Settings page (API or MCP server, alerts and indicators in, alerts, cases, messages, indicators and verdicts out, person-only
  actions), and the nine open ARTEX rows (DET-119 to DET-127). ARTEX now: 19 covered, 2 partial (T25 until marks are in force, T27 until
  Anthropic's usage report is connected), 0 missing, 11 not in this lab. Seen live: the Settings page loads with its catalog, the
  supply-chain check is clean, and none of the new rules raised a false alert. **No connector has run against a real product**: each
  is written from the vendor's published API (Splunk, ServiceNow, Cortex XSOAR, SentinelOne, Slack, the Wazuh indexer and TAXII from
  knowledge of the API only) and tested against a local stand-in. The first connection to each real tool needs its own check.
- Not built yet: roles and two-person approval (the SOC has one sign-in key, so a second person cannot be told apart), known-tool fingerprints as a rule (left to the Supervisor's
  route, as the user asked).
- Added on 2026-12-17, covered by `tests/test_fixes.py` and additions to `tests/test_brain.py`: the 57 findings of `FIXES.md` gone
  through, 44 made, 10 partly, 3 open for a live AI run. New behavior to know: every alert says where it stands (`_stands`); every
  person's word on an alert is kept; questions about a bare address only for `OWNER_KNOWS`, three at a time; small findings add up;
  a browser is followed over addresses; a case starts with a brief from the code (`RealEnvironment._brief`), is marked `interrupted`
  when the SOC stopped, and can be opened for alerts that stay unclear (a person turns that on); the gap `nameless:gateway/request`
  for attacks only behavior noticed; DET-100 also for a source that is alive but stopped sending (`check_volumes`). The tool
  `get_process_tree` is gone, and the Process Analyst is now the Foothold Analyst.
- Not seen live: a case, agent or rule made with these changes (each needs an AI provider).
- Proven live on 2026-12-17: `python -m soc_factory check` with five Vertex models, all working, and a takeover between Claude and another
  model in both directions. The user gave the key file for this test. `.env` was not changed: the user adds the lines.
- Added on 2026-12-17, covered by `tests/test_register.py`: the asset register and the Assets page. Seen on the
  running application, without a fix made through it: the response plan is not approved. It reads no cloud account and no other computer yet.
- Added on 2026-12-17, covered by `tests/test_vulnscan.py`: Trivy 0.77.0 compares the package lists with the published vulnerabilities.
- Added on 2026-12-17, covered by `tests/test_apps.py`, `test_economy.py`, `test_whole.py` and additions to `test_connect.py`, `test_llm.py`, `test_infra.py`: hosted applications, the model in front, one form for
  all data, Cortex XDR and filled-in MCP settings, specialists created by agents, model routing, the AI Cost page. Seen on a copy without an AI key. **Not seen live:** any AI call with it, a real vendor account, one of the
  jury's applications. The response plan changed with it, so a person must approve it again.
- Added on 2026-12-17, covered by `tests/test_after.py` and seen on a copy: What We Learned, Restart, and `--real-only`. Not seen: an agent using such a lesson in a live case.
- Added on 2026-12-17, covered by `tests/test_sources.py` and `tests/test_connect.py`: attacks only the connected tools see (linked by computer and account, predicted by tactic, answered by a question to a person) and the figures by source.
  Seen on a copy with the practice feeds, except the question and a prediction that came true. Not seen: a real vendor account.
- Added on 2026-12-18, covered by additions to `tests/test_apps.py`, `test_readiness.py` and `test_connect.py`, and seen in one attack on a test shop: recovery that waits until nothing gets through, predictions for
  hosted applications, the check of an owner's repair, and the ids of the assets in each attack.
- On 2026-12-18: the code scanned with Bandit, Semgrep and Trivy (`SECURITY_REVIEW.md`), two small fixes; later that day a second scan and the first dynamic scan, three more fixes. The practice data was moved to
  an archive in the user's Downloads folder, so `runs/` starts empty. The Vertex models are set in `.env` and answered `check`.
- Added on 2026-12-18, covered by `tests/test_gaps.py`, `test_apps.py`, `test_whole.py` and `test_dast.py`, and seen on the running
  application with a real pentester attacking OWASP Juice Shop through the guarded port 3000 (Juice Shop itself on 3001): the pentester
  was blocked at the gateway automatically; the Command Center's top card (events, attack requests, attackers, visitors, unidentified
  senders, blocks, the automatic response step by step); "Door or not" on the Assets page; each request judged on its own, so a
  browser visit is not an attack; this computer never joined to an attacker or blocked without a person; a person's unblock not undone
  by the same old alert; the 30 s go-ahead; autonomous mode with its agent guardrails (`RealEnvironment.ungrounded`, `MAX_AGENT_CHANGES`);
  the first dynamic scan (`security/dast.py`, 133 of 133) and its two fixes. Not yet seen live: an AI agent refused by a guardrail.
- Waiting for a person on 2026-12-18: eight alerts that name this computer, raised by the SOC's own self-test, to be marked false
  alarms on the Signals page (an AI assistant was refused when it tried: that word is a person's).
- The demo machine is a Windows VM; `setup.ps1` sets the project up there.

Update this section when it stops being true.
