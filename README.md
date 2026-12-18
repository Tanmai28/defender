# Agentic SOC: the defender

A Security Operations Center (SOC) that runs by itself, defending a real web application against a real attacker, live.

It reads every request that reaches the application, decides which alerts are real attacks, predicts the attacker's next step
and closes it first, blocks and repairs inside a written response plan, and proves each repair. A team of AI agents
investigates cases, and other AI agents create new agents and detection rules for what the team could not handle. Every number
on every page is computed from the SOC's own database and can be traced to the events behind it.

This README is for someone who has never seen the project: what it is, how to install it, how to run it, how to put a real
application behind it, and how to check that it works.

- [1. What it does, in one picture](#1-what-it-does-in-one-picture)
- [2. What you need](#2-what-you-need)
- [3. Install](#3-install)
- [4. Run it](#4-run-it)
- [5. Protect a real application (for example OWASP Juice Shop)](#5-protect-a-real-application-for-example-owasp-juice-shop)
- [6. Who decides what: autonomous mode and its guardrails](#6-who-decides-what-autonomous-mode-and-its-guardrails)
- [7. The pages](#7-the-pages)
- [8. Practice data and the made-up company](#8-practice-data-and-the-made-up-company)
- [9. AI models](#9-ai-models)
- [10. Optional parts](#10-optional-parts)
- [11. Tests and security checks](#11-tests-and-security-checks)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Where things are](#13-where-things-are)
- [14. Status: what is proven and what is not](#14-status-what-is-proven-and-what-is-not)

## 1. What it does, in one picture

```
 attacker ---> gateway (one port per application) ---> the application (yours, or the made-up Portal)
                  |   refuses what the SOC blocked           |
                  +------------- logs ----------------------+--- decoys, host sensor, outbound sensor
                                   |
                 shipper --> collector :8120 --> events (SQLite, sealed in a hash chain)
                                                     |
          detection rules (code) --> alerts --> Verifier: real / not clear / false alarm --> campaigns
                                                     |
     behavior and risk           prediction of the next step         response under the plan
     (who is a stranger,         (close the door before the          (block, slow, lock, virtual patch,
      forced re-check)            attacker gets to it)                repair, prove the repair, undo)
                                                     |
            AI agent team on a case: Identify -> Monitor -> Detect -> Protect -> Self-heal -> Manage
                                                     |
            Supervisor finds gaps --> factory agents write a new agent or rule --> a person approves it
```

The problem statement it answers:

| Part | Where |
|---|---|
| a) Define a SOC | [SOC_DEFINITION.md](SOC_DEFINITION.md) for people, [charter.yaml](charter.yaml) for the code |
| b) Agents that represent it | [agents/](agents): 14 agents with 33 sub-agents, run by [soc_factory/soc.py](soc_factory/soc.py) on the real systems through [soc_app/real.py](soc_app/real.py) |
| c) Agents that create those agents | The Supervisor ([soc_app/supervisor.py](soc_app/supervisor.py)) finds what the team is missing; the factory ([soc_factory/factory.py](soc_factory/factory.py): Architect, Builder, Reviewer) and the Rule Author fill it |

The split of work is the heart of the design: **code** decides blocking, verdicts, scores, predictions and every safety
limit, within a second and without AI. **AI agents** investigate, explain, hand cases to each other and write new agents and
rules. The SOC detects, judges and responds without any AI call; AI is used only for cases, gap filling and the factory.

## 2. What you need

| Need | Version | Required? |
|---|---|---|
| Windows (tested on Windows Server 2022 and Windows 11) | | Yes. Linux and macOS run the Python part, but `setup.ps1` and `start.bat` are for Windows |
| Python | 3.10 or newer (tested on 3.12.8) | Yes |
| Node.js | 24 | Only to rebuild the web pages after changing `web/src`. The built pages (`web/dist`) are in the repository |
| An AI provider key | Claude, Vertex AI, or any OpenAI-compatible provider | Only for the agent team and the factory. Everything else runs without it |
| Trivy | 0.77.0, in `tools/trivy/` | Optional: known vulnerabilities in the package lists ([ASSETS.md](ASSETS.md) says how) |
| Azure CLI | any, on PATH or in `tools/azure-cli/` | Optional: reading an Azure Log Analytics workspace |
| Docker | any | Optional: the Wazuh manager (open-source SIEM) |

Free ports on this computer: 8000 (the SOC), 8100 to 8102, 8110, 8120, 8130 to 8189, 2222, 2323, 5901, 6380, and the guarded
port of each application you add (section 5).

## 3. Install

In PowerShell, in the project folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

It is safe to run again and changes nothing outside this folder. It:

1. checks Python is 3.10 or newer;
2. creates the virtual environment `.venv`;
3. installs the Python packages from [requirements.txt](requirements.txt) with `--require-hashes`, so a package file that
   differs from the one chosen is refused (what the project itself asks for is in [requirements.in](requirements.in): five
   packages);
4. builds the web pages if Node.js is installed, or uses the built ones;
5. copies [.env.example](.env.example) to `.env` if there is none.

To do it by hand instead:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
copy .env.example .env
```

Then open `.env` and fill in the AI provider (section 9). Never share or commit `.env`.

## 4. Run it

```powershell
.\.venv\Scripts\python.exe run.py
```

or double-click `start.bat` (it runs `setup.ps1` first if `.venv` is missing; any option is passed on, for example
`start.bat --listen 0.0.0.0`).

`run.py`:

1. prepares the company infrastructure (secrets in `local/infra.json`, state in `runs/infra/`);
2. starts the SOC on http://127.0.0.1:8000 and the infrastructure as separate processes (gateway, Portal, Records API, decoys,
   sensors, log shipper);
3. prints a sign-in link and opens it in your browser. The link is new at every start. **Keep it private: anyone with it
   can use the SOC.** The SOC page is reachable from this computer only;
4. starts with **no practice data**: what the pages show is only what really arrives, until a person ticks
   "Practice (synthetic) data" in the Practice data card (Command Center or Data Pipeline; section 8);
5. starts in **autonomous mode**: the SOC responds and patches by itself, inside its guardrails (section 6).

Ctrl+C stops everything. Wait for the line "infrastructure is running" before using the pages.

| Option | Use |
|---|---|
| `--listen ADDRESS` | The gateway and the decoy ports also listen on this network address (for example `0.0.0.0`, or this computer's address), for an attacker or visitors on another machine. The SOC page stays on this computer |
| `--real-only` | Protect real applications only: practice data can never start, and the data is kept apart in `runs/live` |
| `--practice` | Start the practice customers and attackers at once, instead of on a click |
| `--no-attacks` | Practice customers only, no practice attackers: for a round that a real attacker plays |
| `--reset-infra` | Put the made-up company back as it was before any attack. What the SOC learned stays |
| `--build` | Rebuild the web pages from `web/src` first (needs Node.js) |
| `--no-infra`, `--no-browser`, `--port 8001` | The SOC only; do not open a browser; another port for the SOC page |

To start with empty data, use **Start from scratch** on the Data Pipeline page (type CLEAR to confirm). The data is moved to
`runs/archive/`, never deleted, and the SOC starts again by itself. The applications you added stay. Stopping the SOC and
deleting `runs/` also works.

## 5. Protect a real application (for example OWASP Juice Shop)

The SOC sees an application only through its **guarded port**: a port on the gateway that passes requests on to the
application and logs each one. Visitors and attackers must use the guarded port, not the application's own.

Example: OWASP Juice Shop, run from its source folder, with the attacker reaching it on port 3000.

1. **Run the application on another port**, so that the gateway can take the port the attacker uses. For Juice Shop
   (Node.js), from its folder: `set PORT=3001` then `node build/app` (PowerShell: `$env:PORT=3001; node build/app`). Check that
   http://127.0.0.1:3001 answers.
2. **Start the SOC** listening on the network address the attacker reaches:
   `.\.venv\Scripts\python.exe run.py --listen <this computer's address>`. Add `--real-only` if no practice data should ever
   run.
3. **Add the application** on the Applications page:
   - Name: Juice Shop
   - Address: `http://127.0.0.1:3001` (where it really runs)
   - Guarded port: `3000` (what visitors and the attacker use)
   - Log file (optional): Juice Shop's `logs` folder, so the SOC reads the application's own log too
   - Folder (optional): its source folder, for its package lists
   - Confirm that the application is yours, or that its owner lets you test it. The SOC sends it harmless test requests.
4. In the card **Data shown in the SOC** (Applications page), choose the application and press Start, so the counts are
   this application's only.
5. Tell the attacker to use `http://<this computer's address>:3000`. If the attacker is on another machine, the Windows
   firewall must let port 3000 in (an administrator's step).
6. Watch the Command Center: the top card ("Under attack" or "No attack request in the last minute") shows events, attack requests, unidentified senders, alerts, blocks at the
   gateway (in red, with the address and until when) and the automatic response step by step.

Within 30 seconds the SOC tests the application itself (reading only: no sign-in, no upload), lists the pages that really
answer, and covers the weak points it finds with **virtual patches** at the gateway: the gateway refuses, for everyone, only
requests that would use that weak point, for 24 hours at most, until the owner's repair is proven. The Assets page shows
what attackers asked for and whether it is a real door ("Door or not").

The SOC never changes the application's own code. Its repair is the owner's; the SOC checks it with the same harmless
question that showed the weakness, on the Applications page.

To add an application with no network access to it, give only its log file or folder: the SOC then reads, but cannot block or
patch.

## 6. Who decides what: autonomous mode and its guardrails

### Autonomous mode (on by default)

`run.py` starts the SOC in autonomous mode, so nobody has to be at the Response page:

- The response plan ([soc_app/response_plan.yaml](soc_app/response_plan.yaml)) is in force without a person approving it:
  the playbook blocks, slows, locks, quarantines, rebuilds and resets by itself, at machine speed, within the plan.
- The self-scan closes open weak points and quarantines exposed secrets every 30 seconds ([soc_app/patching.py](soc_app/patching.py)).
- What the SOC's own code proposed outside the plan runs after 5 seconds, so a person who is there can still say no first.
- Every action is recorded with who allowed it ("plan", "autonomous mode after N s", "person", "guardrail") in a
  hash-chained audit trail ([soc_app/audit.py](soc_app/audit.py)), and can be undone on the Response page.

A person turns it off on the Response page ("Autonomous mode" card). Withdrawing the plan turns it off too. While it is off,
everything outside an approved plan waits for a person's yes on the Response page.

### Guardrails that always hold, in code

Prompts are generated, so no limit lives only in a prompt. These hold in autonomous mode too:

- **Stop switch** (Response page): one press stops every automatic change. The SOC keeps detecting and judging.
- **Change limit:** at most 40 automatic changes in ten minutes; past that, a person must look.
- **Never by itself:** blocking this computer (the SOC's self-test runs from it) or an established customer; isolating or
  reconnecting the Records/Payments API; lifting a block; acting in an outside security tool; repairing a system whose repair
  check failed three times; anything the plan's `never` list names; reconnecting during an organization restart.
- **A person's unblock stands:** an address a person unblocked is not blocked again for the same old alert, only for new
  activity.
- **Everything ends:** blocks last 60 minutes by default, shield holds 15 minutes, virtual patches 24 hours at most.
- **AI agents** ([soc_app/real.py](soc_app/real.py), [soc_factory/soc.py](soc_factory/soc.py)):
  - only the tools of their role in [charter.yaml](charter.yaml); no agent both judges and contains, or both repairs and
    verifies;
  - inside the plan only: an action outside it is refused, not asked;
  - **no hallucinated targets:** the address, account, weakness, file or path an action changes must already appear in the
    case's alert or in a tool result of the case; a name only the model wrote is refused, and the agent is told why;
  - at most 30 changes per case, 8 tool calls per task, an hourly budget and a daily limit in dollars;
  - every finding must cite the id of a tool result; a case closes only when every repair check passes;
  - text from logs, alerts and uploads is data, never an instruction; rule DET-032 raises an alert when a request carries
    text written to mislead an AI analyst;
  - new detection rules and lessons are read by a person before they take effect, and a new rule runs in shadow first.

The full list, and why each exists, is in [AGENTS.md](AGENTS.md) under "Safety rules".

### The gateway's own defences

Two of them refuse requests by themselves, but only after a person turns **stop** mode on (Response page). Until then they only
report:

- **The shield** ([infra/shield.py](infra/shield.py)) knows seven kinds of request that are an attack whoever sends them (a
  scanning tool that names itself, `../`, injection text, a developers' page, a script upload, and others). It never holds an
  established customer, holds at most 30 senders in ten minutes, and a hold ends after 15 minutes.
- **The model in front** ([infra/mlgate.py](infra/mlgate.py)) is a small pre-trained model that reads every request and refuses
  only above a fixed certainty. It never holds a sender.

## 7. The pages

| Page | What it shows |
|---|---|
| Command Center | The state now: events, attack requests, attackers, visitors and unidentified senders, alerts, who is blocked at the gateway, the automatic response step by step, the models in use, the practice data switch |
| Defense Simulation | The one scripted page: an invented scenario, labelled so, played in the browser only |
| Attack Trajectory | Each campaign step by step on the attack graph, with evidence, predicted next steps and what was closed in advance. Downloads: incident report (draft), indicators as STIX 2.1 |
| Signals | The funnel from events to alerts to real attacks; every verdict with its reasons; the queue to look at first; marking an alert a false alarm |
| Users and Entities | Behavior of every account and address, risk over time, forced re-checks, questions to the owner |
| Applications | Add an application (section 5), its self-test, findings, virtual patches, attackers, packages, the owner's repair |
| Assets | The asset register: every system, port, account and page the SOC knows, with "Door or not" for what attackers asked for |
| Readiness | Before, during and after an attack: open weak points, patches, the recovery clock, ARTEX coverage |
| Response | Autonomous mode, the stop switch and change limit, the shield, the response plan, waiting requests, every action with undo |
| Cases | The AI agent team working a campaign through all six phases |
| Agents | The agent map, handovers, every step and AI call, agents the factory created, the Supervisor's gaps |
| What We Learned, Restart | Lessons from finished attacks; restarting the whole organization in a proven order |
| Business Resilience | Each service and application: available, minutes down, answer time, customers served and turned away |
| Evaluation | Rounds and scores, speed, ATT&CK coverage, prediction accuracy, the labelled dataset |
| AI Cost | Every AI call with its model and price, the daily limit, what a larger volume would cost |
| Data Pipeline | What was done to each source's data; Start from scratch; the practice data switch |
| Detection | The rules, what each raised, drafts waiting for a person. Download: Sigma |
| Observability | Every data source: still sending, how late, how much; the Wazuh connection |
| Settings | Outside security tools (27 adapters, API or MCP), the indicator feed, the Azure workspace |

## 8. Practice data and the made-up company

So that the SOC can be shown and tested without a real attacker, the project contains a small made-up company. It is labelled
as made up everywhere, and it never runs unless asked:

| What | Files |
|---|---|
| Practice traffic, started only by the "Practice (synthetic) data" switch (or `--practice`), never with `--real-only` | [soc_app/practice.py](soc_app/practice.py), [infra/traffic.py](infra/traffic.py) (20 made-up customers), [infra/intruders.py](infra/intruders.py) (practice attackers), [infra/practice_rounds.py](infra/practice_rounds.py) |
| The made-up company | [infra/setup.py](infra/setup.py) (made-up accounts, customer records, secrets), [infra/portal.py](infra/portal.py) (the Customer Portal and its planted weak points), [infra/records.py](infra/records.py) (Records/Payments API), [infra/site/](infra/site) (the Portal's approved files), [infra/practice_mcp.py](infra/practice_mcp.py) (a stand-in for CrowdStrike and Palo Alto) |
| Its sensors | [infra/host_sensor.py](infra/host_sensor.py), [infra/netwatch.py](infra/netwatch.py), [infra/decoys.py](infra/decoys.py), [infra/shipper.py](infra/shipper.py) |
| Rounds and reset | [soc_app/arena.py](soc_app/arena.py) (scored rounds), [soc_app/fresh.py](soc_app/fresh.py) (Start from scratch) |
| Data on disk, never committed | `runs/infra/`, `runs/soc.db`, `runs/archive/`, `runs/live/` |

Real, not practice: the gateway, the shield and the model in front ([infra/gateway.py](infra/gateway.py),
[infra/apps.py](infra/apps.py), [infra/shield.py](infra/shield.py), [infra/mlgate.py](infra/mlgate.py)). They guard the
applications you add too.

The practice attackers are small programs, not AI. What they send is real: requests through the same gateway from addresses
that begin with `127.66.`, about 15 of every 100 events, which succeed or fail as any attacker's would. They upload only a
harmless marker and reach only this computer's own ports. Their own log (`runs/infra/practice/`) is read only by the scorer,
after a round, never by the SOC. The Portal's planted weak points (any file type uploads, a diagnostics page with a password,
no lockout, a weak staff password) are contained: nothing uploaded ever runs, and every secret and customer is made up.

To play a scored round against a real attacker: give them [ATTACKER_CONTRACT.md](ATTACKER_CONTRACT.md), start a round on the
Evaluation page, let them attack, end the round, upload their log there, and compare round 1 with round 2.

## 9. AI models

[soc_factory/llm.py](soc_factory/llm.py) is the only module that calls an AI model. It is set in `.env` (see
[.env.example](.env.example), which explains every line):

- **Claude**: `LLM_BASE_URL=https://api.anthropic.com`, `LLM_API_KEY`, `LLM_MODELS=claude-opus-5-5`,
  `LLM_REVIEWER_MODELS=claude-sonnet-5-5`.
- **Google Cloud Vertex AI**: `VERTEX_KEY_FILE` = the path of a service-account key file kept outside this folder.
  [VERTEX.md](VERTEX.md) says which models work.
- **Any OpenAI-compatible provider** (a company gateway, Azure OpenAI and others): its address and key.

Routing keeps costs down: code first, a small model for lookups, a medium model for the Orchestrator, the main model for
judgment, a different model for the Reviewer, and a daily limit in dollars. Automatic cases and the Supervisor are off until a
person turns them on (Cases and Agents pages).

Check the provider with one small request per model: `.\.venv\Scripts\python.exe -m soc_factory check` (this costs a little).

## 10. Optional parts

- **Wazuh (open-source SIEM):** `docker compose -f infra/wazuh/docker-compose.yml up -d` starts the manager only. It reads the
  infrastructure's logs and writes alerts to `runs/wazuh/logs/alerts/alerts.json`, which the SOC follows (rules DET-024 to
  DET-031). Set `WAZUH_ALERTS_FILE` if the file is elsewhere. It has not yet been run on the demo machine.
- **Outside security tools:** Settings page, Add a tool, its address and key, Test, Turn on. Secrets stay in
  `local/connectors.json`. Actions in an outside tool always need a person.
- **Azure Log Analytics:** on the Applications page, give the workspace id and turn it on. The token comes from the Azure
  CLI (`az login` first) and is kept in memory only. Read only.
- **Trivy:** compares package lists with published vulnerabilities, if `tools/trivy/` holds the version whose SHA-256 is
  chosen in [soc_app/vulnscan.py](soc_app/vulnscan.py). [ASSETS.md](ASSETS.md) says how.
- **Phone messages:** through ntfy, set in the sidebar. They never contain hosts, accounts or log text.

## 11. Tests and security checks

```powershell
.\.venv\Scripts\python.exe -m unittest discover tests     # about 450 tests, about 30 minutes in one go. No AI, no phone
.\.venv\Scripts\python.exe -m soc_factory validate        # agents/ against the charter: "14 agents with 33 sub-agents pass policy."
.\.venv\Scripts\python.exe security\dast.py               # the dynamic scan: starts its own SOC on free ports, 133 checks from outside
```

Each test starts its own infrastructure in a temporary folder, on free ports, and sends real requests; the model's replies are
scripted, so tests never call the AI provider. The suite takes about 20 minutes in three parallel parts: `tests.test_brain`;
`tests.test_infra tests.test_response tests.test_real`; and the rest.

The code scans (Bandit, Semgrep, Trivy) and the dynamic scan, with what was found, fixed and accepted, are in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) and `security/reports/`.

## 12. Troubleshooting

| Problem | What to do |
|---|---|
| "Port 8000 is in use" | Another copy is running. Stop it (Ctrl+C in its window), or use `--port 8001` |
| "Port ... for the log collector is in use" | An earlier start has not ended. Wait a few seconds, or end the leftover Python process |
| "Missing Python package" | Run `setup.ps1` again, or the `pip install` line of section 3 |
| The page asks to sign in | Use the newest link printed in the window. The link changes at every start |
| An attacker on another machine cannot connect | Start with `--listen <address>`, check the guarded port in the Applications page, and let the port through the Windows firewall (administrator) |
| An address is blocked and should not be | Response page: undo the action, or "Run an action yourself", `unblock_indicator`, target `address:1.2.3.4`. The same old alert will not block it again |
| "Under attack" shows while nobody attacks | Choose the application in "Data shown in the SOC" (Applications page); browser visits to the application are not counted as attacks, but scanner-like requests are |
| Nothing is blocked or patched | Check the Response page: autonomous mode on, the stop switch off, the change limit not reached |
| The pages look old after a change in `web/src` | `run.py --build`, or `npm run build` in `web/` with Node.js on PATH |
| An AI case does not start | `.env` not filled in, the daily limit reached, or automatic cases off. `python -m soc_factory check` shows which model answers |

## 13. Where things are

| Path | What |
|---|---|
| `run.py`, `start.bat`, `setup.ps1` | Start and set up |
| `soc_app/` | The SOC: collector and store, detection, Verifier, behavior, prediction, response, patching, applications, the web server and API (`server.py`) |
| `soc_factory/` | The agents' runtime, tools, the factory, model access and routing |
| `agents/` | The SOC agents as YAML |
| `infra/` | The gateway and the made-up company it protects |
| `web/src/`, `web/dist/` | The React pages and their build (never edit `dist`) |
| `tests/` | The tests |
| `security/` | The dynamic scan and the scan reports |
| `local/` | Secrets and settings of this computer. Never commit |
| `runs/` | The database, logs, cases and archives. Never commit, never edit by hand |
| [AGENTS.md](AGENTS.md) | How to work on the code: every file, the safety rules, how to make common changes |
| [PLAN.md](PLAN.md), [PENDING.md](PENDING.md), [FIXES.md](FIXES.md) | The plan and its progress, what is still open, the review's findings |
| [CHANGELOG.md](CHANGELOG.md) | Every change, newest first |
| [DEMO.md](DEMO.md) | A walk-through for presenting it |

## 14. Status: what is proven and what is not

**Proven, by tests on real temporary infrastructure and on the running application:** detection, verdicts, behavior and the
forced re-check, prediction and hardening in advance, response under the plan, autonomous mode and its guardrails, the stop
switch, change limit and undo, rounds and scoring, the Supervisor's gaps, the dataset and exports, the agent team on a
campaign with scripted model replies. Seen live on 2026-12-18: a pentester attacking Juice Shop through the guarded port 3000
was blocked at the gateway automatically. The AI models answer (`check`, Claude and Vertex).

**Not yet proven live:** an AI case to its end, a new agent and a new rule made by the factory on a live model; a connector
against a real vendor product (each is written from the vendor's API and tested against a stand-in); the Wazuh manager.

**Not built:** roles and two-person approval (the SOC has one sign-in key, so people cannot be told apart); TLS between the
parts. It is a lab on one machine, not a deployment: see [PENDING.md](PENDING.md), section 3.
