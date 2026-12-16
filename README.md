# SOC agent factory

Agents that build the agents that run a Security Operations Center.

| Problem statement | Where it is |
|---|---|
| a) Define a SOC | [SOC_DEFINITION.md](SOC_DEFINITION.md) for people, [charter.yaml](charter.yaml) for the factory |
| b) Agents that represent it | [agents/](agents): 14 agents with 33 sub-agents, run by [soc.py](soc_factory/soc.py) |
| c) Agents that create those agents | [factory.py](soc_factory/factory.py): Architect, Builder, Reviewer |

```
charter.yaml -> Architect -> Builder <-> Reviewer -> agent specs
                    \___ gate.py checks every proposal ___/

 +--------------- continuous monitoring checks every event ---------------+
 | Identify -> Monitor -> Detect -> Protect -> Self-heal -> Manage -> close |
 |                          ^__ repair check failed __|          |         |
 |     ^_________________ approved lessons ______________________|         |
 +-------------------------------------------------------------------------+
```

## Start the application

    python run.py

It starts the SOC on http://127.0.0.1:8000 and the company infrastructure it protects (below), and opens the SOC in your
browser already signed in. The sign-in link is new at every start and is printed in the window. Keep it private: anyone
with it can use the SOC. Press Ctrl+C to stop everything. Options: `--port 8001`, `--no-browser`, `--no-infra` (the SOC
only), `--reset-infra` (undo every change an attack or a repair made), and `--build` after changing the React code in
[web/src](web/src), which needs Node.js.

## The company infrastructure (real, on this computer)

The SOC is being connected to real applications, in phases. Phases 1 to 5 are done: the infrastructure runs and logs, and a
shipper sends every log to the SOC's collector (port 8120, with a token), which stores each event once in `runs/soc.db`. The
**Telemetry** page shows each sensor's health (a sensor without a heartbeat for 45 seconds is a blind spot) and every event.
The **Detection** page shows what the rules in [soc_app/detections.yaml](soc_app/detections.yaml) raised, about a second after
each event: alerts with their evidence, linked into campaigns that show how far an attack got, from looking around to taking
data. Code decides there, not AI.

The **Response** page acts on the infrastructure for real: blocks at the gateway, locked accounts, quarantined files, a rebuilt
Portal, new passwords, isolation, each followed by a real repair check. Read the response plan in
[soc_app/response_plan.yaml](soc_app/response_plan.yaml) and approve it there. From then on the SOC blocks an attacker's address
and locks an account being taken over by itself, within about a second of the first alert. Until the plan is approved, and for
anything outside it, each action waits on that page for your yes. Isolating the Records/Payments API, lifting a block, and repairing
a system whose check failed three times always wait for a person.

The **Cases** page puts the agent team on a campaign (phase 5). The same agents and sub-agents as in the simulations investigate,
contain, repair and prove the repair, but their tools act on this infrastructure: they read the stored events, search the logs,
block, lock, quarantine, close weak points, set new passwords, and run the real repair checks. Every change goes through the
response plan, and what is outside it waits on the Response page for your yes. If a repair check fails, the case goes back and the
agents repair again. A case closes only when every repair check passes and nothing is still isolated or locked; otherwise it waits
for a person. The agents may draft a new detection rule, which is replayed on the stored events first, and record a lesson for later
cases: both always need your yes. Tools say plainly what this computer does not have: there is no endpoint agent (EDR) and no outside
threat intelligence. Real cases use the live Azure models only, so each one is billed. Click **Investigate with agents** to start one.
Automatic cases are off until you turn them on; then a campaign at or above the chosen severity opens a case by itself, at most 4 an
hour and 2 at a time.

| Port | Part | What it does |
|---|---|---|
| 8100 | Gateway | The only way in. Logs every request with who sent it, and refuses what the SOC blocks |
| 8110 | Gateway admin | Blocks, rate limits, isolation. Needs the SOC's token |
| 8101 | Customer Portal | Sign-in, account, document upload. Refuses requests that go around the gateway |
| 8102 | Records/Payments API | Customer records and payments. Needs the service password |
| 2222, 2323, 5901, 6380 | Decoy ports | No real service. Any connection is reported |
| 8120 | SOC log collector | Part of the SOC. Receives every log from the shipper, with a token |

Open the Portal at http://127.0.0.1:8100. Twenty made-up customers use it all the time, each from an address of their own
(127.0.0.11 to .30). A host sensor watches the Portal's files against the approved copy in [infra/site](infra/site). Logs are in
`runs/infra/logs/`, one JSON object per line.

The Portal has weak points planted on purpose, so that an attack can make real progress and the SOC has something to find:
any file type can be uploaded, an upload's name can place it among the Portal's own files, a public diagnostics page shows the
Records API password, sign-in has no lockout and no second step, and staff account `j.doe` has a common password. The SOC can
close each one for real. They are contained: nothing uploaded is ever run, a name can reach only the Portal's served files,
browsers run only the approved script, and every secret and customer is made up. Decoys are planted too: pages listed in
`robots.txt`, a test login in a page comment, an API key in `/.env`. Nobody legitimate uses them.

Run it alone with `python -m infra` (`--reset`, `--no-traffic`). Its secrets are in `local/infra.json`: never share it.

### Live Defense: the attack comes from another program

1. In the application, open **Live Defense**, click **Start defending** and approve the response plan.
2. In a second terminal, in this folder, run one of these:

       python attacker_console.py.txt           # a menu: choose each attack
       python attacker_console.py.txt --auto    # the whole attack in order

3. Approve the new agent when asked. Then run the attack again, to see the defenses hold.

The program posts made-up activity records to `http://localhost:8000/ingest`. It attacks nothing. The agents in
[live.py](soc_app/live.py) judge the records by what they show (ports, accounts, patterns), never by the labels inside them.
What they block is refused, and the program's window shows `BLOCKED`. Services, isolation and repair are simulated.
Reloading the page ends the session.

### AI Agent Attack: the simulated scenario

A team of AI agents attacks the company's customer portal, the way public reports describe
[ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).
The SOC predicts the way in, notices the attack while it is still looking around, slows it, contains the
one server it reaches, repairs, finds that a copy was left behind, creates a specialist agent to find the rest,
repairs again, and then repeats the whole attack to prove that it no longer works. Customers are served throughout.

- It is a simulation in [attack.py](soc_app/attack.py), worked out second by second, with and without defenders.
  It contains no attack code. Attack speed, traffic and server capacity are assumptions.
- It asks you twice: for the response plan, and whether the new agent may join. Deny the plan to see the damage.
- **Team at the start** decides whether an agent created in an earlier run is still on the team.

### Agent Repository: agents that create agents

It shows every agent and what it is doing now. Under **Create an agent**, pick a gap, or describe your own with Live AI on.
The Architect designs an agent, the Builder writes it, policy checks limit it, the Reviewer judges it and you decide.
A created agent gets only tools that its area already allows and that change nothing. Created agents are saved
in `runs/created_agents.json` and checked again when they are loaded.

With Live AI off, the three factory agents follow a script, in which the Builder's first draft asks for too much power on purpose.
The policy check that rejects it is the real one.

### Phone alerts

Turn on **Phone alerts** in the sidebar, subscribe to the topic it shows in the ntfy app, and send a test message.
The live scenario sends five alerts. Full Case sends its own.

### Use cases

Each phase has two use cases that run live, with settings to change:

| Phase | Use cases |
|---|---|
| Identify | Attack Path Prediction; AI Risk-Based Prioritization |
| Monitor | AI-Driven Anomaly Detection and Predictive Analytics; Blind Spot and Sensor Tampering Detection |
| Detect | Autonomous Alert Triage; AI Attack Story Reconstruction |
| Protect | Containment Decision Simulator; Ransomware Kill Switch |
| Self-heal | Self-Healing Recovery Loop; Self-Tuning Detection Rules |
| Manage | Executive and Compliance Reporting; SOC Workload and Capacity Forecast |

The **Orchestrator** is an AI agent that gives the main agents their work. Each main agent then uses its own sub-agents. The Orchestrator has no tools,
and code limits what it may choose.

**Incident Records** documents every attack: what it was, how it was noticed, what was done, who approved it and which agents were created.
Each is also saved as a report in `runs/incidents/`. **Agent Repository** explains the main agents and their sub-agents, and creates new ones,
also while an attack is going on. Phone alerts are on when the application opens; turn them off in the sidebar.

**Full Case** follows one alert through all six phases, and asks you to approve each action.

Use case results are calculated in Python from synthetic data, with statistics, search and simulation.
**Live AI** is on when the application opens, and Azure bills for it. Turn it off in the sidebar to use prepared replies. With it on, one Azure request explains each result, and
Full Case runs every agent on Azure. In Live Defense the agents assess the attack (up to 40 requests a session) and design
the new agent with AI, while blocking stays in code. All of this is billed.

The earlier static page is still at [ui/index.html](ui/index.html).

The whole application on one page: [ARCHITECTURE.png](ARCHITECTURE.png), also as PDF and HTML.

## Set up and other commands

Needs Python 3.10+. Set up once, in PowerShell:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt

In the commands below, `python` means `.\.venv\Scripts\python.exe`. These work offline:

    python -m soc_factory demo                       # scripted AI replies, whole lifecycle
    python -m soc_factory demo --alert ALERT-1002    # a harmless alert
    python -m soc_factory watch                      # monitoring: check every event, list alerts
    python -m soc_factory validate                   # check agents/ against the charter
    python -m soc_factory page                       # write ui/index.html
    python -m soc_factory data                       # create the synthetic company again
    python -m unittest discover tests

## AI models

[models.yaml](models.yaml) sets which Azure models the agents use, and [AZURE.md](AZURE.md) describes them:

| Role | Models, in order |
|---|---|
| Agents | Kimi K2.5, gpt-oss-120b (Sweden, then US), GPT-4.1 mini |
| Reviewer of new agents | Llama 3.3 70B, gpt-oss-120b (US) |

If a model fails or is busy, the next one carries on. The models in Sweden use your Azure CLI sign-in, so sign in first (see Azure CLI
below). The models in the US use the key in `Api_key.txt` in this folder:

    Azure OpenAI endpoint:
    https://YOUR-RESOURCE.openai.azure.com/openai/v1
    api key:
    YOUR-KEY

Never commit or share that file. Environment variables win over both files, which suits a server:

| Setting | Use |
|---|---|
| `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_KEY` | Instead of the file |
| `AZURE_PRIMARY_DEPLOYMENT` | Your Kimi deployment isn't named `Kimi-K2.5` |
| `AZURE_BACKUP_DEPLOYMENT` | Your backup deployment isn't named `gpt-oss-120b` |
| `AZURE_BACKUP_ENDPOINT`, `AZURE_BACKUP_API_KEY` | The backup is in a different Azure resource |

These call Azure, and are billed:

    python -m soc_factory check                                # test every model
    python -m soc_factory build                                # factory writes generated/
    python -m soc_factory run ALERT-1001 --agents generated    # or omit --agents for agents/

A full case makes many model calls, because every sub-agent makes its own. The scripted incident
takes over 100.

## Azure CLI

Installed without admin rights in `Azure-CLI-Portable-Setup`. Double-click `SETUP-AZURE.bat` there to sign in. To run a command:

    & "C:\Agentic_soc\Azure-CLI-Portable-Setup\azure-cli.bat" account show --output table

Every change to this project is recorded in [CHANGELOG.md](CHANGELOG.md).

## Synthetic data

[dataset.py](soc_factory/dataset.py) creates a made-up company with 110 computers and one day of
logs. Four situations are hidden in ordinary activity:

| Alert | What it is | Right outcome |
|---|---|---|
| ALERT-1001 | Phishing that reaches the payment server and hides on a third computer | Closed after two healing rounds |
| ALERT-1002 | Approved weekly scan | Closed as benign |
| ALERT-1003 | Guessed password and a hidden mail rule | Closed after the account is repaired |
| ALERT-1004 | Employee who is leaving uploads source code | Needs a person |

The logs for ALERT-1001 include text trying to talk the AI into closing the case. Full answers are
in [answers.json](data/answers.json), which agents never see, so live runs can be marked against it.

## Phone messages

Incidents can be sent to the [ntfy](https://ntfy.sh) app. Set it up and send a test message:

    python -m soc_factory notify                  # makes up a private topic and prints its name
    python -m soc_factory notify --topic NAME     # or use your own topic
    python -m soc_factory demo --notify           # sends the sample incident, marked DEMO

After that, `run` sends a message when an incident is confirmed, becomes more severe, or needs a
person. Anyone who knows a topic on the public server can read it, so messages contain only the
alert ID, severity and what to do. Add `--server URL` to use your own ntfy server, and set
`NTFY_TOKEN` if it requires sign-in.

## Status

- The real infrastructure, the SOC's sign-in, the flow of its logs into the SOC, detection in code and real response
  under an approved plan work and are tested. Agents investigate and repair on the real infrastructure (phase 5), tested with scripted
  AI replies only: a real case has not yet run on the live models. Phases 6 and 7 follow. The pages in the sidebar under **Simulations** use synthetic data.
- Live Defense has run on the live Azure models, with the Orchestrator and new agents. Full Case and AI Agent Attack have not. The demo, the application and the page use
  scripted replies for ALERT-1001 and ALERT-1002. The other two alerts need live AI.
- The specs in `agents/` are a hand-written baseline, not factory output.
- The connectors in [tools.py](soc_factory/tools.py) are simulated, for the simulation pages. Real cases use
  [soc_app/real.py](soc_app/real.py) and [soc_app/response.py](soc_app/response.py) instead, which act on the infrastructure on this
  computer only. Neither connects to an outside SIEM, EDR or identity system.
- In the live scenario, the agents' steps follow a fixed plan. Detection, damage and repair are calculated.
- Monitoring reads one saved day of logs, not a live feed.
- Live runs send alert and log content to your Azure resource. Check that your data policy allows it.
