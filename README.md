# Agentic SOC: the defender

A Security Operations Center run by AI agents, defending a real application against a real attacker, live.

A teammate's agentic attacker attacks the company's gateway on port 8100. This SOC sees it through real logs and sensors,
decides which alerts are real, predicts the attacker's next step and closes it first, contains and repairs under a plan a person
approved, and creates new agents and detection rules for what it could not handle. Every figure on every page is computed from
the SOC's own database and can be traced to the events behind it. Nothing is scripted.

| Problem statement | Where it is |
|---|---|
| a) Define a SOC | [SOC_DEFINITION.md](SOC_DEFINITION.md) for people, [charter.yaml](charter.yaml) for the factory |
| b) Agents that represent it | [agents/](agents): 14 agents with 33 sub-agents, run by [soc.py](soc_factory/soc.py) on the real infrastructure through [real.py](soc_app/real.py) |
| c) Agents that create those agents | The Supervisor ([supervisor.py](soc_app/supervisor.py)) finds what the team is missing; the factory ([factory.py](soc_factory/factory.py): Architect, Builder, Reviewer) and the Rule Author fill it |

```
 attacker --> gateway 8100 --> Portal --> Records API          decoys, host sensor
                  |               |            |                      |
                  +---------------+-- logs ----+----------------------+
                                       |
                 shipper --> collector 8120 --> events (SQLite) <-- Wazuh alerts (optional)
                                                    |
        detection rules --> alerts --> Verifier: real / not clear / false alarm --> campaigns
                                                    |
          behavior and risk        prediction of the next step        response under the approved plan
          (forced re-check,        (harden it before the              (block, lock, quarantine, repair,
           ask the owner)           attacker gets there)               check the repair, undo)
                                                    |
               agent team on a case: Identify -> Monitor -> Detect -> Protect -> Self-heal -> Manage
                                                    |
               Supervisor: finds gaps --> factory creates an agent or a rule --> a person approves
```

## Start it

Set up once, in PowerShell, in this folder (needs Python 3.10 or newer; Node.js only to rebuild the pages):

    powershell -ExecutionPolicy Bypass -File .\setup.ps1

Then:

    python run.py

It starts the company infrastructure and the SOC on http://127.0.0.1:8000, and opens the SOC in your browser already signed
in. The sign-in link is new at every start and is printed in the window. Keep it private: anyone with it can use the SOC.
Ctrl+C stops everything.

| Option | Use |
|---|---|
| `--listen 0.0.0.0` | The gateway and the decoy ports also listen on the network, for an attacker on another machine. Everything else stays on this computer |
| `--reset-infra` | Put the company back as it was before any attack. What the SOC learned stays |
| `--real-only` | Protect real applications: no practice customers or attackers, and separate data in `runs/live`. Approve the response plan and add the applications there once |
| `--no-attacks` | Start no practice attackers: only the customers use the Portal. For a round a real attacker plays |
| `--build` | Rebuild the pages after changing [web/src](web/src) |
| `--no-infra`, `--no-browser`, `--port 8001` | The SOC only; no browser; another port |

To start completely clean, stop the application and delete the `runs` folder.

## Run a round against the attacker

1. Give your teammate [ATTACKER_CONTRACT.md](ATTACKER_CONTRACT.md): the target, the rules, and the log their attacker must write.
2. On the **Response** page, read the response plan and approve it. Until you do, every action waits there for your yes.
3. On the **Evaluation** page, start a round, and tell your teammate to go.
4. Watch **Command Center** and **Attack Trajectory**. Answer what the SOC asks you on **Response** and **Users and Entities**.
5. End the round. Your teammate uploads the attacker's own log on **Evaluation**; the SOC is scored against it: what was
   detected and how fast, what was stopped, what was missed, and what the SOC raised that was not the attacker.
6. Start with `--reset-infra` and run round 2. The table of rounds shows them side by side.

The SOC never reads the attacker's log while a round runs. Only the scorer reads it, after the round has ended.

## The pages

| Page | What it shows |
|---|---|
| Command Center | The state now: threat level, the active attack, what waits for a person, the stop switch |
| Attack Trajectory | Each campaign step by step on the attack graph, with the evidence, the predicted next steps, what was closed in advance, and the ID of every asset it went to. Hosted applications have a map of their own. Downloads: incident report (draft), indicators as STIX 2.1 |
| Applications | Give the SOC a web application by address, or only its log or folder. It opens a guarded address, tests it every 30 seconds, covers its weak points, shows who attacks it and how far they got, and checks the owner's repair |
| Data Pipeline | What was done to each source's data: names, times and values put into one form, noise and repeats left out; the model in front of the SOC; from every event down to the few AI cases |
| AI Cost | Every AI call with its model and price, what routing, caching and code save, the daily limit, and what a volume such as 1 TB would cost |
| Signals | The pool of signals and the funnel from events to alerts to real attacks; every verdict with its reasons; the queue to look at first |
| Users and Entities | Behavior of every account and address, risk over time, forced re-checks and the questions to the application's owner |
| Response | The response plan, what the SOC did and why, requests waiting for a person, undo, the stop switch |
| Cases | The agent team working a campaign through all six phases |
| Agents | The agent map, who handed over to whom, every step and AI call, agents the factory created, the Supervisor's gaps |
| Business Resilience | Each service and hosted application: available, served, minutes down, answer time; recovery against its target. Customers served, customers the SOC's own controls turned away, and what the attacker got |
| Evaluation | Rounds and scores, speed of detection and response, coverage of ATT&CK, prediction accuracy, the labelled dataset |
| Detection | The rules, what each raised, drafts waiting for approval. Download: the rules as Sigma |
| Observability | Every source of data (connected tools, hosted applications, log files, company services): does it still send, how late, how much could be read. The Wazuh connection, every event |

## Where each idea is

| Idea | In the application |
|---|---|
| Define a SOC; agents that represent it; agents that create agents | The table at the top |
| Attacker application against the defender | The gateway on 8100, [ATTACKER_CONTRACT.md](ATTACKER_CONTRACT.md), rounds on Evaluation |
| The supervisor creates an agent when an attack needs one | [supervisor.py](soc_app/supervisor.py): a kind of alert or a weak point no agent covers becomes a gap; the factory writes the agent; a person approves. Agents page |
| Agent authoring agent | Architect, Builder and Reviewer for agents; the Rule Author for detection rules, replayed on stored events before a person approves |
| Predict the attack before it lands and stop it | [predict.py](soc_app/predict.py): the attack graph, the likely next steps, and closing the weak point before the attacker reaches it. Accuracy is measured on Evaluation |
| Pre-empt: stop an attack at its first request, before the SOC has anything to add up | [shield.py](infra/shield.py) in the gateway: seven kinds of request that are an attack whoever sends them (a scanning tool, `../`, injection text, the diagnostics page, a script upload and so on) are refused before the Portal sees them, and their sender is held for 15 minutes. A person turns this on, on the Response page; until then the gateway only reports them |
| Stop what can be predicted before it reaches the SOC, without tokens | [mlgate.py](infra/mlgate.py): a small pre-trained model in the gateway reads every request. It catches part of what the signatures miss; [CHANGELOG.md](CHANGELOG.md) has the measured figures |
| Any hosted application: a URL, localhost or a folder | [applications.py](soc_app/applications.py) and the guarded address in [apps.py](infra/apps.py) |
| Data from CrowdStrike and Palo Alto through MCP or API | The Settings page. `python -m infra.practice_mcp` plays both, with alerts labelled as invented, when there is no licence |
| Clean the data first | [intake.py](soc_app/intake.py) |
| Agents that create agents, again and again | An agent in a case creates a read-only specialist, and a specialist another one: at most three levels and six in a case ([soc.py](soc_factory/soc.py)) |
| Use fewer tokens without losing safety | [routing.py](soc_factory/routing.py), [economy.py](soc_app/economy.py): code first, small model for small work, large model for judgment, and a daily limit in dollars |
| An attack no rule names | [ueba.py](soc_app/ueba.py): the SOC learns what kinds of request the customers send. A client that never signed in and does three things no customer does is an alert (DET-101), with no knowledge of the attack. The Supervisor then finds what no rule watches, and the Rule Author writes the rule |
| Is the attack real or fake | [verify.py](soc_app/verify.py): every alert rated real, not clear or false alarm, with the reasons and their weights. Only real alerts set off the response |
| False-positive signals; focus on the actual signals | The Signals page: false alarms are kept and counted, and the queue puts what is real and risky first |
| Customer application with sign-in and document upload | The Portal behind the gateway ([infra/portal.py](infra/portal.py)), used all the time by 20 made-up customers |
| Open-source SIEM as input | Wazuh: [infra/wazuh/](infra/wazuh) and the adapter [wazuh.py](soc_app/wazuh.py). See below |
| Generate the dataset | Evaluation: every stored event with a label (attack, attacker activity, false alarm, not clear, normal), as JSONL or CSV |
| Live attack trajectory | Attack Trajectory |
| Business resilience | Business Resilience |
| Pool of signals | Signals: gateway, Portal, Records API, decoys, host sensor, the SOC's own front door, Wazuh |
| Security observability | Observability, and rule DET-100: a sensor that goes silent is an alert |
| Dashboard and evaluation of metrics | Command Center and Evaluation |
| User behavior; the SOC asks the application's owner to force a check | [ueba.py](soc_app/ueba.py): a sign-in that does not fit the account forces the second step again and asks the owner whether it was expected. The answer settles the verdict |

Also built: a stop switch for all automatic response, a limit of 40 automatic changes in ten minutes, undo for every change,
protection of established customers from being blocked, rules that watch the SOC's own sign-in (DET-021 to DET-023), a rule for
text an attacker writes for the SOC's AI agents (DET-032, prompt injection), recognition of an attacker who comes back from the
same address or browser, an hourly budget for AI calls, deadlines for the questions that wait for a person, and a draft of the
incident report with the 72-hour notification deadline.

## The company infrastructure

Real processes on this computer, started by `run.py`.

| Port | Part | What it does |
|---|---|---|
| 8100 | Gateway | The only way in. Logs every request with who sent it, and refuses what the SOC blocks |
| 8110 | Gateway admin | Blocks, rate limits, isolation. Needs the SOC's token |
| 8130 to 8189 | Guarded addresses | One for each application added on the Applications page |
| 8101 | Customer Portal | Sign-in, account, document upload. Refuses requests that go around the gateway |
| 8102 | Records/Payments API | Customer records and payments. Needs the service password |
| 2222, 2323, 5901, 6380 | Decoy ports | No real service. Any connection is reported |
| 8120 | SOC log collector | Receives every log from the shipper, with a token |
| 8000 | The SOC | This computer only |

Three things are made up on purpose, and labelled so. The 20 customers, who sign in and upload from addresses of their own
(127.0.0.11 to .30, and .111 to .130 for the phones some of them have), so that there is normal traffic to tell an attack from.
The practice attackers ([infra/intruders.py](infra/intruders.py)), so that the SOC has attacks to work on when no real
attacker is playing: see below. And the Portal's weak points, so that an attack can make real progress: any file type can be uploaded, an upload's name can place it among the Portal's own files, a public
diagnostics page shows the Records API password, sign-in has no lockout and no second step, and one staff account has a common
password. The SOC can close each one for real. They are contained: nothing uploaded is ever run, and every secret and customer
is made up. Decoys are planted too: pages listed in `robots.txt`, a test login in a page comment, an API key in `/.env`.

### Stopping at the gateway

The SOC needs events to add up before it can judge; the gateway's shield needs one request. It knows seven kinds of request
that are an attack whoever sends them: a scanning tool that names itself, eight requests in half a minute for pages that do
not exist, an address that climbs out of its folder with `../`, text made to be run by a database, a browser or a command
line, a developers' page, an upload of a script, and an upload whose file name holds a folder. Three of them cover planted weak
points of the Portal before the SOC has closed them.

It starts in **watch** mode: the request goes through, and the gateway reports what it saw. A person turns **stopping** on, on
the Response page. Then the request is refused before the Portal sees it, and everything from its sender is refused for 15
minutes; a longer block stays the SOC's decision under the response plan. The limits are in code: an established customer is
never held (only that one request is refused), at most 30 senders are held in ten minutes, and the stop switch puts the gateway
back to watching. A password is never read.

### The practice attackers

About 85 of every 100 events come from the customers and about 15 from practice attackers, so the data the SOC works on is a
mix of normal and attack. The attackers are small programs, not AI. What they send is real: requests through the same gateway,
from addresses that begin with `127.66.`, which succeed or fail as any attacker's would, and which the SOC blocks like any
other. They count the infrastructure's log lines and wait whenever their share is above 15 in 100; they begin 45 seconds after
the start, so the customers are known first.

| Kind | What it does |
|---|---|
| Port scan | Connects to the decoy ports |
| Crawler | Reads `robots.txt`, opens what it forbids, then tries addresses that often exist |
| Scanner tool | A scanning tool that names itself fires its tests: database and script injection, `../`, commands |
| Injection by hand | Someone with a browser tries database injection in the sign-in form and the address bar |
| Bait login, bait key | Uses the test login from the page comment; uses the API key from `/.env` |
| Password spraying, slow spraying | One common password on many accounts; the same, slowly, to stay under the thresholds |
| Break-in | Guesses the weak staff password, signs in, uploads a script and a file with a folder in its name |
| Data theft | Reads the service password from the diagnostics page, then reads customer records with it |
| Key guessing | Tries made-up keys on the Records API |
| Words for the analyst | Sends text written to mislead the SOC's AI agents |
| Flood | 160 requests in a few seconds |
| Stolen password | Signs in with a customer's real password from a place that customer never used |
| Around the gateway | Calls the Portal, the Records API and the gateway's controls directly |

Nothing they upload can run: the script is a harmless marker. Each attack is written down as it happens in
`runs/infra/practice/`, in the format of [ATTACKER_CONTRACT.md](ATTACKER_CONTRACT.md), so a round against them can be scored
on the Evaluation page like a round against a real attacker. The SOC never reads that file.

If automatic cases are on (Cases page), every new campaign the practice attackers cause can start AI work, up to 4 cases an
hour. Turn automatic cases off, or start with `--no-attacks`, when the AI key should rest.

## Who decides what

- **Code** decides blocking, verdicts, scores, predictions and every safety limit.
- **AI agents** investigate, explain, choose the next agent, and write new agents and rules. Text from logs and events is never
  given to them as instructions.
- **A person** approves the response plan, and everything outside it: isolating the Records/Payments API, lifting a block, new
  rules, new agents, blocking an established customer.

## AI models

Claude, through Anthropic's own SDK, or any OpenAI-compatible provider. Copy [.env.example](.env.example) to `.env` and fill in
the address, the key and the models. The address `https://api.anthropic.com` means Claude; now the agents run on
`claude-opus-5-5` and the Reviewer on `claude-sonnet-5-5`. To change provider, for example to a company gateway, change `.env`
only. Never share or commit `.env`.

The SOC detects, verifies, predicts and responds without any AI call. AI is used when a case is opened for the agent team, when
the Supervisor fills a gap, and by `python -m soc_factory check` and `build`. Automatic cases and the Supervisor are off until
you turn them on, and calls are limited per minute and per hour.

## Wazuh (optional)

    docker compose -f infra/wazuh/docker-compose.yml up -d

This starts the Wazuh manager only, without the indexer and the dashboard, to keep it small. It reads the infrastructure's
logs from `runs/infra/logs`, applies the rules in [infra/wazuh/local_rules.xml](infra/wazuh/local_rules.xml), and writes its
alerts to `runs/wazuh/logs/alerts/alerts.json`. The SOC follows that file: every Wazuh alert of level 5 or higher becomes an
event, rules DET-024 to DET-031 raise alerts from them, and an alert that Wazuh and the SOC's own rules both raised is rated
more reliable. The Observability page shows whether Wazuh is connected. Set `WAZUH_ALERTS_FILE` if the file is elsewhere.

## Commands

    python -m unittest discover tests     # about 10 minutes. No AI and no phone; each test starts real infrastructure on free ports
    python -m soc_factory validate        # check agents/ against the charter
    python -m soc_factory check           # calls the AI provider: one small request per model
    python -m soc_factory build           # calls the AI provider, many requests: the factory creates a whole team
    python -m infra --reset               # the infrastructure alone, put back as before any attack

Here `python` means `.\.venv\Scripts\python.exe`.

## Status

Works, and is covered by tests that send real requests to real temporary infrastructure: detection, verdicts, behavior and the
forced re-check, prediction and closing a weak point in advance, response under the plan, the stop switch, the change limit and
undo, rounds and scoring, the Supervisor's gaps and limits, the dataset and the exports, and the agent team on a campaign.

Not yet proven:

- **Live AI.** No case, new agent or new rule has run on the current key. When it was tried, the provider's free tier refused or
  timed out. The tests use scripted model replies.
- **Wazuh.** The manager has not been started on this computer. The adapter is tested on alert lines in Wazuh's format.
- **Exports.** Sigma and STIX output is checked for structure by tests, not with an outside validator.
- **A full round.** Rounds and scoring are tested with a scripted attacker; the teammate's agentic attacker has not yet run.

Not built: sending the SOC's requests for approval to a phone (the SOC raises them and takes the answers on its pages; the
sidebar can send case alerts through ntfy), virtual patching at the gateway, decoys created during an attack, a self-scan, roles
and two-person approval, tamper-evident events and retention.

A walk-through for presenting it is in [DEMO.md](DEMO.md). Every change is recorded in [CHANGELOG.md](CHANGELOG.md). For how to work
on the code, see [AGENTS.md](AGENTS.md).
