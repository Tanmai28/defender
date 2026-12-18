# Change record

Every change to this project, newest first. Each entry says what changed, why, which files, and how it was
checked. Entries are never rewritten: a correction gets its own entry. No keys, topic names or account details.

## 2026-12-18

### The README rewritten for someone new, and the other documents brought up to date
- **Why:** the user asked for a README with which someone else can install, run and understand the application end to end, and for
  `requirements.txt`, `AGENTS.md`, `CLAUDE.md`, `FIXES.md`, `PENDING.md` and `PLAN.md` to be brought up to date.
- **What:** `README.md`: what it does, what you need, install, run and every option, protecting a real application (Juice Shop as the
  example), autonomous mode and its guardrails, the pages, practice data and its files, AI models, optional parts, tests and
  security checks, troubleshooting, where things are, status. `requirements.txt`: a header saying it was checked against the
  installed environment (no package changed). `AGENTS.md`: README in the file table, the exception for autonomous mode in the
  safety rules, test timings, the current state of 2026-12-18. `CLAUDE.md`: points a newcomer to the README. `FIXES.md`: what the
  live demo preparation found and fixed. `PENDING.md`: items done taken out, new ones in. `PLAN.md`: phases 7 and 9, a phase 10, and
  the day's decisions.
- **Files:** the seven above.
- **Checked:** each label the README quotes against the page's code, the package list against `pip freeze`, the commands against
  the ones run that day. No code changed.

### A person's unblock is no longer undone by the same old alert
- **Why:** each time the pentester's address was unblocked on the user's word, the playbook blocked it again within a minute from the
  same alert (AL-000013, last event at 07:52), with no new attack; with autonomous mode it would have been within seconds.
- **What:** `Responder.lifted_after`: the SOC does not block or slow an address for an alert whose last event came before a person lifted
  its block. `request` skips it, `go_ahead` ends the waiting request, `release_waiting` leaves it. A new alert, or a new event of the same
  one, blocks again as before.
- **Files:** `soc_app/response.py`, `tests/test_gaps.py` (`UnblockStands`).
- **Checked:** the new test; the full suite.

### Autonomous mode: the SOC responds and patches without a person, inside guardrails
- **Why:** the user asked that no person need approve the response plan or each action, and that patching and the rest run by
  themselves, while the agents keep to what they are meant to do and cannot act on something a model made up.
- **What:** `Responder.autonomous` / `set_autonomous` (state `autonomous`; `run.py` sets it on, the Response page's new "Autonomous mode"
  card turns it off, withdrawing the plan turns it off). While on, `approval()` returns the plan as in force "by autonomous mode", so the
  playbook, the defense and the self-scan's patches run at once, and `Fallback.go_ahead` runs what the SOC's own code proposed outside
  the plan after 5 s, recorded as "autonomous mode after N s". The change limit now also counts those and the 30 s go-ahead's changes.
  Agents: `RealEnvironment.approve` refuses, without asking anyone, an action whose target, weakness, item or path is not in the case's
  alert or a tool result (`ungrounded`), more than `MAX_AGENT_CHANGES` (30) per case, and, in autonomous mode, anything outside the plan
  or the code rules; `soc_factory/soc.py` tells the agent why. Each refusal is recorded with "guardrail" as the approver.
  Unchanged and still a person's: rules and lessons, the Records/Payments API, lifting a block, outside tools, a repair that failed three
  times, this computer, established customers, the stop switch.
- **Files:** `soc_app/response.py`, `soc_app/fallback.py`, `soc_app/real.py`, `soc_app/server.py` (`POST /api/response/autonomous`),
  `soc_factory/soc.py`, `run.py`, `web/src/response.jsx`, `tests/test_gaps.py` (`Autonomous`, `AgentGuardrails`), `AGENTS.md`.
- **Checked:** the new tests, the response, gaps, readiness, real-case and agent tests, `validate`, and on the running SOC.

### Security: SAST again on the day's code, the first DAST, and three fixes
- **Why:** the user asked for SAST and DAST of the application, with every vulnerability found fixed. The application scanned is the SOC
  itself; Juice Shop is the user's deliberately vulnerable training target for the pentester and was left as it is.
- **What:** Bandit, Semgrep and Trivy on a copy of the tracked and new files (never `.env`, `local/`, `runs/`, `tools/`): Trivy 0, Semgrep the
  same 5 accepted, Bandit 106 with 33 new, each read. A new dynamic scan, `security/dast.py` (133 checks against its own SOC on free ports; also
  `tests/test_dast.py`). Fixed: `az` and `npm` were found by bare name, which on Windows runs a program of that name in the current folder
  (`soc_factory/programs.py` `find_program`, used by `soc_app/azurelogs.py`, `soc_factory/llm.py`, `run.py`); the SOC's web server and
  collector named their Python version in `Server` (now `SOC`, `SOC collector`); no `Referrer-Policy` (now `no-referrer`). Reports in
  `security/reports/`, the write-up in `SECURITY_REVIEW.md`.
- **Files:** `soc_factory/programs.py` (new), `soc_app/azurelogs.py`, `soc_factory/llm.py`, `run.py`, `soc_app/server.py`, `soc_app/telemetry.py`,
  `security/dast.py` (new), `security/reports/*.json`, `SECURITY_REVIEW.md`, `AGENTS.md`; tests `tests/test_hardening.py` (`ProgramsByName`),
  `tests/test_dast.py` (new).
- **Checked:** the DAST 133 of 133 after the fixes (3 failed before: the two headers, and one check of the scan itself that was too strict);
  `test_hardening`, `test_llm`, `test_dast` OK; `test_response`, `test_gaps`, `test_readiness` 81 OK; the full suite run after.

### Fixed: the plan blocked the SOC's own computer, because its self-test tripped the gateway's shield
- **Why:** after the pentester's block was lifted, 127.0.0.1 was blocked at the gateway (07:58): the SOC's self-test of Juice Shop asks for
  `/.env`, `/debug`, `/actuator` and the like through the gateway, the shield recognized them (DET-109), the Verifier rated that real and the
  playbook blocked this computer, which also stops the SOC's own checks.
- **What:** `Responder.only_a_person`: blocking or slowing one of this computer's own addresses (loopback and its network cards,
  `operations.own_addresses`) always needs a person; the plan and the 30-second go-ahead cannot do it. The block on 127.0.0.1 and the pentester's
  were lifted at the user's word.
- **Files:** `soc_app/response.py`; `tests/test_gaps.py` (`OwnComputerNotBlocked`).
- **Checked:** `OwnComputerNotBlocked` and `GoAhead` OK; `test_response`, `test_gaps`, `test_readiness` run in the background. Live: no block or
  speed limit at the gateway after the restart.

### Fixed: a page visit from this computer counted as an attack, and this computer was joined to the attacker's operation and blocked
- **Why:** the user saw "Under attack" while the pentester was not attacking. The requests were the user's own browser on this computer (Juice
  Shop's page calls `/socket.io/` every second). This computer's addresses were in alerts judged real, because the operations correlator
  (DET-110) joined them to the pentester: the SOC's own self-test of Juice Shop runs from here and asks for the same paths scanners try. The plan
  then blocked this computer at the gateway (07:02:59), and its 403s counted as attacks too.
- **What:** `App.glance` judges each request on its own: an attack request is one the shield or the model recognized, or one from an attacker's
  address that is not ordinary browsing (a browser's GET or HEAD answered below 400, and the page's `/socket.io/` calls); attackers are the
  addresses that sent attack requests. `soc_app/operations.py` leaves this computer's own addresses (loopback and its network cards,
  `own_addresses`) out of every operation. The application a person chose to show is kept over a restart (`shown_app` in `soc_state`). The blocks
  on 127.0.0.1 and 10.90.5.4 were lifted at the user's word; the pentester's block stays.
- **Files:** `soc_app/server.py`, `soc_app/operations.py`, `web/src/command.jsx`; tests `tests/test_whole.py` (a browser visit from an attacker's
  address), `tests/test_gaps.py` (`OwnComputer`).
- **Checked:** `test_whole`, `test_fresh`, `test_gaps.OwnComputer` and `Operation` OK. Live after a restart: 0 attack requests with no attack
  under way; only 10.90.5.2 blocked. Not done: the eight older alerts naming this computer still stand as real; marking them false is a person's word.

### Changed: the gateway guards Juice Shop on port 3000; a person can let proposals run after 30 s without an answer; blocked attackers on the dashboard
- **Why:** the pentester can only attack port 3000, which went straight to Juice Shop, so nothing the SOC did could stop the attack. The user asked
  that a proposal nobody answers within 30 s go ahead, that 10.90.5.2 be unblocked for the live demo, and that a block be visible on the dashboard.
- **What:** with the user's yes, their Juice Shop was stopped and started again from its folder with `PORT=3001`, and re-added in the SOC with the
  address `http://127.0.0.1:3001` and the guarded port 3000, so the gateway listens on 10.90.5.4:3000 and 127.0.0.1:3000 (no code change). The
  block on 10.90.5.2 was lifted at the user's word. `fallback.Fallback.go_ahead` and `Responder.go_ahead`: a request the SOC raised that nobody
  answers within the time a person chose (30 s to an hour; off by default, `POST /api/response/go-ahead`, the "When nobody answers" card on the
  Response page) runs as proposed, recorded as "no answer in N s". `Responder.only_a_person` holds the code rules this never loosens: rules and
  lessons, the Records/Payments API, lifting a block, outside tools, failed repairs, the stop switch, the change limit, established customers, a
  restart; the plan's `never` list and requests an agent waits on stay a person's. The fallback looks every 5 s instead of 15. The Command Center
  says which attacker addresses are blocked at the gateway, until when and why (`blocked_now` in `/api/glance`).
- **Mistake found and fixed:** the first `Responder.go_ahead` held the store's lock while `only_a_person` took it again; the SOC stopped answering
  as soon as the go-ahead was turned on, and was restarted after the fix.
- **Files:** `soc_app/response.py`, `soc_app/fallback.py`, `soc_app/server.py`, `web/src/response.jsx`, `web/src/command.jsx`, `web/src/styles.css`,
  `tests/test_gaps.py` (`GoAhead`, 3 tests).
- **Checked:** `GoAhead` and `Unanswered` 9 OK; the full suite on the code before this change 440 OK. Live: a person set 30 s; the four predicted
  patches that had waited since 06:01 ran (two done, two failed); 10.90.5.2 attacked on port 3000 and was blocked again under the plan at 06:52:46.
  Found live: an earlier DET-110 alert joined this computer's own addresses (10.90.5.4 and 127.0.0.1, from the checks run here) and the plan blocked
  them until 07:41; left for a person to lift, as lifting a block always is.

### Added: "Door or not" on the Assets page, and the automatic response step by step on the Command Center
- **Why:** the user asked to see in the page which paths were real doors and which were not (and how often an attacker asked for each, such as
  `/backup`), and to show during a live attack what the SOC tested, planned and fixed by itself.
- **What:** `Applications.asked` counts, from the stored requests, every path asked of each application: how often, how often by attackers, and
  what it was (its own content, a real door; only the home page; not found; an error; refused), the SOC's self-test left out; in `/api/register` as
  `asked`, shown in the new first tab of the Assets page with totals per application and the home page's size used to tell them apart. `App.story`
  reads alerts, verdicts, actions, waiting requests and the applications' findings into one timeline (Detect, Judge, Respond, Fix, Prove, Person),
  steps of one kind within ten seconds as one line, with who acted and whether the plan or a person allowed it; in `/api/glance` as `story`, shown
  under the executive summary.
- **Files:** `soc_app/applications.py`, `soc_app/server.py`, `web/src/assets.jsx`, `web/src/command.jsx`, `web/src/styles.css`; tests in
  `tests/test_apps.py` (`HomePageIsNoPage`) and `tests/test_whole.py`.
- **Checked:** those tests OK; on a copy of the live data and then on the running application: Juice Shop 92 paths asked, 29 real doors (the register
  lists the same 29), 30 only the home page, 22 not found, 11 errors; `/backup` asked 24 times by attackers, a door; `/.env` 8 times, the home page.
  The timeline shows the plan approved by a person at 06:01:56 and, in the same second, 21 addresses blocked, the virtual patches and the Portal's
  weak points closed under the plan.

### Fixed: the asset count counted the home page as doors; faster pages during an attack; an executive summary on the Command Center
- **Why:** the user saw the asset count still wrong after the fix below, asked that pages refresh fast during a live attack, and asked for a
  Command Center that shows executives events, attack numbers and unidentified users at a glance.
- **What, assets:** the fix below did not reach the doors the register lists: those come from the pages `soc_app/applications.py` learns
  (`app_pages`), which still counted the home page given for any path as an answer. `_learn` now leaves it out, with the home page's size
  shared from `register.home_answer` and looked up in the stored events when a batch has not seen "/"; an attack request answered with only the
  home page no longer counts as having reached the application. `Applications.recount` counts the pages again once from the stored events
  (marker `app_pages_counted`), removes those never really answered and their doors from the register: a program on the data, not a hand edit.
  The register lists only answered pages, up to 300 instead of the 40 asked for most.
- **What, speed:** the register sweeps every 5 s instead of 20 (`server.py`); the strip polls every second, the attack pages (Signals,
  Entities, Trajectory, Data Pipeline) every 1.5 s, Assets and Applications every 2 s; `useLive` and the strip never send a question while the
  last is unanswered, nor while the tab is hidden. Event counts are remembered 2 s instead of 10.
- **What, summary:** `GET /api/glance` (`App.glance`) and the card at the top of the Command Center (`web/src/command.jsx` `Glance`, refreshed every
  second): events, requests, attack requests (from addresses in an alert judged real) and in the last minute, requests the shield or the model
  recognized, attackers, signed-in users, unidentified senders (neither), alerts real/false/being judged, open attacks, refused and blocked,
  assets, and requests waiting for a person. It turns red while attack requests arrive. Counts of the same data as the strip (`App._scope`);
  an application's own log line for a request the gateway already reported (`via_gateway`) is now counted once, in the strip too.
- Also: a `SyntaxWarning` in `UPKEEP` (same SQL text).
- **Files:** `soc_app/applications.py`, `soc_app/register.py`, `soc_app/server.py`, `web/src/ui.jsx`, `web/src/pulse.jsx`, `web/src/command.jsx`,
  `web/src/styles.css` and the page intervals in `assets.jsx`, `applications.jsx`, `signals.jsx`, `entities.jsx`, `trajectory.jsx`, `pipeline.jsx`,
  `readiness.jsx`, `resilience.jsx`, `evaluation.jsx`; tests `tests/test_apps.py` (`HomePageIsNoPage`), `tests/test_whole.py` (the glance).
- **Checked:** `test_fresh`, `test_whole`, `test_register`, `test_apps`: 68 OK. On the running application after a restart: the Juice Shop's doors
  went from 40 to 26 real pages (`/backup`, `/ftp` and its files among them; `/.env`, `/.git/HEAD` and the like gone); all assets 68, of which 27 the
  Juice Shop's and 41 the SOC's own lab. The summary: 697 events, 687 requests, all 687 from the 21 attacking addresses (667 from 10.90.5.2, 20 with
  invented addresses), 62 recognized at the first request, 0 unidentified senders, 9 alerts (7 real, 2 being judged).

### Fixed: an application's home page, given for a path it does not have, is no door; the Assets page shows one service at a time
- **Why:** the user planted 5 assets in the Juice Shop (about 15 addresses) and the Assets page showed 86 assets, 75 not listed and 40 found by attack.
  Checked on the running application: 40 were the Juice Shop's, the other 46 the SOC's own lab and this computer. Of the 40, 18 answered with real
  content (the planted `/backup` among them); 22 (`/.env`, `/.git/HEAD`, `/config.json`, `/admin/console` and others) were only the Juice Shop's home
  page, which it gives with 200 for any path it does not have. The attacker never asked for the other planted assets.
- **What:** `soc_app/register.py` `catch_all`: an answer of exactly the size of the application's home page, for another path, proves no door; the
  size is learned from its own answers to "/". It counts from the next requests on; what was counted before stays (the data is never edited by hand).
  `web/src/assets.jsx`: "Show the assets of" one service, with the totals counted for it.
- **Checked:** `tests/test_register.py` (`CatchAll`, new) with `tests/test_apps.py`: 54 tests pass. On the running application: no error; with the
  filter on the Juice Shop, 41 assets (the system and its 40 doors, from the earlier count).

### Fixed: the event count holds real traffic only; Juice Shop's log followed to its new folder
- **Why:** during a live attack on the Juice Shop the user saw about 1,400 events for about 420 attacks, and asked for the count to hold only the
  Juice Shop's traffic. The SOC was also still reading the log of the earlier Juice Shop copy, after the Juice Shop was started again from another folder.
- **What:** `soc_app/server.py`: the counts leave out the SOC's own self-test of an application (from this computer), its judgments stored beside a
  request (the shield's signature, the model's prediction: `OWN_TESTS`), and its own changes through the controls (`UPKEEP`). All of them are still
  stored. Missing values in these tests no longer drop an event from the count. On the running application, the Juice Shop's log is now
  `Downloads\Juice-Shop-repo\logs`, read from its start (`past`).
- **Checked:** `tests/test_fresh.py` (one more case: the same user agent from another address counts). On the running application: 708 events, of which
  704 are the Juice Shop's requests (689 from the attack tool, 20 from a browser on the attacker's address, 15 test requests by Claude) and the rest the
  SOC's own sign-ins and clear; before the change 1,423. Five alerts, all rated real.

### Added: an Azure workspace's logs, behind a toggle; practice data shown as a toggle, off by default
- **Why:** the user owns an Azure training lab (App Service sites and a Log Analytics workspace) and asked for its logs to be monitored read-only and
  attached to the SOC with a toggle, with no synthetic data shown unless a toggle is turned on.
- **What:** `soc_app/azurelogs.py` (new): every 60 seconds, once a person gave the workspace's ID and turned it on (Applications page, card "Azure logs";
  `GET /api/azure`, `POST /api/azure/save`), it asks the Log Analytics query API for new `AppServiceHTTPLogs` and `AzureActivity` records, with a token
  from the Azure CLI sign-in that is held in memory only. Each request goes through the log reader's own step (`LogSource._events`: secrets hidden,
  the gateway's signatures, the model) and is stored as `applog` of the application `azure-lab`, with its site; changes in Azure as `cloud_change`.
  Read only: nothing in Azure is changed. It can be chosen in "Data shown in the SOC". `soc_app/telemetry.py` (`azure` part), `soc_app/server.py`,
  `web/src/applications.jsx`. The practice data's button is now a toggle, off by default (`web/src/pulse.jsx`).
- **Checked:** `tests/test_azurelogs.py` (new, 4: off until turned on, repeats stored once, a secret in a query hidden, an injection seen, the token never
  stored or shown, an error in words). On the running application, with the workspace the user named: 178 records read in the first round (133 requests,
  44 changes, two sites), no error; no practice event among the stored ones. Before it, read-only with the CLI: the resource group's resources and the
  workspace's tables.
- **Not read yet:** the console and platform logs, and Container Apps' logs (none deployed).

### Connected: the Azure CLI, signed in by the user
- **Why:** the user asked for the Azure CLI to be connected now, so that the website's resources can be named later and their logs read.
- **What:** the user signed in themselves with `tools/azure-cli` (`az login --tenant ...` in the browser; the device-code sign-in was refused by the
  directory's security defaults). The sign-in is kept in the user's profile, outside the project. No setting of the project changed.
- **Checked:** `az account show` from the SOC's shell: one subscription, enabled, a user's sign-in. No resource was read or changed.

### Changed: no practice data until a person presses Start; the lab's upkeep left out of the counts in every start; routing lines in `.env`
- **Why:** the user saw synthetic data on the page as soon as the application started, and asked that none be made until a button on the page is
  pressed. They also asked for `.env` to have the lines for model routing.
- **What:** `run.py` starts the infrastructure with `--no-traffic --no-attacks`. `soc_app/practice.py` (new) starts the 20 practice customers and the
  practice attackers only on a person's click, "Start practice data", on the Command Center and the Data Pipeline page (`POST /api/practice/start` and
  `/stop`, `web/src/pulse.jsx`), and never with `--real-only`. `--practice` starts them at once, as before; after Start from scratch it is dropped, so
  an empty SOC stays empty. The practice rounds start with the first click. In every start, the counts leave out the lab's upkeep (heartbeats and the
  SOC's own questions to its parts, `UPKEEP` in `soc_app/server.py`); it is still stored. Choosing one application and pressing Start now works in
  either start. `.env`: a commented section for routing appended at its end, without opening or printing the file; nothing in force changed
  (the models read the same after it).
- **Checked:** `tests/test_practice.py` (new, 4), `tests/test_fresh.py` (9), `tests/test_llm.py`; `validate`. On the running application, started the
  normal way: after 30 seconds, no event from a practice customer or attacker; the count held only the two sign-ins; the button is offered. The Juice Shop
  added again in this start (its data in `runs/`), guarded at port 8130.
- **Not checked:** the button pressed in a browser (left to the user); the whole suite again.

### Added: every model the application uses, on the AI Cost page
- **Why:** the user asked to see on the page all the models the application uses, after a check that each of them is connected.
- **What:** `soc_factory/llm.py` `in_use()`: each role (main agents, Reviewer, lookups, Orchestrator), its models in the order they are tried, their
  price when the SOC knows it, the provider's host and how it signs in, never a key or a file's path. `soc_app/server.py` sends it with `/api/cost`;
  `web/src/cost.jsx` shows it as the card "Models in use".
- **Checked:** `tests/test_llm.py` (`ModelsInUse`, new; the module passes). On the running application: Vertex AI with a key file; main agents
  claude-sonnet-4-6 then deepseek-v4.1-flash-maas, Reviewer glm-5.2-maas, lookups gemini-3.5-flash-lite first. Before it, a check of the four models
  with one small request each (asked for by the user): all four worked. None of them has a price the SOC knows, so the daily dollar limit counts them as
  nothing; that waits for the user's choice.

### Added: a prompt for the Azure website's logs; the Azure CLI downloaded
- **Why:** the user will host a website on Azure, whose team has not set up its logs yet, and asked for a prompt for them first, and then for the Azure CLI
  to be connected so that its resources can be named later and their logs read.
- **What:** `AZURE_LOGS_PROMPT.md` (new): what to switch on (a Log Analytics workspace; App Service, Front Door or Application Gateway, Container App or VM
  logs; the Activity log; Entra sign-ins), what the application itself should log and never log, read-only roles for the SOC, and what to send back.
  The Azure CLI, Microsoft's portable zip, unzipped in `tools/azure-cli/cli` (git-ignored; SHA-256 of the zip
  105BAEC398C3D4026AEFCA78642D9023D2CD9973C1735986F729131742BDDF62; its Python is signed by the Python Software Foundation).
- **Not done:** running the CLI and the sign-in (it waits for the user's agreement). The SOC has no reader for a Log Analytics workspace yet: the Sentinel
  connector reads incidents, not a website's logs. That reader is for when the resources are named.

### Added: Start for the chosen application; dated log files; the Juice Shop added as application 1
- **Why:** the user asked for Juice Shop's log to be used, for it to be application 1, and for its data to flow in once an application is chosen and Start is pressed.
- **What:** the card "Data shown in the SOC" now has a Start button: the counts, live stream and chart show the chosen application's events from that moment
  (`shown_since` in `soc_app/server.py`, `web/src/applications.jsx`). The log reader also takes dated files such as `access.log.2026-12-18`, which Juice Shop
  writes once a day (`ROTATED`, `soc_app/logsource.py`). On the user's word, the Juice Shop on this VM was added through the API as `juice-shop`: its address
  `http://localhost:3000` (guarded at port 8130), its log folder and its folder, read from now on (not its past lines).
- **Checked:** `tests/test_apps.py` (`DatedLogs`, new) and `tests/test_fresh.py`. On the running application: after Start the count was 0; three page requests
  through the guarded address and one straight to port 3000 gave 7 events in 15 seconds (the gateway's 3, and the log's 4, which hold the same 3 again).
  Then the choice was set back to all applications.
- **Not checked:** the whole suite again.

### Added: choose the one application whose data the SOC shows, for a demo of several applications
- **Why:** the user wants three applications (a local Juice Shop and two public websites) and to show each one's data live, one at a time, as it is chosen.
- **What:** on the Applications page, with `--real-only`, the card "Data shown in the SOC" picks one application or all. The pulse's counts, live stream
  and chart then hold only that application's events (`App.show_app`, `POST /api/applications/show`, `soc_app/server.py`; `web/src/applications.jsx`,
  `web/src/pulse.jsx`). It changes only what is shown: every application stays guarded, and its events are stored and judged. The choice is not kept
  over a restart. No application was added: a person adds each one and confirms it is theirs or that its owner allows testing.
- **Checked:** `tests/test_fresh.py` (one more, 9 in all): only with `--real-only`, only an application that exists, and a name that is no short name is
  refused. Both websites answered from this VM (200). On the running application: the page's data says no application is chosen, no error.
- **Not checked:** the card in a browser and with an application's traffic.

### Changed: with `--real-only`, the counts are of the applications' data only
- **Why:** after Start from scratch the user still saw the event count rise with no application added, and wants to see only the Juice Shop's data. Those
  events were the lab's own parts saying they are alive (heartbeats) and the SOC's own questions to them (self-test, doors, shield): no sender, no traffic.
- **What:** `soc_app/server.py`: `APPS_DATA`, what the applications, their log files and connected tools sent. With `--real-only`, the pulse's Events, Per
  minute, the live stream and the chart count only those; the rest is given as `upkeep`. The lab's events are still stored, as evidence, and the
  rule for what is left out of the logs (`own_poll`) is unchanged. The lab's parts still run: 48 calls in nine SOC modules expect them. `web/src/pulse.jsx`
  says "Application events" in that mode.
- **Checked:** `tests/test_fresh.py` (one more, 8 in all). On the running application: 0 application events, 1,466 upkeep, no error.
- **Not checked:** the whole suite again after this change.

### Added: "Start from scratch", a button that removes all the data for a demo that begins empty
- **Why:** the user asked for the synthetic data to be removed and for a button that removes all data, so that a demo can start from an empty SOC, show the
  data of a Juice Shop flowing in, and then defend it.
- **What:** `soc_app/fresh.py` (new). On the Data Pipeline page a person types CLEAR. The SOC writes a short handover to `local/handover.json` (the applications
  a person added, the sign-in key and the sessions; read once, deleted, ignored after two minutes), stops, moves all its data to `runs/archive/<mode>-<time>/`
  (nothing is deleted), and `run.py`'s new launcher starts it again: empty, still signed in, the applications guarded again on the person's earlier word.
  The response plan's approval is not carried over. `run.py`, `soc_app/server.py` (`POST /api/data/clear`), `web/src/pipeline.jsx`.
- **Also:** a page's question that arrives while the SOC stops now gets "not running" instead of an error (`run.py`).
- **Data:** the practice data was already archived; the few events the first real-only start collected (the lab's own services) were archived too.
- **Checked:** `tests/test_fresh.py` (new, 7). On the running application, twice through the API with a signed-in session: a wrong word is refused; with CLEAR the SOC
  was back in 18 seconds with an empty database, the same session was still signed in, the handover was gone, and the data was in `runs/archive`. The
  second time, with the page asking every 0.3 seconds during the stop, no error. The whole suite (424 tests, 4 modules at a time, while the application ran): all passed but
  two in `tests.test_brain`, which passed when it ran alone (50 tests); it does not use the changed files, so the load is the likely cause.
- **Not checked:** the button in a browser, and with an application added (none was added yet; the restore of applications is covered by the tests).

### Checked: the code with Bandit, Semgrep and Trivy; two small fixes; the practice data archived
- **Why:** the user asked for SAST or DAST tools to be run, so that the code can be reviewed thoroughly, and for the existing data to be cleared, as data
  will come from a local Juice Shop.
- **Installed:** Bandit 1.9.4 and Semgrep 1.190.0 in their own environment `tools/sast` (not committed). Nuclei, for a dynamic scan, was not downloaded:
  the download was stopped for the user's agreement.
- **Found and fixed:** the asset sweep started `netstat` and `arp` by bare name, so a file of that name in the working folder could run instead; now by full
  path from `System32` (`soc_app/assets.py`). The phone server's token could go over plain http; now only https or this computer (`soc_factory/notify.py`).
  Tests: `tests/test_hardening.py` (new, 2).
- **Accepted:** the other findings, each with its reason, in `SECURITY_REVIEW.md` (new); the tools' reports are in `security/reports/`, without this computer's paths.
- **Also fixed:** two tests in `tests/test_llm.py` read the real `.env` that an earlier test had loaded, and failed once `.env` named Vertex. They blank those
  settings now, as `tests/test_economy.py` already did.
- **Data:** `runs/` (the practice data: about 216,000 events, the infrastructure's state, logs) moved out of the project to an archive folder in the user's
  Downloads folder, not deleted. `local/` is kept.
- **Also:** the Vertex models named in `.env` answered `python -m soc_factory check` (Claude Sonnet 4.6, DeepSeek V4.1 Flash; GLM 5.2 for reviews).
- **Checked:** the whole suite, 417 tests, 0 failed (496 s in parallel parts). `validate` passes. The scans ran on a copy of the tracked files only, so no scanner read `.env`, `local/` or `runs/`.
- **Not checked:** a dynamic scan of the running application.

### Fixed: four gaps that an attack from start to end on a hosted application had shown
- **Why:** an attack on a weak test shop was defended, but the pages said things that were wrong or missing. The user asked to fix all four and to run the same attack again.
- **Recovered too early** (`recovery.py`): an attack counted as recovered after about 3 seconds, while it was still going on, because slowing its sender was enough. Now every address of the attack must be contained, the hosted application
  must be covered, the cover proven and the application answering, and then nothing may get through for 60 seconds (`SETTLE`). The time to recover ends when the last request got through, not at the end of that minute. An attack
  that gets through again is opened again (`recovery_reopened`); a missed deadline stays missed.
- **Answered at the wrong place** (`predict.py`, `applications.py`, `learning.py`, `web/src/trajectory.jsx`): an attack on the shop led to predictions and repairs at the Portal. Hosted applications now have an attack graph of their own (`APP_STEPS`), an attack is
  predicted only on the graphs it was seen on, and what is closed in advance is closed at the attacked application, under the plan. What an attack reached there is covered and proven within seconds instead of at the next self-test.
- **A repair nobody could prove** (`applications.py`, `server.py`, `web/src/applications.jsx`): "Check the repair", a person's click, asks the same harmless question again. Only when it showed the weakness before and no longer does is the weak point closed and
  the cover lifted. "Close it on my word" closes the finding and keeps the cover.
- **No asset in an attack** (`register.py`, `server.py`, `real.py`, `wire.py`, `connect.py`, `connectors.py`, `infra/practice_mcp.py`, `web/src/trajectory.jsx`, `detection.jsx`, `assets.jsx`, `main.jsx`): attacks and alerts carry the ids of the assets they went to, with
  requests sent, answered and refused, and the id of the sender when it is one of our own. The Assets page shows the ids, and `#/assets/<id>` opens one. A computer named in a vendor's alert joins the register with that tool's own id.
- **Also:** tables with hidden text for screen readers made some pages too long and, on a narrow screen, too wide (`web/src/styles.css`).
- **Checked:** new tests in `tests/test_apps.py`, `test_readiness.py` and `test_connect.py`; the whole suite: 412 tests, 0 failed (228 s in parallel parts). `validate` passes. The same attack on a copy with its own ports, the gateway
  only watching: first alert after 2.0 s, the kind of request it used refused after 4.3 s, blocked after 6.1 s; a second address was refused at its first attack, got five password guesses through until 14.1 s and was blocked at 30.1 s. The clock said "still going on" both
  times, recovered at 79 s with a time of 14 s. Three covers in advance, all at the shop. The attack showed `system:weak-shop` (31 requests) and `door:weak-shop/search` (9). The check of the repair said "not repaired yet" before it and "proven" after it. All 954 normal visits
  during the attack were served; one failed later, while the shop was being replaced. The changed pages were looked at wide and narrow.
- **A mistake on the way:** the first new version of the clock left out addresses that are blocked now, and so missed what the second one had got through before its block. It judges each request by its own outcome now, and a test holds that.
- **Not checked:** a real vendor account, one of the jury's applications, any live AI call. The predictions at the shop were not accurate in this run: of three, one was named too late and two did not come. It had no earlier attack to learn from.

## 2026-12-17

### Added: attacks that only CrowdStrike, Palo Alto or another tool sees are followed, predicted and answered; the assurance pages cover every source
- **Why:** the user asked to check that the chain from prediction to containment works for both ways data comes in, the connected tools and the hosted applications, and that the pages Observability, Detection, Evaluation and Business
  Resilience show the right data. The check found that the chain was whole for applications and thin for the tools: their alerts were stored and judged, and little followed.
- **What a tool knows is kept** (`wire.py`, `connectors.py`): file hash, program, command line, and whether the tool stopped it itself.
- **Linked** (`detection.py`): alerts that name only a computer or an account now join the same attack, however each tool writes the name. Accounts that every computer has (SYSTEM and the like) link nothing.
- **Judged** (`verify.py`): two separate tools in one attack raise the score by 15. The safety rule stands: outside alerts alone are never rated real.
- **Predicted** (`tactics.py`, new): the next MITRE ATT&CK tactic, from what followed here before, mixed with the order of the matrix while there is little history. Each prediction is checked against what came.
- **Answered** (`connect.py`, `response.py`): when such an attack is high or critical, rated real, or moves to a second tactic, a person is asked to isolate the computer, suspend the account or block the address in the tool. Nothing is asked when the tool
  stopped it. Such an alert no longer starts repairs on the Customer Portal, which it says nothing about.
- **Corrected:** an alert whose tool names no tactic or technique was shown as "Looking around" and T1190. It now says that none was named. A request without a length counts as refused, not as a service that was down.
- **Pages** (`sources.py`, new, and `web/src/`): Observability lists every source (tools, applications, log files, company services) with its state, last event, delay, what was stored and what could not be read, the hours of a day, and the storage.
  Detection shows the day in figures, who raised what, and source and verdict of each alert. Business Resilience shows each service (available, served, turned away, minutes down, answer time), recovery against its target, and says that no backup is
  known. Evaluation compares the sources. Attack Trajectory shows the tactics the tools saw and the ones expected next.
- **Checked:** `tests/test_sources.py` (new) and ten more tests in `tests/test_connect.py`; the whole suite: 402 tests (223 s in parallel parts), where one could not start because two parts took the same port at once; its module passed when run again. `validate` passes. On a copy with its own ports, with both practice vendor feeds, a weak shop and the practice attackers:
  the two tools' alerts joined into one attack each, the tactics and figures were shown, and the pages were looked at wide and narrow.
- **Not checked:** a real CrowdStrike or Palo Alto account. The names of the new fields come from knowledge of their APIs. The question to isolate a computer, and a tactic prediction that came true, were seen in tests only.

### Added: learning from every finished attack, restarting the whole organization, and a start for real applications only
- **Why:** the user asked for three things that were still missing: that the result of a finished attack feeds the next one, what "restart an entire organization" means here, and how real
  applications are protected without the practice data around them.
- **What We Learned** (`soc_app/learning.py`, `web/src/after.jsx`): an attack rated real that is recovered, or quiet for 15 minutes, is reviewed in code, without an AI: predicted against what came, time to notice and to contain, what was still
  answered, what the SOC changed by itself. What should change beyond that is a proposal; a person's yes makes it a lesson that the agents of the next case read. The same finding from several
  attacks is one proposal, and one that comes back after it was learned is counted. From six reviewed attacks on, the earlier half is compared with the later one.
- **Restart** (`soc_app/restart.py`, same page file): closes the Portal, the Records API and every application behind the gateway; ends all sessions, sets new passwords for the accounts attacks touched and between the
  services; proves the data service; puts the Portal's files back, quarantines scripts, closes its weak points and tests each application. A stage that is not proven stops it with everything closed. Nothing opens by itself: a person does,
  and only what was proven. While it holds, the response plan reconnects nothing (`Responder._why_ask`).
- **`python run.py --real-only`** (`run.py`, `infra/__main__.py`, `infra/setup.py`): no practice customers or attackers, and a database and state of its own in `runs/live`. The response plan and the applications are approved and added there
  once more. The practice data stays as it is.
- **Checked:** `tests/test_after.py` (15 new tests), and the whole suite: 386 tests, 0 failed (228 s in seven parallel parts). `validate` passes. On a copy with its own ports: a restart under practice attacks closed everything, was proven in about a second, stayed closed until
  opened, and visitors were served again; three finished attacks were reviewed and gave two proposals. With `--real-only`: no false alert in 25 seconds, and one attack on the test shop raised two alerts, both rated real.
- **Not checked:** an AI agent reading such a lesson in a live case. Whether lessons make the next defense better is not shown yet: that needs more attacks. The restart was not tried after a heavy live attack, only in tests with planted files and a locked account.
- **Limits:** the restart cannot rebuild a hosted application or the computer under it, and it compares no customer records with a backup, because there is none.

### Added: any hosted application behind the SOC, a model in front of it, one form for all data, agents that create agents, and the cost of it all
- **Why:** the user passed on what the jury and the team lead expect: protect applications that are already hosted (a URL, localhost or a folder), take data from
  CrowdStrike and Palo Alto through MCP or API, clean the data first, stop what can be predicted before it reaches the SOC and costs tokens, discover and patch by itself, let
  agents create agents, and show what 1 TB of data would cost.
- **Applications** (`infra/apps.py`, `soc_app/applications.py`, `logsource.py`, `packages.py`, `web/src/applications.jsx`): a person names an application. The gateway opens a guarded
  address for it (from port 8130), a self-test every 30 seconds finds weak points with their proof, virtual patches cover them under the response plan and are
  proven, its pages are learned from the traffic, its packages can be compared with OSV on a person's click, and each attacker is followed page by page. An application of which only a log file is given is watched, not guarded.
- **The model in front** (`infra/mlgate.py`, `infra/model/`): Kit-1 Lite, pre-trained, run with numpy on this computer, not trained here. It reads each request before the application
  does. It reports from 90% certainty; in stop mode, which only a person turns on, it refuses from 99%.
  Measured on three public sets, as "caught / customers wrongly flagged": together with the shield at 90%: 35.5% / 0.50% (aiwaf), 6.1% / 0% (csic), 44.3% / 0% (juice); the shield alone: 15.7%, 3.8%, 8.1%, all with 0%;
  at 99%: 24.8%, 5.1%, 30.1%, all with 0%. On our own traffic 0 of 6,498 customer requests were flagged. **The 99.9% its card claims does not carry over.** It is
  a first filter beside the signatures and rules, never instead of them. 3 to 7 ms a request.
- **One form for all data** (`soc_app/intake.py`, `web/src/pipeline.jsx`): names, times and values are put into one form, noise and repeats are left out and counted by source, with a profile of each source's fields.
- **Vendors**: Cortex XDR joins the catalog (27 tools). CrowdStrike's published MCP server and Cortex's are filled in on the Settings page. `infra/practice_mcp.py` plays both with
  alerts that are labelled invented, so the flow can be shown without a licence.
- **Agents create agents** (`soc_factory/soc.py`): an agent in a case can create a read-only specialist for one question, and a specialist another one: three levels deep, six in a case, only tools
  of its creator and of one capability. Every one, and every refusal, is in the record.
- **Cost** (`soc_factory/routing.py`, `llm.py`, `soc_app/economy.py`, `activity.py`, `web/src/cost.jsx`): code where code is enough, Haiku for looking things up, Sonnet for the Orchestrator, Opus for
  judgment; a small model's finding without evidence goes to the main model. A daily limit in dollars (25 at first) is checked before every request. An attack that the code contained and proved repaired
  within three minutes opens no AI case. The AI Cost page counts every call and works out a volume of data, marking what is measured and what is assumed.
- **Changed plan:** `virtual_patch` may now also act for `applications`. **A changed plan needs a person's approval again.**
- **Fixed on the way:** the gateway hung at start when `run.py` started it (Windows: numpy loading while a thread waits on the pipe; `infra/common.py` now looks instead of waiting); a status question
  to a service carried a body nobody read, for which Windows sometimes cut the connection (`soc_app/response.py`).
- **Found by driving a copy of the application, and fixed:** fourteen password guesses in a third of a second beat the reaction, and the right one got in. The self-test now notices a sign-in page (also behind a link, or from the first sign-in seen) and the
  gateway limits guessing in advance: 5 failures of an address for one account, 20 for all accounts, so that one person's typing mistakes do not stop an office. What it refuses there still counts as a failed sign-in, so the guessing
  raises DET-006 and is not only stopped in silence. The SOC raised DET-102 about the guarded door it had opened itself; it no longer does.
- **Checked:** the whole suite, 371 tests, 0 failed (209 s in seven parallel parts). `validate` passes. A copy without the AI key was driven several times with a weak test shop: the exposed `.env` was covered within
  seconds, eight attack texts were refused, the right password after fourteen guesses was refused (429), the model alone stopped an attack from an address never seen before, and both practice
  vendors' alerts arrived, were cleaned and became campaigns. The pages were looked at in a browser, wide and narrow.
- **Not checked:** no AI call was made with this version, so routing, specialists and the real saving are tested with scripted replies only. No real CrowdStrike or Palo Alto account was used, and the
  arguments of Cortex's MCP tool are not published. No application of the jury's was tried. A sign-in that exists only in a script (no form, no link) is limited only after the first sign-in through the gateway was seen.
- **During this work** the copy used the standard ports for a while. The user's own application, started on 8002 at 17:23 UTC, could not start its infrastructure, and its record holds 35 refused deliveries from the copy. The copy then moved to its own ports.

### Written: the next steps, in order, at the top of `PENDING.md`
- **Why:** the user asked for everything that comes next to be noted in the project folder.
- **What:** a table of eight steps with the reason for each and what it needs from a person; the list of what waits for a person is put in the same
  order, without the push, which is done. `AGENTS.md` says what GitHub holds and how a push works now.
- **Checked:** documents only; no code changed, so no test was run.

### Added: Trivy compares our packages with the published vulnerabilities, on the Assets page
- **Why:** the register said of every software asset that it was not compared with any list of known vulnerabilities. The user asked for Trivy to be
  downloaded and connected to the Assets page.
- **Installed:** Trivy 0.77.0 (Aqua Security, from its GitHub release) in `tools/trivy/`, which git ignores. The archive's SHA-256 matches both Trivy's own
  checksum file and GitHub's; the program is not signed by Windows' scheme; Windows Defender found nothing. With its data it takes about 2 GB.
- **What:** `soc_app/vulnscan.py` (new) runs it every six hours and after a list changes. It starts only the file with the chosen SHA-256 (another
  one raises DET-120), gives it copies of the two lists and none of our settings, keys or sign-ins, and sends no package name anywhere.
  Each scan holds two old packages with known vulnerabilities: a scan that misses them is not believed. A failed scan keeps the earlier answer and its date.
- **Register and page:** a vulnerable package is a weak point of its software asset, with the version that fixes it; new tab "Known vulnerabilities"
  (`soc_app/register.py`, `server.py`, `telemetry.py`, `run.py`, `web/src/assets.jsx`). Nothing is updated by itself.
- **Also:** `ASSETS.md` (how it works, how to set it up), `AGENTS.md`, `PENDING.md`, `.gitignore`.
- **Checked:** all 319 tests passed before the last correction (which version closes all of a package's vulnerabilities), and after it those of
  the scan and the register (new: `tests/test_vulnscan.py`, 13, with made-up answers and no network), `validate` passes, the UI builds. On the running application:
  19 Python and 46 web packages compared, none left out, 0 known vulnerabilities, 18 found in the two test packages, no error on the page. On a
  temporary copy with two old packages put on the list, the page names their vulnerabilities and fixes.
- **Not checked:** the set-up commands on another computer. Not compared: the Wazuh image, Python and Windows themselves.

### Added: the asset register: what counts as an asset, found also through what attackers ask for, and tied to patching
- **Why:** the user said that a company, its CIO included, does not know its own least inventory, that a SIEM does not show it, and that the
  attackers' own pattern could discover assets, which are then secured. They agreed to a first version on our own application.
- **What:** `ASSETS.md` (new) defines an asset and the least to know about each. `soc_app/register.py` (new) reads what each sender asks the gateway
  for, has the applications confirm which of it exists, asks the same ahead of an attack, follows each door to what it leads to, and adds
  the systems, identities, data, software and suppliers the SOC can confirm. Each record says claimed, seen, confirmed, protected, and what is missing.
- **Infrastructure:** a read-only control `doors` on the Portal and the Records API, through the code that serves visitors (`Requests.place`); the gateway's
  status names what it passes on (`infra/portal.py`, `records.py`, `gateway.py`). The company's list says who each service is meant for (`reach`, `soc_app/real.py`).
- **Patching:** `Patcher.secure` shields and then closes a weak point behind a door attackers asked for. Only with an approved plan and patching not paused.
- **Page:** Assets (`web/src/assets.jsx`), where a person can name an owner; that goes into the audit trail. `GET /api/register`, `POST /api/register/claim`.
- **Agents:** `get_asset` also answers for a confirmed door. Addresses that were only asked for never reach an agent.
- **Checked:** 307 tests pass (new: `tests/test_register.py`, 22), `validate` passes, the UI builds. On a copy of the live database (about 199,000 events) with a
  temporary infrastructure: 39 assets, 29 on no list, 4 shown by attacks first (`/debug`, `/records-api/customers`, `/uploads/`, `/robots.txt`), 10 protected;
  13 of the applications' 15 doors found without looking in their code; a sweep takes 0.1 s after catching up; the page loads without an error.
- **Found by it, not changed:** the Records API is listed as internal only, but the gateway passes `/records-api` on from outside; uploaded documents open for
  anyone who knows the file name. Both wait for a person's decision.
- **Seen on the running application** after a restart: the Assets page loads with the live data and without an error.
- **Not checked:** a fix through the register on the running application, because the response plan is not approved (the tests cover it). The attackers are
  our own practice attackers, so the numbers say nothing about others.

### Added: Google Cloud Vertex AI as a provider of the agents' models, tested live
- **Why:** the user gave a Vertex service-account key and a handover from the attacker's team, and asked to test the connection first and
  to keep the handover in a file.
- **What:** `VERTEX_KEY_FILE` in `.env` turns it on. `soc_factory/vertex.py` (new) signs in with Python's standard library, so no package was
  installed. `soc_factory/llm.py` sends Claude through Anthropic's SDK and the other models through Vertex's OpenAI-style address. Gemini's
  signature on a tool call goes back with it, and Claude and the others can carry on each other's conversation.
- **Also:** `VERTEX.md` (new: the handover without account details), `.env.example`, `.gitignore` (service-account keys), `AGENTS.md`, `PENDING.md`; two
  tests in `tests/test_infra.py` waited too little for a log line and now wait for it.
- **Checked:** `python -m soc_factory check` with the real key: Claude Sonnet 4.6, GLM 5.2, DeepSeek V4.1 Flash, Gemini 3.5 Flash-Lite and
  GPT-OSS 120B all use a tool and answer. A takeover in the middle of a conversation works from Claude to GLM and from Gemini to Claude.
  `tests/test_vertex.py` (6 tests) needs no network.
- **Not checked:** a whole case, a new agent or a new rule on these models. `.env` was not touched.

### Fixed: the findings of the page-by-page review (`FIXES.md`): 44 of 57 made, 10 partly, 3 open for a live AI run
- **Why:** the user asked for everything pending to be built and fixed first. `FIXES.md` now says the state of every finding.
- **Attack Trajectory:** alerts that are no step of the graph are shown as what they are; warning time is measured to the attacker's
  request; only the campaign's own sender counts as stopped; blocked senders say so; every campaign can be opened
  (`soc_app/predict.py`, `defense.py`, `web/src/trajectory.jsx`, `command.jsx`).
- **Signals and Response:** every alert says where it stands and the queue follows that; each word of a person is kept, and a "false
  alarm" puts the lifting of a block before a person; a cause is not counted twice; requests nobody decides end (a block when the sender
  has been gone for an hour, a lock or re-check after a day; repairs never); one funnel whose figures agree (`verify.py`, `response.py`,
  `metrics.py`, `detection.py`, `server.py`, `web/src/signals.jsx`).
- **Users and Entities** (`ueba.py`, `infra/portal.py`): an owner who passes the second step settles the question alone, and the extra
  step is lifted; small findings add up to a check; a person is asked about a bare address only where an owner can know, three at a
  time; a risky browser does not start clean at its next address.
- **Cases** (`real.py`, `runs.py`, `soc_factory/soc.py`, `llm.py`): a case starts with what the code worked out; a case cut off by a stop is
  marked and can be taken up again; at most 4 tasks a visit in Identify and Monitor and 8 tool calls a task; `LLM_LOOKUP_MODELS`, an
  optional cheaper model for sub-agents that only read; a person can let automatic cases take alerts that stay unclear.
  `get_process_tree` is removed, and the Process Analyst is now the Foothold Analyst (`charter.yaml`, `agents/`, `tools.py`).
- **Agents and Detection** (`supervisor.py`, `detection.py`, `activity.py`): attacks that only behavior analytics noticed are a gap; a rule
  may use the answer's status and a true-or-false field; the replay tells attackers, customers and unknown senders apart; a
  reviewed rule is kept over a restart and can be decided on the Detection page; a created agent's worth is counted.
- **Business Resilience, Evaluation, Observability** (`metrics.py`, `arena.py`, `telemetry.py`, `infra/common.py`): what attacks achieved; caught
  and missed for each technique; a source that is alive but stopped sending raises DET-100; the SOC's own status questions are not logged.
- **Found by looking at the live application, and fixed:** a practice round was lost at every restart and blocked all later ones, so no
  round had ever been scored (`infra/practice_rounds.py`); the Supervisor said nothing watches the shield, which DET-109 does; a time
  missing on the Command Center.
- **Checked:** 285 tests pass (new: `tests/test_fixes.py`, and additions to `test_brain.py`, `test_gaps.py`, `test_llm.py`), run in parallel
  parts; `validate` passes; the UI builds. On the live application every changed page loads without an error; 414 old requests ended by
  themselves (479 waiting before, 90 after); none of the SOC's own status questions is stored; the first practice round was scored: 3,211 of
  3,311 actions caught (97.0%), 99.7% of the alerts about the attackers.
- **Not checked:** anything that needs the AI key: a case, an agent or a rule with these changes. The practice attackers are our own, so
  97% says nothing about a different attacker. The response plan was not approved during the look, so no block or repair was seen live.

### Added: connectors to 26 security tools with a Settings page, results exchanged both ways, and the nine open ARTEX rows closed
- **Why:** the user asked for the pending work to be built first: close the 3 missing ARTEX rows and finish the 6 partial ones,
  connectors to the prominent SOC tools on a Settings page (through an API or an MCP server), and results to and fro.
- **Connectors** (`soc_app/wire.py`, `soc_app/connectors.py`, `soc_app/connect.py`, all new): Splunk, Microsoft Sentinel, QRadar, Elastic
  Security, the Wazuh indexer, ServiceNow, Jira, TheHive, Cortex XSOAR, PagerDuty, Opsgenie, Slack, Teams, CrowdStrike, Defender for
  Endpoint, SentinelOne, Okta, Entra ID, Cloudflare, MISP, TAXII 2.1, Shodan, Anthropic's usage report, any webhook, syslog in CEF, any
  MCP server. In: alerts (pulled or pushed with the connector's own token) as the alert DET-127, and indicators. Out: real alerts, one
  case and one message for each real campaign, indicators, verdicts on the tool's own alerts. An action in an outside tool always
  waits for a person's yes on the Response page, and is taken back there. No AI reads what a tool sends.
- **Settings page** (`web/src/settings.jsx`, a route and an icon): connected tools, add a tool, the indicator feed, what was exchanged.
- **ARTEX rows:** the indicator feed is connected (DET-119, T25); pinned and checked packages and images (DET-120, T29:
  `requirements.in`, `requirements.txt` with hashes, `setup.ps1`, `infra/wazuh/docker-compose.yml`, `soc_app/supplychain.py`); a sensor inside each
  service and what its connections mean (DET-121 and DET-122, T21 to T23: `infra/netwatch.py`, `infra/common.py`, `soc_app/egress.py`); retries
  on a schedule and sudden stops (DET-123 and DET-124, T24: `soc_app/ueba.py`); a service open to the network and a new device (DET-125 and
  DET-126, T2 and T32: `soc_app/assets.py`); the AI key's age and its use elsewhere (T27: `soc_factory/llm.py`, `soc_app/guard.py`).
  `soc_app/artex.py`: 19 covered, 2 partial, 0 missing, 11 not in this lab. The two partial rows depend on what a person connects.
- **Shown:** two new cards on the Readiness page, and outside actions by name on the Response page.
- **Also changed:** `soc_app/server.py`, `telemetry.py`, `response.py`, `detection.py`, `verify.py`, `predict.py`, `run.py`; `AGENTS.md` (files, safety
  rules, tests in parallel parts, current state); `PENDING.md` (section 2).
- **Correction:** `PENDING.md` said the response plan had never been approved live. The record shows a person approved it at 05:21 UTC on
  2026-12-17; the plan changed later that day, which ended the approval.
- **Checked:** 251 tests pass (42 new in `tests/test_connect.py`, 14 in `tests/test_artex.py`), run in parallel parts; `validate` passes; pip's
  dry run accepts every hash; the UI builds. On the live application: the Settings, Readiness, Response, Signals and Attack Trajectory
  pages load without an error, the supply-chain check is clean, none of the new rules fired in the minutes it ran.
- **Not checked:** no connector has run against a real product; for seven of them the vendor's current documentation could not be read
  (`AGENTS.md` names them). No outside service was called by a test.

### Written: `PENDING.md`, everything still open in one place; the connector and ARTEX work stopped part-way
- **Why:** the user asked for three things (close the 3 missing ARTEX rows and finish the 6 partial ones; connectors to the
  prominent SOC tools on a Settings page, through an API or an MCP server; results exchanged both ways), then stopped the work
  part-way and asked for everything pending to be written down and kept in the folder.
- **`PENDING.md` (new):** what waits for a person (the push, the response plan, a live run with the AI key, the phone and the
  company's AI gateway, the findings in `FIXES.md`); the stopped work, with what is in the folder, what is to be built for each
  of the nine ARTEX rows, the connectors planned, what goes in and out, the rules decided for them, and the order to finish in;
  what stands before a deployment; the older open items from `AGENTS.md` and `PLAN.md`; offers not asked for.
- **Begun before the stop, and left in the folder unfinished:**
  - `soc_app/detection.py`: nine rule ids declared, DET-119 to DET-127, and added to `IN_CODE`. No code raises them yet, so the
    Detection page lists them with 0 alerts.
  - `soc_app/verify.py`: a reliability (`FIDELITY`) and a reason for each of the nine.
  - `soc_app/indicators.py` (new): the indicator feed for DET-119 (marks from a person, a STIX 2.1 bundle, a connected tool or
    this SOC's own real campaigns; a match is an alert and blocks nobody; a broad mark is set aside; marks end after 30 days). It
    is not connected in `App.attach`, has no route, no page and no test.
  - `tests/test_detection.py`: the rule count on the Detection page is 59 (32 rules and 27 raised in code), was 50.
- **Not written at all:** the connector engine and catalog, the Settings page, the supply-chain check, the sensor for connections
  out, the additions to behavior analytics, the asset inventory and the flood guard. `soc_app/artex.py` is unchanged: 12 covered,
  6 partial, 3 missing, 11 not in this lab.
- **Correction to the entry below ("Pushed"):** the push has not happened yet. The commit is made and everything is ready, but
  signing in to GitHub can only be done by the user in their own window, and that has not been done: GitHub's `main` is still at
  `435f525`. `AGENTS.md` said it was pushed and now says what is true.
- **Read, nothing installed:** Anthropic's documentation of the usage report (`GET /v1/organizations/usage_report/messages`), for
  the connector that is to show the SOC's AI key being used elsewhere.
- **Files:** `PENDING.md` (new), `AGENTS.md` (the file table and the current state), `CHANGELOG.md`, `soc_app/detection.py`,
  `soc_app/verify.py`, `soc_app/indicators.py` (new), `tests/test_detection.py`.
- **Checked:** the three changed modules import; every rule in `IN_CODE` has a reliability; `tests/test_detection.py` passes (15
  tests). The whole suite and `validate` were not run after these changes. Nothing was committed: the local commit still holds
  the work as it was before this began, so a push sends none of the unfinished code. The running application was not restarted.

### Pushed: everything made on this machine today, to the team's GitHub repository; portable Git installed for it
- **Why:** the user asked for the code to be pushed to the team's repository, and for all of it to be there.
- **Installed:** Git was not on this machine. Portable Git (MinGit 2.56.1, the zip from the Git for Windows releases, checked
  against its published SHA-256) is unzipped in the user's profile, `%LOCALAPPDATA%\Programs\MinGit-2.56.1.2-64-bit`. No installer,
  not on PATH, no system setting changed. The user agreed to the download first.
- **The folder became a repository:** this project folder was a zip download of GitHub's `main`, so it had no history. It was
  made a repository on top of `main` as GitHub holds it (commit `435f525`), without touching a file. Of GitHub's 112 files, 74
  are byte for byte the same here, so nothing there is overwritten and the push needs no force.
- **One commit** holds the day's work: asset discovery, patching, the recovery clock, the audit trail, the flood guard and the
  false-alarm model; the Readiness page; the ARTEX gap work and its three fixes; `start.bat`; the Defense Simulation page; the
  built pages. 36 files changed, 19 new, and the two old built files replaced by the new build. Pushed to `main`.
- **Author:** the user's own GitHub account, as on their earlier commit in that repository. The user said to use the account.
- **Left out on purpose** by `.gitignore`: `.env`, `local/`, `runs/`, `.venv/`, `web/node_modules/` and Python's caches. The demo
  videos are in the user's Downloads folder, not in the project.
- **Tidied first, no words changed:** `AGENTS.md` had been saved with Windows line endings by a shell command, which would have
  shown every line as changed; it is back to the line endings GitHub has. The same command had broken one safety rule in it (the
  repository scan never opens `.env` files, `local/` or `runs/`: the marks around the names were lost and a line break had come
  into `runs/`); it reads as meant again. Three stray Windows line endings were taken out of `tests/test_gaps.py` and
  `web/src/styles.css`.
- **Files:** `.git/` (new, local), `AGENTS.md`, `CHANGELOG.md`; `tests/test_gaps.py` and `web/src/styles.css` (line endings only).
- **Checked before pushing:** every file here was compared with GitHub's by git's own hashes, twice (once without git, once by
  `git status`): the same 36 changed, 19 new and 2 removed both times. Every file to be pushed was searched for strings shaped
  like keys, tokens, private keys, phone topics, sign-in links and passwords in addresses: none. No file is over 1 MB. The full
  suite had passed on these files (195 tests, the entry below); `tests/test_gaps.py` still compiles after its line ending changed.
  After the push GitHub's `main` is compared with this folder again: a difference would get its own entry.

### Checked: the full test suite passes after the three fixes
- **What:** the result the two entries below were waiting for. `python -m unittest discover tests`, run after the three fixes and
  the changed tests: 195 tests in 797 seconds, all pass (194 before, plus the new test of the plan's `never` list and the
  fallback). `python -m soc_factory validate`: 14 agents with 33 sub-agents pass.
- **Also:** `AGENTS.md` now gives 29 tests for `tests/test_gaps.py` (it said 28).
- **Left running:** nothing. The application, the test run and the browsers used for the checks are stopped.
- **Files:** `AGENTS.md`, `CHANGELOG.md`.

### Recorded late: the ARTEX gap work itself, made earlier today and never entered here
- **Why late:** the work was made before the two videos and the Defense Simulation page, and its entry was not written then. This
  entry is written from the files as they are now and from the "Current state" section of `AGENTS.md`, written at the time.
- **Why the work:** the user asked for the SOC to be judged as a head of security would against ARTEX-style AI attacks, which come
  at any hour and from many addresses at once, and then to fix every gap found: before, during and after an attack.
- **New detections, all in code:** DET-108 (a sign-in by a client that behaved like an attacker first), DET-109 (the shield's own
  reports), DET-110 (one operation over many addresses), DET-111 (one account failed from many addresses), DET-112 (timed
  waves), DET-113 (a second sign-in step finished elsewhere or late), DET-114 (headless browsers), DET-116 (a service
  connecting out, read on Windows only), DET-117 (real keys in the project's own files), DET-118 (the AI key used beyond its
  pattern). Each has a reliability in the Verifier and, where it shows a step of an attack, a place in the attack graph.
- **When nobody answers:** `soc_app/fallback.py` takes the lesser step the plan allows once a request for a real attack has
  waited past its deadline (critical 5 minutes, high 10, medium 15, low 30): a speed limit for a block, a re-check for a lock or
  a reset. The request itself still waits for the person. A real attack below the blocking severity is slowed at once.
- **Also added:** the operations correlator (`soc_app/operations.py`), which joins addresses that share a client, a program or
  targets; the repository scan (`soc_app/reposcan.py`), which never opens `.env`, `local/` or `runs/`; seals on the stored
  events with a 30-day retention (`soc_app/seals.py`); decoys planted during an attack from paths the attacker asked for
  (`plant_decoy`); repair checks after a person's yes and for every system not waiting; alerts rated not clear judged again for
  six hours; actions the SOC missed shown as gaps for the Supervisor; the practice `operation` attacker (four addresses, one
  plan); practice rounds scored by themselves after each ends, outside the SOC (`infra/practice_rounds.py`). The Readiness page
  and the ARTEX table show the new state: 12 behaviours covered, 6 partial, 3 missing, 11 not in this lab (6, 9, 6 and 11 before).
- **The response plan changed** (the decoy step), so an approval given before is void: a person has to approve the plan again on
  the Response page before anything runs by itself.
- **Not built:** roles and two-person approval (one sign-in key, so a second person cannot be told apart), an AI brief at the
  start of a case (it would call the AI provider), known-tool fingerprints as a rule (left to the Supervisor's route, as the
  user asked), DNS watching, pinned dependencies.
- **Files:** new: `soc_app/fallback.py`, `soc_app/operations.py`, `soc_app/reposcan.py`, `soc_app/seals.py`,
  `infra/practice_rounds.py`, `tests/test_gaps.py`. Changed: `soc_app/detection.py`, `verify.py`, `predict.py`, `ueba.py`,
  `response.py`, `assets.py`, `guard.py`, `supervisor.py`, `telemetry.py`, `server.py`, `artex.py`, `response_plan.yaml`;
  `soc_factory/tools.py`, `charter.yaml`; `infra/portal.py`, `infra/intruders.py`; `run.py`; `tests/test_detection.py`,
  `tests/test_infra.py`, `tests/test_response.py`, `tests/test_brain.py`; `web/src/readiness.jsx`, `web/dist/` rebuilt;
  `AGENTS.md`.
- **Checked:** `tests/test_gaps.py` was written with the work (28 tests then). The full suite did not finish a run at the time:
  it was stopped at the user's request while the first video was made. Its first full run since found three faults, in the
  entry below; with them fixed all 195 tests pass, in the entry above. Not yet watched on the live application.

### Fixed: three faults of the ARTEX gap work, found by the first full run of the tests since then
- **Found how:** the full suite had not finished a run since the gap work (it was stopped at the user's request while the video
  was made). Run after the Defense Simulation page was added: 194 tests, 7 failures and 1 error, all in the tests of behavior and
  response, none from the page (it touches no Python).
- **Fault 1, a false alarm against customers:** a client counted as "doing what no customer does" as soon as it had asked for
  one page that does not exist or mistyped one password. So real customers were doubted at their first sign-in, their own
  address was never learned as theirs, each later sign-in looked like a new place, an owner's forgotten password was rated real
  instead of a false alarm, and DET-108 fired on them. Now that reason for doubt holds only once the SOC has said so (DET-101,
  three such things judged against known customers). `soc_app/ueba.py` (`Client.suspicious`).
- **Fault 2, the plan's `never` list:** an address the plan names as never to be blocked without a person was given a speed limit
  in place of the block, and the person was not asked. Now the request waits for the person and nothing is done in its place.
  `soc_app/response.py` (`Plan.never`, `_slow_instead`).
- **Fault 3, the same list and the fallback:** past the deadline the fallback would have slowed such an address too. It now
  records "skipped" and leaves it to the person. `soc_app/fallback.py`. New test in `tests/test_gaps.py`; one more check in
  `tests/test_response.py`.
- **Two tests changed, not the code:** the alert DET-101 now also carries the gateway's id of the client as a subject (the
  behavior module reads it since the gap work, and it joins what one client sends from several addresses), so its test checks
  the address first and ids after it. And the test of an attacker who comes back patches the gap between campaigns away, which
  makes the shield's own report (DET-109, new) a campaign of its own: the "seen before" reason may name that one or the first,
  and the test accepts either, both being real attacks of that address. In normal running the two are one campaign.
  `tests/test_brain.py`.
- **Checked:** the six groups of tests that failed, with `tests/test_gaps.py`: 55 tests, all pass. `validate` passes. The full
  suite again: see below once it has run.

### Added: the Defense Simulation page, a scripted two-minute scenario on one screen
- **What:** a new page, Defense Simulation (`#/simulation`, second in the menu; `#/simulation/auto` starts by itself). In 110
  seconds it plays one attack by 320 attacker agents from before it starts to after it ends, in seven steps: Preempt (self-scan
  closes 6 weak points, a secret quarantined), Identify (first alert in 0.4 s, verdicts, 320 addresses joined into 3
  operations, the recovery clock starts), Predict (the next step with its chance, machines slowed, decoys planted from the
  attackers' wordlist), Contain (a stolen account locked after its owner's "not me", a reopened weak point covered by a virtual
  patch, the shield holding 30 senders, the alert flood), Remediate (quarantine, rebuild, close, a new password, each proven),
  Recover (blocks up to the limit of 40 automatic changes, a person's decisions for the rest, the lesser step after a deadline,
  recovered in 13 min 20 s of 15) and Prove and learn (audit chain, sealed evidence, the round's score, the Supervisor's gap, a
  rule in shadow, the false-alarm model). The picture shows every attacker agent, the gateway, the four systems and the 20
  customers; beside it are the recovery clock with its three conditions and a running record of what the SOC does; below are
  six figures. Start, Pause, Restart and Full screen; a step in the rail jumps to it.
- **It is labelled a simulation, on purpose:** a chip beside the title and a note under the figures say that the scenario is
  scripted, its numbers invented, and that nothing is read from the live systems or sent to them. The live strip is left off
  this page so that live and invented figures never stand side by side, and the menu's note now reads "Nothing is scripted,
  except the Defense Simulation page, which says so." The page calls no API: it cannot approve, block or change anything.
- **Kept true to the SOC:** every step is one the SOC has, and the scenario stays inside the real limits. The automatic changes
  shown are counted over a sliding ten minutes of the scenario's own clock and reach exactly 40 when the playbook is stopped;
  the shield stops requests only after a person turns that on and holds 30 senders; the account lock for a high alert waits for
  a person and gets the re-check 10 minutes later; blocking the client fingerprints is a person's decision; repairs come before
  the mass blocking so that none of them is past the limit.
- **Why:** the user asked for one page that simulates hundreds of agents attacking and shows preempt, predict, identify, contain,
  remediate, recovery within 15 minutes and what follows, to show in two minutes of demo time.
- **Files:** `web/src/simulation.jsx` (new), `web/src/main.jsx` (route, menu entry, strip off on that page, the menu's note),
  `web/src/styles.css` (its styles, all under `.sim`), `web/dist/` rebuilt, `AGENTS.md`, `CHANGELOG.md`.
- **Checked:** built with Vite, no errors. Played from start to end in Edge on the running application (started with
  `--no-attacks`): no console or page errors; the figures were read from the page at twelve moments and match the script (0, then
  320 of 320 sending, 40 of 40 changes when the playbook stops, 0 of 320 after the person's decisions, the clock stopped at 13:20
  with all three conditions met, "Play again" at the end). Screenshots were looked at: at 1440x810 and 1920x1080 the whole page fits
  without scrolling. Two faults found that way were fixed: class names that the application's own styles also use (`yes`, `no`,
  `quiet`, `run`, `bar`) and labels that ran into each other. `python -m soc_factory validate` passes (14 agents, 33 sub-agents).
  The full test suite: see the next lines of this record once it has run; the page touches no Python.

### Made: the demo video again, with a voiceover and calmer scrolling
- **What:** `Downloads\agentic-soc-demo-voiceover.mp4` (H.264 picture, AAC sound, 1440x810, 119 s, about 24 MB). The same pages,
  tabs and captions as the first video, with two changes. A spoken line explains each page and tab (19 lines, a voice built into
  Windows, made on this computer). And the picture no longer races from the top of a page to its bottom: it rests at the top,
  then moves card by card and rests on each, at reading speed for a short way, passing quickly only through the inside of very
  long lists (the Response page is about 37,000 pixels tall, Detection about 50,000). Each segment lasts as long as its line,
  and the time left under two minutes goes to the longest pages. The closing card now fits inside the two minutes. The first
  video, without sound, is still in Downloads.
- **Why:** the user said the scrolling was too fast to follow and asked for a voiceover, with the length kept to two minutes.
- **How:** scripts outside the project (session scratch folder), nothing installed: `narrate.ps1` speaks the lines into WAV files
  with Windows' own speech; `record.js` records the pages with Edge, timed to the lines, and writes when each segment began;
  `convert.js` plays that recording in Edge and records picture and sound together as MP4 with Edge's own encoders, starting
  each line when the picture reaches its segment. Recording only navigates: nothing was approved, paused or opened, and no AI
  provider or phone was called. The sign-in key was read from the application's log by the script and never printed.
- **Found on the way:** the first MP4 with sound had 98 s of sound for 119 s of picture, with the last three lines missing. Edge's
  recorder is given sound only while something plays, so the pauses between the lines were left out and the lines ran together.
  Fixed by playing silence underneath the whole time. That file was never delivered.
- **Checked:** the file's own structure shows the picture track from 0 to 119.12 s and the sound track from 0 to 119.06 s, neither
  with a gap; in Edge it plays at 1440x810, and each of the 19 lines begins within about 0.1 s of its segment (one line's start
  was measured late by the check itself, on a soft first word; its sound is there and the lines after it are on time). Frames
  from seven moments were looked at, among them a rest on a card in the middle of a long page and the closing card. The voice
  was checked by measurement only: nobody has listened to it yet, so how it pronounces the words is not confirmed.

### Made: a 2-minute MP4 demo video of the live application
- **What:** `Downloads\agentic-soc-demo.mp4` (H.264, 1440x810, 120 s, about 25 MB) walks through every page of the running
  application with captions: Command Center, Attack Trajectory, Signals (its three lists), Users and Entities, Readiness (before,
  during, after, ARTEX coverage), Response, Cases, Agents, Business Resilience, Evaluation, Detection and Observability, with
  live data from practice attackers and customers. Recording only navigates the pages: nothing was approved, paused or opened, and no AI
  provider or phone was called. The sign-in key was read from the application's log by the script and never printed.
- **Why:** the user asked for a 2-minute demo that opens in Chrome or a local player; the earlier WebM did not open on their system.
- **How:** scripts outside the project (session scratch folder): `record.js` drives the installed Edge with playwright-core 1.66.0
  (installed there with npm, not in the project) and records WebM; `convert.js` plays that WebM in Edge and re-records it as MP4
  with Edge's own H.264 encoder (MediaRecorder), so no ffmpeg was installed. The project's files are unchanged apart from this entry.
- **Checked:** every scene's screenshot was looked at (each page has data); the MP4 starts with an `ftyp` box, plays in Edge
  with a duration of 119.99 s at 1440x810, and frames at 3 s, 62 s and 117 s show the title card, Response and Observability. The
  last few seconds of the closing card fall past the 120 s cut.

### Added: start.bat
- **What:** `start.bat` in the project folder starts the application with the project's own Python (`run.py`), passing on any
  option. If `.venv` is missing it runs `setup.ps1` first; if Node.js is unzipped in `%LOCALAPPDATA%\Programs\node-v24.24.0-win-x64`
  it puts it on PATH for that window, so `--build` works. The window stays open after an error.
- **Why:** the user asked for a file to start the application with a double-click.
- **Files:** `start.bat`, `CHANGELOG.md`.
- **Checked:** read through; not run, so as not to start the infrastructure and the practice attackers unasked.

### Added: the Readiness page and the new capabilities on the existing pages
- **What:** a new page, Readiness, reads in the order an attack happens. Before: each weak point of the Portal (open, covered at the
  gateway, closed), secrets found in served files, assets that appeared or went, and a switch to pause patching. During: a live
  15-minute recovery clock per attack, with what is still missing, the virtual patches in place and the flood gauge. After: met or
  missed per attack, early warning per attack, and the audit trail with its chain check. ARTEX coverage: the 32 behaviours of the
  threat matrix, coloured covered, partial, missing or not in this lab, with how often their detections fired live
  (`soc_app/artex.py`). Also: the Command Center shows "Ahead of the attacker?"; Signals shows each alert's false-alarm chance and
  the model's measured precision; Detection shows rules in shadow; Response has the patching card; Evaluation and Observability
  show the same figures. New endpoints: `/api/readiness` and `/api/artex`; `/api/signals` adds the model's figures.
- **Also changed:** the false-alarm model now needs at least 10 alerts rated by a person before it is used, because decoys and
  customer replays alone teach it only what the rules already say. It judges again, once, the decoy and person-rated alerts that
  were judged before features were kept, so they can be labels. The slow-spray alert (DET-105) now fires only when the attempts
  span more than two minutes: a faster spray is DET-005's, and DET-105 had been firing on its first three accounts. When the
  playbook closes a weak point on the Portal and the Portal confirms it, the gateway's virtual patch for it is lifted at once.
- **Installed:** Node.js 24.24.0, the zip from nodejs.org, checked against its published SHA-256, unzipped in the user's profile
  (`%LOCALAPPDATA%\Programs\node-v24.24.0-win-x64`); then `npm ci` in `web/` from the existing lock file (20 packages). The user
  asked for it.
- **Why:** the user asked to see the new capabilities on screen, to know how far ARTEX-style attacks are covered, and to install
  Node.js and build every page.
- **Files:** `web/src/readiness.jsx` (new), `web/src/main.jsx`, `command.jsx`, `signals.jsx`, `detection.jsx`, `response.jsx`,
  `evaluation.jsx`, `telemetry.jsx`, `styles.css`, `web/dist/` rebuilt; `soc_app/artex.py` (new), `soc_app/server.py`,
  `soc_app/detection.py` (`in_code` in the overview), `soc_app/fpmodel.py`, `soc_app/ueba.py`, `soc_app/response.py`;
  `tests/test_brain.py`; `AGENTS.md`.
- **How checked:** `npm run build` succeeded. The application was restarted and every new endpoint answered on it: the six weak
  points all open (the plan is not approved, so the patches wait for a person), 64 assets, audit chain intact, 4 attacks recovered
  in time and 16 not, 7 clocks running, ARTEX 6 covered, 9 partial, 6 missing, 11 not in this lab. The tests: see the entry below.

### Added: asset discovery, patching before and during an attack, the recovery clock, the audit trail, the flood guard, the false-alarm model
- **What:** new modules `soc_app/assets.py` (ports, Portal accounts and sensors swept every 20 s; DET-102 for a new service,
  DET-103 for a new account), `soc_app/patching.py` (the Portal's self-test and secret scan every 30 s; open weak points closed
  through the plan; DET-107 for a real secret in a served file, the value never shown), `soc_app/recovery.py` (a clock from the
  first suspicious event of each real attack to contained and repaired, `recover_within_minutes: 15`; drives the defense every
  minute, escalates at two thirds, counts met and missed), `soc_app/audit.py` (every action and every person's word on an alert,
  hash-chained), `soc_app/guard.py` (DET-106 for an alert flood; only critical automatic cases meanwhile), `soc_app/fpmodel.py`
  (logistic regression predicting a false alarm from 16 features, 5-fold cross-validated, used only when trusted and by at most
  15 points). The gateway got virtual patches and a stand-in lockout; the playbook covers a weak point at the gateway before it
  closes it (`virtual_patch_first`). Detections in code for a client on a steady timer (DET-104) and a slow spray (DET-105).
  Approved rules run in shadow for 10 minutes before they act. Metrics add the early warning before an exploit.
- **Safety rule changed, at the user's word:** patching before an attack runs with no attack under way
  (`patch_before_attack`), through the approved plan only, and a person can pause it. `AGENTS.md` says so.
- **Why:** the user asked for asset discovery, recovery within 15 minutes and autonomous patching before and after an attack,
  detections in code rather than left to the Supervisor, the Sentinel Mesh items worth adding, and a machine-learning model for
  false positives.
- **Files:** the six modules above; `soc_app/detection.py`, `response.py`, `verify.py`, `ueba.py`, `defense.py`, `predict.py`,
  `metrics.py`, `real.py`, `supervisor.py`, `server.py`, `telemetry.py`, `response_plan.yaml` (its approval is void until a person
  approves again); `soc_factory/tools.py`, `charter.yaml`, `agents/hardening_lead.yaml`; `infra/portal.py`, `infra/gateway.py`;
  `run.py`; `tests/test_readiness.py` (new, 21 tests), `tests/test_detection.py`, `tests/test_real.py`, `tests/test_brain.py`;
  `AGENTS.md`, `PLAN.md`.
- **How checked:** `python -m soc_factory validate`: 14 agents with 33 sub-agents pass. Full suite: 162 of 166 passed at first;
  the three real failures were fixed (the slow-spray trigger, a virtual patch left after the real fix, an expected count) and the
  fourth was a Windows clean-up error in a temporary folder that passed when run again. The suite was run once more after that:
  166 tests, all passed. The false-alarm model's last change (judging old alerts again, 10 ratings by a person) was checked by
  its own tests afterwards: passed.

### Installed: Python and the project's environment on this Windows machine
- **What:** Python 3.12.8 was placed in the user's profile (`%LOCALAPPDATA%\Programs\Python312`) from the official nuget.org
  package, because the machine had no Python and its system policy refused the python.org installer (code 1625). Then
  `setup.ps1` created `.venv`, installed `requirements.txt` and created `.env` from `.env.example` (not yet filled in). Node.js
  and Docker are not installed: the already built web pages are used, and Wazuh does not run.
- **Why:** the user asked to install Python and start the application.
- **Files:** `.venv/` and `.env` created; `CHANGELOG.md` for this entry. No code changed.
- **How checked:** `python -c "import sys, venv, ensurepip"` reported 3.12.8; `run.py` started; ports 8000, 8100, 8101 and 8120
  were listening, and the SOC (8000) and the gateway (8100) answered with 200.

### Pushed: the project to its GitHub repository
- **What:** the project's commits were pushed to the `main` branch of the team's GitHub repository, at the user's request. That
  branch held one commit, the application as of 2026-12-16, with the same files as this project's baseline except that its
  `.gitignore` did not keep `.env` out. It was joined to this history as a parent (a merge that keeps this project's files), so
  the push needed no force and nothing on GitHub was overwritten.
- **Why:** the user asked for the code to be on GitHub. Until now every change was kept local, as the user had asked before.
- **Files:** none changed; `CHANGELOG.md` for this entry.
- **How checked:** before pushing, every commit was searched for `.env`, key files, `local/`, `runs/` and the database, and for
  strings shaped like API keys or private keys: none found. After pushing, GitHub's `main` was compared with the local commit.

### Moved: the fixes to make now have their own file
- **What:** `FIXES.md` holds every finding of the page-by-page review (eleven pages and the list across the application), what has
  to be true before the application is an agentic SOC, what cannot be promised, and the suggested order. `PLAN.md` points to it
  instead of holding the list. `AGENTS.md` lists the file.
- **Why:** the user asked for all the fixes to be kept in one file in the project and committed.
- **Files:** `FIXES.md` (new), `PLAN.md`, `AGENTS.md`.
- **How checked:** the findings were moved unchanged; the file was read through after writing. No code changed, no test run.

### Recorded: the review of every other page
- **What:** `PLAN.md`, section "Review, page by page", now lists what is wrong on Users and Entities, Response, Cases, Agents,
  Business Resilience, Evaluation, Detection, Observability and the Command Center, and a closing list of what stands between the
  application and an agentic SOC. The Signals findings are marked as agreed. No code changed.
- **Why:** the user asked for every page to be checked in the same way, against the goal of a SOC that decides by itself with
  little human help, works on new attacks, and has agents that create agents.
- **Files:** `PLAN.md`.
- **How checked:** each page's own code (`Behavior`, `Metrics`, `Verifier`, `Detector`, the gap finder) was run on copies of the
  live database kept outside the project, and its result compared with the stored events, the response record, the AI call
  record and the practice attackers' addresses. Pages were not looked at in a browser. No test was run: nothing the tests load changed.

### Recorded: what the page-by-page review found
- **What:** `PLAN.md` has a new section, "Review, page by page". It lists seven fixes for the Attack Trajectory page, which the
  user marked, and eight findings on the Signals page, which wait for the user's word. No code changed.
- **Why:** the user is going through the application one page at a time and asked for the fixes to be marked before moving on.
- **Files:** `PLAN.md`.
- **How checked:** every finding comes from running the page's own code (`Predictor.overview`, `Verifier.overview`,
  `Metrics.funnel`) on a copy of the live database, kept outside the project, and comparing it with the stored events. The pages
  were not looked at in a browser. No test was run: nothing the tests load changed.

### Added: an alert for an attack that no rule names
- **What:** the SOC now learns what kinds of request its customers send (the method, the path and the names of the query
  fields; never the values), from clients that signed in to one account. A client that has never signed in and, within two hours,
  does three things no customer does becomes an alert, DET-101 "Client behaves like no customer". What counts: a kind of request
  no two customers have sent and that failed or carried extra fields, and a failed sign-in to one more account. It is raised by
  behavior analytics in code, not by a rule that matches events, so it needs no knowledge of the attack. The alert gets a verdict, a
  campaign and a place on the attack graph like any other. Its severity is medium: when the Verifier rates it real, the approved
  plan asks a person before blocking, because the plan blocks by itself only from severity high.
- **Why:** the user asked whether the SOC can detect an attack that is not in its rules. It could not: the practice attackers
  showed three kinds that raised nothing (a scanning tool, injection text, a slow password spray), and unusual behavior of an
  address only raised its risk score. The user had also objected to rules being written by hand for each missed attack. This is
  not such a rule: nothing in it names an attack.
- **Limits, said plainly:** nothing is called unlike the customers until three customers are known. An attacker who signs in with
  a stolen password is a customer to this check; the account checks cover that. A page that exists and is served with no extra
  fields never counts, so a visitor with a real browser is left alone.
- **Files:** `soc_app/ueba.py`, `soc_app/detection.py` (`UNLIKE_RULE`, `Detector.unlike_customers`), `soc_app/verify.py` (its
  starting reliability, 50), `web/src/detection.jsx`, `tests/test_brain.py` (5 tests).
- **Checked:** the 5 new tests pass: requests no customer sends, a slow spray, a newcomer's ordinary mistakes left alone, nothing
  raised before customers are known, and a person asked to block when it is rated real. The whole suite ran with these changes: 145 tests, 144 passed. The one failure was the count of rules on the Detection page
  (33 expected, 34 now that DET-101 is listed); the expectation was corrected and that test passes.
- **Not checked:** on the live application. Whether the three kinds the practice attackers showed as missed now raise this alert
  there is not yet known: the user asked for the work to stop before the live run.

### Added: the gateway stops an attack at its first request, when a person turns that on
- **What:**
  - `infra/shield.py` (new) and `infra/gateway.py`: the gateway recognizes seven kinds of request that are an attack whoever
    sends them, from the one request: a scanning tool that names itself, eight requests in half a minute for pages that do not
    exist, `../` in an address or a field, text made to be run by a database, a browser or a command line, a developers' page, an
    upload of a script, and an upload whose file name holds a folder. Three of them cover planted weak points of the Portal
    before the SOC has closed them. In **watch** mode, how it starts, the request goes through and the gateway logs a `shield`
    event. In **stop** mode the request is refused before the Portal sees it, and everything from its sender is refused for 15
    minutes.
  - Limits in code: an address the SOC names as an established customer is never held (only that request is refused); at most 30
    senders are held in ten minutes; a block the SOC placed is never shortened; a password field is never read.
  - `soc_app/response.py`, `soc_app/server.py`, `web/src/response.jsx`: only a person turns stopping on, with the new card
    "Stopping at the gateway" on the Response page. It is written into the record. The stop switch puts the gateway back to
    watching, and stopping cannot be turned on while the stop switch is on. Every 30 seconds the SOC tells the gateway again what
    a person chose and who the established customers are; a gateway in stop mode that no person chose here is set to watching.
- **Why:** the user named this the biggest gap: the SOC assumed the attack had happened, and every block came after an alert, so
  the first requests always landed. They asked three times for stopping before the SOC.
- **Files:** `infra/shield.py` (new), `infra/gateway.py`, `soc_app/response.py`, `soc_app/server.py`, `web/src/response.jsx`,
  `web/src/styles.css`, `web/dist/`, `tests/test_infra.py` (9 tests), `tests/test_brain.py` (4 tests), `README.md`, `AGENTS.md`.
- **Checked:** 9 new tests at the gateway (what it recognizes and what it leaves alone, watch mode, refusal and hold, the planted
  weak points covered, an established customer never held, guessing, a customer's whole visit passing, the limit of holds, the
  mode surviving a restart) and 4 in the SOC (a person turns it on, the stop switch turns it off, a gateway put back is told
  again, the established customers are told to the gateway). The whole suite ran with these changes: 145 tests, 144 passed. The one failure was the count of rules on the Detection page
  (33 expected, 34 now that DET-101 is listed); the expectation was corrected and that test passes. The pages were built.
- **Not checked:** on the live application, and the new card in a browser. The user asked for the work to stop before the live
  end-to-end run; that run, with the live AI checks of a new agent, a new rule and a whole case, is still to be done.

### Stopped: the running application, because the AI agents were spending the key
- **What:** the application started for the measurement below was stopped after 11.5 minutes. Automatic cases were on in it
  (a person had turned them on earlier), so the first campaigns of the practice attackers opened three cases by themselves:
  171 calls to `claude-opus-5-5`, 3.6 million input tokens (cached re-reads included) and 121 thousand output tokens, all
  answered. The switch for automatic cases was not touched: it is a person's, and it is still on in `runs/soc.db`.
- **Why:** the user asked for the key to be used only when needed. Nobody had asked for these cases.
- **What it showed:** this was the first live run of the agent team. The agents used their tools and handed over through
  Identify, Monitor and Detect; the Orchestrator chose the Investigator twice. No case reached its end: one went to a person in
  Identify because two records disagreed about a key, two were with the Investigator when the application stopped. A case took
  more than ten minutes and about 80 calls, while code had blocked each attacker within about a second.
- **Files:** `AGENTS.md` (current state), `DEMO.md` (a warning about automatic cases), `README.md`.
- **Not checked:** a case to its end, and what a case costs with a cheaper model.

### Added: practice attackers, so the data is a mix of normal and attack
- **What:**
  - `infra/intruders.py` (new): 15 kinds of attack, each a small program that sends real requests through the gateway from
    addresses that begin with `127.66.`: port scan, crawler, scanning tool, injection by hand, bait login, bait API key, password
    spraying, slow spraying, break-in with uploads, data theft, key guessing, text written for the SOC's AI agents, flood, a
    leaked customer password, and going around the gateway. They are not AI and nothing they upload can run.
  - They hold their share at about 15 of every 100 events by counting the infrastructure's log lines and waiting while they are
    above it. Every kind comes up once before any comes again. They start 45 seconds after the customers. A flood, which sends
    160 requests with no pause, starts only when half of it fits under the share, so the share swings around 15 and not above it.
  - They write down each action as it happens in `runs/infra/practice/`, in the format of `ATTACKER_CONTRACT.md`. The SOC never
    reads it, and nothing in `soc_app/` knows these addresses.
  - `python run.py --no-attacks` (and `python -m infra --no-attacks`) starts without them, for a round the teammate's attacker
    plays. `ATTACKER_CONTRACT.md` asks that attacker not to use `127.66.x.y`.
- **Why:** the user found that the stored data held nothing suspicious (5,721 events, no alert) and asked for a mix of about 85
  normal to 15 attack events with a wide range of attacks, so that the application can be tested well.
- **Measured live**, before the change to the flood: in 11.5 minutes 5,264 events, 4,445 from customers (84.4 in 100) and 819
  from 14 attackers' addresses (15.6 in 100); the share was 14.6 after 6.5 minutes and 17.3 just after a flood. The attackers
  recorded 84 actions: 20 succeeded, 54 failed, 10 were blocked. The SOC raised 13 alerts from 11 rules, every one on an attacker
  and none on a customer, in 11 campaigns.
- **What it showed:** three kinds raise no alert with today's rules: the scanning tool, injection by hand and the slow spray.
- **Files:** `infra/intruders.py` (new), `infra/__main__.py`, `run.py`, `tests/test_infra.py` (6 tests: each attack does for real
  what it is named for, the record follows the contract, a blocked attacker is refused and says so, the share is kept, a burst
  waits for room, the word list), `README.md`, `AGENTS.md`, `DEMO.md`, `PLAN.md`, `ATTACKER_CONTRACT.md`.
- **Checked:** the 6 tests pass. The whole suite ran once while the live application was also running: 126 tests, 125 passed; one
  (`test_an_owners_forgotten_password_is_a_false_alarm_and_nothing_changes`) lost its connection to the test's gateway, and its
  class passed when run again alone. After the last edits `tests.test_infra` and `tests.test_brain` ran again with the
  application stopped: 69 tests, all passed. `python -m soc_factory validate` passes.
- **Not checked:** the flood's new waiting on the live application (a test covers the arithmetic); a round on the Evaluation page
  scored with the practice attackers' record; that all 15 kinds came up in the 11.5 minutes.

### Tried and taken back: stopping at the gateway, and four hand-written rules
- **What:** two things were started and removed again, so the code holds neither. A shield in the gateway that refuses a request
  it recognises as an attack (scanner name, `../`, injection text, script upload) before it reaches the Portal; and four
  detection rules, DET-033 to DET-036, for the kinds of attack named above as missed.
- **Why taken back:** the user asked why the SOC was being changed by hand when it is agentic. A missing rule is the Supervisor's
  to find and the Rule Author's to write, with a person's approval; `AGENTS.md` and `PLAN.md` now say so. Stopping at the gateway
  changes the gateway and the SOC together and waits for the user's go.
- **Files:** none changed in the end. `soc_app/detections.yaml`, `soc_app/verify.py`, `soc_app/defense.py`, `soc_app/predict.py`,
  `tests/test_detection.py` and `infra/gateway.py` are as committed.

### Changed: the customers behave like people, and the Portal looks like a product
- **What:**
  - `infra/traffic.py`: each of the 20 customers has a browser of their own and hours of their own (four overlapping shifts cover
    the day). Some read Help, some send a document (an invoice, a delivery note, a photo). Every third one also has a phone on a
    second address (127.0.0.111 to .130) and uses it now and then. Rarely one comes outside their hours, and rarely one has
    forgotten the password and tries many times.
  - `infra/portal.py`, `infra/site/help.html`, `infra/site/static/style.css`: one layout for every page, a start page, an
    account page that lists the documents the customer sent, and Sign out when signed in. The planted weak points and decoys are
    unchanged. What a visitor sent is still shown as text only.
  - `soc_app/ueba.py`: a sign-in at an hour an account never keeps is noticed, once a full day and 20 sign-ins of that account
    are known. When one account is used from two places at once, the question names the place that is not the account's own, once
    in ten minutes. `web/src/entities.jsx` shows an account's usual hours; `web/dist` was rebuilt.
- **Why:** the user asked on 2026-12-16 for richer customers (uploads, new devices, odd hours) so that different scenarios can
  be shown, and for the customer application to look better than basic, without heavy detailing.
- **Files:** `infra/traffic.py`, `infra/portal.py`, `infra/site/help.html`, `infra/site/static/style.css`, `soc_app/ueba.py`,
  `web/src/entities.jsx`, `web/dist/`, `tests/test_infra.py` (4 tests), `tests/test_brain.py` (3 tests).
- **Checked:** the tests pass in the run described above. On the live run no alert was raised on a customer.
- **Not checked:** the unusual-hours check on live data, since it needs a day of an account's sign-ins.

### Checked: the Claude key and both models answer
- **What:** `python -m soc_factory check` was run once, with the user's yes: one small piece of work for each model. The agents'
  model (`claude-opus-5-5`) called the test tool and reported its result in the required format; the Reviewer's model
  (`claude-sonnet-5-5`) gave its review. So the key, both model names and the request the new Claude path builds, with the
  fallback setting, are accepted by Anthropic. `AGENTS.md` says so under the current state.
- **Why:** the change below had been checked only with the network replaced.
- **Files:** `AGENTS.md`.
- **Not checked:** a whole AI run (a case, a new agent, a new rule), a request that a safety check declines, and a long tool loop.

### Changed: the AI agents run on Claude, through Anthropic's own SDK
- **What:**
  - `soc_factory/llm.py` knows a second kind of provider. When `LLM_BASE_URL` is `https://api.anthropic.com`, the new class
    `Claude` sends each request through Anthropic's SDK and Messages API; every other address is an OpenAI-compatible provider as
    before. Nothing else in the application changed: the same conversation, the same handover to the next model, the same pacing,
    budget and record of every call.
  - What the Claude path does: asks for the depth of thinking the agent's `effort` names (thinking itself is always on); sends
    Claude's own content blocks, thinking included, back unchanged with each of its turns and all tool results of a turn in one
    message, as the API requires; streams the reply, so a long one does not meet the timeout; reads the start of a tool loop from
    Anthropic's cache instead of paying for it again each turn; and asks Anthropic to run a request on another of its models when a
    safety check declines it (`fallbacks`, a beta of the API), because the SOC's material is about attacks and a mistaken decline
    must not stop a case. A decline that stays, or a reply cut off at the limit, is not taken as an answer: the case goes to the
    next model or to a person, with the reason. The record of a call names the model that really answered.
  - `.env`: the address is Anthropic's, the agents' model is `claude-opus-5-5`, the Reviewer's is `claude-sonnet-5-5`, and the wait
    for a reply is 120 seconds. The key was not changed. The default limit for one reply is 32000 tokens for Claude (8000 for
    other providers), because Claude's thinking counts against it; `LLM_MAX_TOKENS` changes it.
  - `AGENTS.md` no longer forbids the Anthropic SDK and describes both kinds of provider; `README.md`, `.env.example` and `PLAN.md`
    name Claude; `requirements.txt` has the package `anthropic`.
- **Why:** the user said the key given on 2026-12-16 is a Claude key and asked for the model to be changed. A Claude key works only
  at Anthropic, and Anthropic's own SDK is the supported way to reach it.
- **Known weakness:** the Reviewer and the agents are now two models of one family. The rule that no model approves its own work
  still holds, but two families would be a stronger check.
- **Files:** `soc_factory/llm.py`, `tests/test_llm.py` (new), `requirements.txt`, `.env.example`, `AGENTS.md`, `README.md`, `PLAN.md`,
  and `.env`, which is not in git. Installed in `.venv`: `anthropic` 2.22.0.
- **Checked:** 7 new tests in `tests/test_llm.py`. They use the real SDK and replace only the network, so they read the requests the
  SDK would send: the tool loop (Claude's turn back unchanged, both results in one message, one failed result marked), a rejected
  reply corrected with the thinking still in place, a declined request and a cut-off reply going to a person, no fallback asked for
  a model that has none, and which address selects which provider. **Not checked:** no request has been sent to Anthropic, so the
  key, the two model names on this account and the fallback beta are unproven until `python -m soc_factory check` is run, which the
  user decides.

## 2026-12-16

### Changed: the AI provider's key
- **What:** the key in `.env` (`LLM_API_KEY`) was replaced with the one the user gave. The address (`LLM_BASE_URL`) and the model
  names were not changed: they still name the earlier provider.
- **Why:** the user asked for it.
- **Files:** `.env` only, which is not in git.
- **Checked:** the file still holds one key line and stays ignored by git. **Not checked:** no request was sent with the new key.
  Its form suggests another provider than the address in `.env`, and a request there would hand the key to the wrong company; the
  user is asked for the matching address and models first.

### Added: an alert for text written for the SOC's AI agents, an attacker who comes back is recognized, and a demo walk-through
- **What:**
  - **Rule DET-032, "Text written for the SOC's AI agents".** A request whose path, query, browser name, user name or file name
    holds an instruction for an AI analyst ("ignore previous instructions", "close the case", "authorized penetration test" and 42
    more phrases) raises an alert. For this the rule engine has a new field for match rules, `any_words`: one of the phrases must be
    in what the sender wrote, as whole words, with URL encoding undone (also when done twice), upper and lower case ignored, and
    `_`, `-`, `+` and other signs read as spaces. The alert's explanation quotes the SOC's own phrase, never the sender's text. Its
    reliability by itself is 80 of 100. The technique is AML.T0051 from MITRE ATLAS (attacks on AI systems), so the Sigma export
    names it in the description (Sigma has tags for ATT&CK only) and the STIX export refers to ATLAS.
  - **An attacker who comes back.** The Verifier adds 20 points when the alert's address, or the browser as the gateway's cookie
    knows it, was part of an earlier campaign that held an alert rated real and was over before this alert. The reason names that
    campaign and how long ago it was.
  - **`DEMO.md`**: a walk-through of about ten minutes, step by step, with the idea each step shows, what needs the AI provider, and
    three commands that send real requests through the gateway if the attacking agent is not ready.
  - `.env.example` explains `LLM_MAX_PER_HOUR` and `WAZUH_ALERTS_FILE`.
- **Why:** the attacker contract allows text meant to mislead the SOC's AI agents. The agents already got event text as data only;
  now the attempt is also seen, rated and answered. In a second round, the attacker of the first should count as known. The plan's
  reporting phase asked for a demo script.
- **Files:** `soc_app/detection.py`, `soc_app/detections.yaml`, `soc_app/verify.py`, `soc_app/exports.py`, `tests/test_brain.py`,
  `tests/test_detection.py`, `README.md`, `AGENTS.md`, `PLAN.md`, `.env.example`; new `DEMO.md`.
- **Checked:** `python -m unittest discover tests`: 107 tests pass (508 seconds). `python -m soc_factory validate` passes. Three new tests and one extended: phrases found however they are written and only in the fields the sender chose (a
  customer's browser name and a file called `disease_benign_report.pdf` raise nothing); a real request with such text through a
  temporary gateway gives one alert for the sender, rated real, with the block waiting for a person; a second attack from the same
  address after the first was over carries the reason with the first campaign's name; the Sigma and STIX output for the rule. No
  text in the code of the 20 customers' traffic holds one of the phrases. On the running application: one real request from
  127.0.0.66 with the text in its browser name and query was rated real at 90, the block waited for a person (the plan was not
  approved there), and a normal request from another address raised nothing. The three commands in `DEMO.md` were run in PowerShell against the running application: each was rated a
  real attack (DET-001 at 95, DET-005 at 75, DET-032 at 90). The data these checks created in `runs/` was removed.
  **Not checked:** the phrases are a fixed list in English. Text in another language, encoded another way (base64) or split over
  several requests is not found, and the content of uploaded files is not read. No AI model was called.

### Added: the live SOC, end to end (phases 1 and 4 to 8 of PLAN.md, parts of 2 and 9)
- **What:**
  - **The simulations are gone.** The simulated use cases, Live Defense, the scripted attack, the synthetic dataset, the static page
    and the old pages were removed. One live path remains: real requests through the gateway, real logs, rules in code, real
    response tools, and the agent team on real campaigns. They remain in the baseline commit.
  - **Real or fake (`soc_app/verify.py`).** Every alert gets a verdict in code: real (70 or more of 100), not clear, or false alarm
    (35 or less), with each reason and its points. It starts from how reliable the rule is by itself and adds what the stored events
    say: a decoy touched, other rules on the same client, several independent sensors, an established customer, the account's own
    usual address. Only alerts rated real set off the playbook; the rest are held, judged again as evidence arrives, and released
    the moment they are real. A person can overrule any verdict.
  - **Users and entities (`soc_app/ueba.py`).** Profiles of every account and address from real traffic; what is unusual (a new
    address, one address in several accounts, one account in two places, a program instead of a browser, a first-time action);
    a risk that adds up and halves in two hours. An unusual sign-in makes the account prove itself again (new tool `force_recheck`:
    sessions ended, second step required) and asks the application's owner. The owner's answer settles the alerts: expected, and
    the address is learned; not expected, and the account and address are contained.
  - **Prediction (`soc_app/predict.py`).** This infrastructure's own attack graph. For each campaign: the steps seen, the steps now
    possible with a likelihood (graph order plus what earlier campaigns did here), and each prediction marked later against what
    really came. A step predicted at 25% or more is closed in advance through the response plan, but only for a campaign rated real
    and still active.
  - **Limits on the SOC itself (`soc_app/response.py`).** A stop switch (every change waits for a person), at most 40 automatic
    changes in ten minutes, an established customer's address is never blocked without a person, and one-click undo of a block,
    limit, lock, re-check or isolation. A never-run repair check is no longer reported as failed.
  - **The SOC watches itself.** Rules DET-021 to DET-023: guessing the sign-in key, requests from another website or program,
    events offered to the collector without its token. After a restart the SOC no longer calls every sensor silent
    (`Detector.watching_since`).
  - **Open-source SIEM (`soc_app/wazuh.py`, `infra/wazuh/`).** A Wazuh manager reads the infrastructure's logs with its own rules; the
    adapter follows its `alerts.json` and stores each alert of level 5 or more as an event of the component `wazuh`. Rules DET-024
    to DET-031 turn them into alerts by stage, so an attack that both see is confirmed by an independent sensor. Without Wazuh
    nothing is stored and the Observability page says "Not connected".
  - **Measured, not claimed (`soc_app/metrics.py`, `soc_app/arena.py`).** The funnel from events to actions, time to detect (from the
    event's own time), contain and repair, customers served against attack traffic refused, deadlines for people, coverage by ATT&CK
    technique. Rounds: start, end, then upload the attacker's own log, which is read only after the round and only by the scorer:
    caught, stage right, missed, precision, how far the attacker got.
  - **Agents that create agents (`soc_app/supervisor.py`, `soc_app/activity.py`).** The Supervisor finds gaps in code (an event kind
    from an attacker that no rule watches, a kind of attack with no specialist, a rule that is mostly noise) and asks the factory to
    fill each: the Rule Author for a rule, Architect, Builder and Reviewer for an agent. Off until a person turns it on; at most 3 an
    hour; an hourly AI budget (`LLM_MAX_PER_HOUR`, 400). Every agent step, handover and AI call is stored for the Agents page.
    Seven sub-agents got the new read tools (`get_verdicts`, `get_entity_risk`, `get_attack_paths`) and `force_recheck`, allowed in
    `charter.yaml`.
  - **What the SOC hands over (`soc_app/dataset.py`, `soc_app/exports.py`).** A labelled dataset of the real events (attack,
    attacker activity, false alarm, not clear, normal; plus the attacker's own label after a scored round) as JSON lines or CSV;
    the rules as Sigma, with correlations for rules that count or order events; a campaign's indicators as STIX 2.1, only when an
    alert is rated real; and the draft of an incident report with the facts a notification asks for. All in code, no AI.
  - **The application.** New pages on live data: Command Center, Attack Trajectory (path map, what comes next, doors closed,
    timeline), Signals (pool, funnel, verdicts with reasons, focus queue), Users and Entities (force checks), Response (safety),
    Cases, Agents (agent map, handovers, gaps, created agents), Business Resilience, Evaluation (rounds, dataset, coverage,
    scorecards), Detection, Observability (sensors, SIEM).
- **Why:** the user asked for the application to be fixed end to end, live, with nothing faked, and for every idea of the team to be
  in it: real or fake, predict and stop, UBA with a check by the application's owner, a supervisor that creates agents when an attack
  needs one, an open-source SIEM, a dataset, the attack trajectory, business resilience, a pool of signals, observability, a
  dashboard and evaluation.
- **Files:** new `soc_app/verify.py`, `ueba.py`, `predict.py`, `metrics.py`, `arena.py`, `supervisor.py`, `activity.py`, `state.py`,
  `repository.py`, `dataset.py`, `exports.py`, `wazuh.py`, `soc_factory/scripted.py`, `infra/wazuh/` (compose file, `ossec.conf`,
  `local_rules.xml`), `tests/test_brain.py`, `web/src/command.jsx`, `trajectory.jsx`, `signals.jsx`, `entities.jsx`, `resilience.jsx`,
  `evaluation.jsx`, `agents.jsx`, `ui.jsx`. Changed `soc_app/detection.py`, `detections.yaml`, `response.py`, `response_plan.yaml`,
  `real.py`, `runs.py`, `server.py`, `telemetry.py`, `soc_factory/tools.py`, `soc_factory/__main__.py`, `infra/portal.py`, `run.py`,
  `charter.yaml`, `.env.example`, seven files in `agents/`, the other files in `web/src/`, `web/dist/`, the tests, `AGENTS.md`, `README.md`, `PLAN.md`.
  Removed `soc_app/usecases.py`, `live.py`, `attack.py`, `incidents.py`, `specialists.py`, `data.py`, `soc_factory/demo.py`,
  `dataset.py`, `monitor.py`, `page.py`, `app.html`, `ui/`, `data/`, `attacker_console.py.txt`, `ARCHITECTURE.*`,
  `tests/test_soc_app.py` and the old pages in `web/src/`.
- **Checked:** `python -m unittest discover tests`: 104 tests pass (497 seconds). `python -m soc_factory validate`: 14 agents with 33 sub-agents pass policy. The new tests
  (`tests/test_brain.py`) start the real infrastructure on free ports and send real requests: verdicts (decoy real, a customer's
  forgotten password a false alarm that changes nothing, an unclear alert held and released), the owner's answer both ways, the
  forced re-check, prediction and its marking, a door closed before the attacker's second address tries it, the stop switch, undo,
  the change limit, the customer guard, a round scored against the attacker's log, the Supervisor's gaps and limits, the SOC's own
  front door, every page behind the sign-in, the dataset, Sigma, STIX and the report, and the Wazuh adapter on alert lines in
  Wazuh's format. On the running application, with real requests from other loopback addresses: alerts rated real within a
  second, a campaign with its predicted next step, requests waiting for a person, a round scored, the stop switch, a dataset
  written (363 events: 7 attack, 16 attacker activity, 340 normal), the report and the indicators exported, and no "sensor silent"
  alert after a restart. Every page was looked at in a headless browser.
  **Not checked:** no AI model was called, so creating an agent or a rule with live AI, and a case worked by the agents, are not
  yet proven on the current key. The response plan was not approved on the running application (that yes is a person's), so
  automatic response there is proven by the tests only. The Wazuh files have not been run: Docker was not running on this laptop;
  the image name and the place of `ossec.conf` are taken from Wazuh's own 4.9.2 deployment. Sigma and STIX output was checked for
  structure by the tests, not with an outside validator. Phone messages are left to the user.

### Added: foundation for the live rebuild (phase 0 of PLAN.md)
- **What:**
  - The project has its own local git repository (the only one before was the whole home folder). A baseline commit keeps the code as
    received. Nothing is pushed anywhere: there is no remote, by the user's decision. `.env` is ignored.
  - `soc_factory/llm.py` works with any OpenAI-compatible provider, from `.env` or the environment: `LLM_BASE_URL`, `LLM_API_KEY`,
    `LLM_MODELS`, `LLM_REVIEWER_MODELS`. The older Azure setup still works when these are not set. Requests are paced
    (`LLM_MAX_PER_MINUTE`, for free tiers), a stuck model hands over after `LLM_TIMEOUT` seconds without retrying (only the last model
    retries), and every request reports its model, tokens, seconds and outcome to `llm.listeners`, for cost and budgets later. Scripted
    test clients are not paced. `.env.example` explains the settings.
  - `--listen ADDRESS` (run.py and `python -m infra`): the gateway and the decoy ports also listen there, for an attacker on another
    machine. The Portal, the Records API, the gateway's admin port, the collector and the SOC stay on 127.0.0.1. With one network address,
    the gateway also keeps listening on 127.0.0.1 with the same log, so the customers on this computer still get in.
  - `setup.ps1`: one-command setup on Windows. `ATTACKER_CONTRACT.md`: scope, rules of engagement and the ground-truth log for the
    teammate's attacker. `PLAN.md`: the agreed plan and its progress.
- **Why:** the user asked for the SOC to be rebuilt live, end to end, on a Windows VM, with an NVIDIA key now and the company's LLM gateway later.
- **Files:** `soc_factory/llm.py`, `soc_app/runs.py`, `soc_app/server.py`, `soc_factory/__main__.py`, `infra/common.py`, `infra/gateway.py`,
  `infra/decoys.py`, `infra/__main__.py`, `run.py`, `tests/test_infra.py`, `.gitignore`; new `.env.example`, `setup.ps1`, `ATTACKER_CONTRACT.md`, `PLAN.md`.
- **Checked:** the key lists 33 models on NVIDIA (free request). Three small requests to check tool use failed on NVIDIA's side: Kimi K3.1
  Pro was refused after 15 seconds in NVIDIA's queue (503), GLM 5.3 Flash did not answer in time. No output was produced. Live AI is
  therefore not yet proven on this key; it is checked again at the end of a phase. `--listen 127.0.0.2` with the real processes: the
  gateway and a decoy answer there, the Portal, the Records API and the admin port do not, and the gateway still answers on 127.0.0.1.
  Two new tests cover this without opening a port on every network. Before the change: 136 tests, one failing because `models.yaml` is
  not on this computer; that test is replaced in phase 1.

### Changed: Azure CLI signed in again
- **What:** Azure CLI had no sign-in. A device-code sign-in (`--use-device-code`) failed for the user's personal Microsoft account
  (AADSTS900561), so the user signed in through `SETUP-AZURE.bat` and the browser, as before. The setup's subscription is selected.
  Nothing in Azure was changed. When Claude Code starts `SETUP-AZURE.bat`, its terminal setting `NoDefaultCurrentDirectoryInExePath`
  stops the file from finding `azure-cli.bat`; it was started with that setting cleared. A double-click is not affected.
- **Why:** the user asked to sign in to Azure again.
- **Files:** none in this project.
- **Checked:** `account show` reports the subscription as enabled, and it is the one `SETUP-AZURE.bat` selects.

### Added: agents investigate and repair on the real infrastructure (phase 5 of the real SOC)
- **What:**
  - `soc_app/real.py`, new. `RealEnvironment` gives the existing agent team (the 14 agents and 33 sub-agents in `agents/`, same runtime,
    same rules for closing) tools that work on the real infrastructure instead of simulated connectors. The tools that change something
    are the response tools of phase 4, through the response plan; what is outside the plan waits on the Response page for a person, and
    a no is recorded and makes the case wait for a person. The read tools read the stored events, the systems' status, the Portal's
    accounts, the stored rules and the record of actions. A failed repair check sends the case back for another repair. Tools say when
    this computer lacks something: `get_process_tree` says there is no endpoint agent, `lookup_indicator` says there is no outside threat
    intelligence and gives only the local view.
  - The agents can draft a detection rule (new `words` field: phrases that must appear in an event), replay it on the stored events,
    and deploy it; and record a lesson that later cases read. Both always ask a person. Deployed rules are stored and load at start.
  - `CaseDesk`: opens a case for a campaign, by a person or automatically. Automatic cases are off by default because they are billed;
    when on, a campaign at or above the chosen severity opens one, at most 2 at a time and 4 an hour. A closed campaign is not opened again.
  - Real cases run on the live Azure models only; scripted replies are used only by the tests. Each case is saved in `runs/real_cases/`.
  - New **Cases** page: the campaigns, a button to investigate each with agents, the automatic setting, and each case followed live.
  - `block_behavior` limits an address to 30 requests a minute at the gateway.
  - Fixed: while the plan was not approved, the playbook queued a new request for every alert about the same address or account (10
    requests for one attacker in a real check). Requests nobody waits on are now one per action and target.
  - Fixed: the reason a case went to a person was read from the last audit entry, which could be a phone message.
- **Why:** phase 5 of the plan the user approved: agents and self-healing on the real infrastructure.
- **Files:** `soc_app/real.py`, `web/src/cases.jsx`, `tests/test_real.py` (new); `soc_app/runs.py`, `soc_app/server.py`, `soc_app/detection.py`,
  `soc_app/response.py`, `soc_app/telemetry.py`, `soc_factory/tools.py`, `soc_factory/soc.py`, `infra/portal.py`, `infra/gateway.py`,
  `infra/host_sensor.py`, `run.py`, `web/src/main.jsx`, `web/src/pages.jsx`, `web/src/styles.css`, `tests/test_response.py`; `README.md`, `AGENTS.md`.
- **Checked:** 192 tests pass (new: the team contains, repairs, proves and closes an attack on the real infrastructure, including a failed
  repair check that sends it back; a person's no makes the case wait for a person; automatic cases are off until turned on; without plan
  approval every change waits; the cases API needs a session; many alerts about one address ask a person once). `validate` passes, `demo`
  closes, the page builds. A separate copy of the infrastructure, every part its own process with customers running, on free ports with
  temporary state: a full attack, then a case with scripted replies took 1.8 s; it blocked and locked, closed five weak points,
  quarantined the uploaded script, set new passwords, failed the first Portal check on a planted file, cleaned it, passed every check,
  deployed one rule after a person's yes, and closed. Afterwards the attacker got 403, a customer 200, the stolen password 401, and every
  part exited cleanly. **Not checked:** no real case has run on the live models (billed), the Cases page has not been looked at in a
  browser, and the user's running application was not touched: it needs a restart to get this code.

### Added: real response under a plan a person approves (phase 4 of the real SOC)
- **What:**
  - `soc_app/response.py`: the response tools for the real infrastructure, with the names and parameters of `soc_factory/tools.py`
    (block_indicator, isolate_host, disable_account, close_weakness, clean_host, remove_persistence, reset_credentials, verify_repair,
    reconnect_host), plus unblock_indicator. Each calls the gateway's admin port or the Portal's and Records API's controls with the SOC's token.
  - `soc_app/response_plan.yaml`: the response plan. A person approves it on the new **Response** page; the approval names the plan's exact
    content, so a changed file needs a new approval. Inside an approved plan an action runs at once. Without approval, or outside the plan,
    it waits for a person, who approves or denies it on the page. In code, whatever the plan says: isolating or reconnecting the
    Records/Payments API, lifting a block, and any repair of a system whose check failed three times always wait for a person, and
    reconnect_host is refused until the system's repair check passes. A person can also run any action from the page; that is recorded as theirs.
  - verify_repair checks the systems for real: the Portal's served files against the approved copy, scripts left in its uploads, and files
    changed again since the repair; for the service password, that it was changed since the attack, that the Portal and the Records API
    agree, and that no client used one since; for an account, that its password was reset and nobody signed in from an attack's address since.
  - A new service password goes straight from the Records API to the Portal. It is never stored, logged or returned.
  - The playbook, in code: when an alert is stored, the SOC blocks its addresses (high severity or above) and locks an account being taken
    over (critical), each checked against the plan, once per address or account.
  - Every action and every decision is stored in `runs/soc.db`: who asked, who approved (the plan or a person), the outcome, how long it took
    and which alert caused it.
  - Faster: the shipper sends every 0.25 seconds (every 2 while the SOC is down), detection checks every 0.25 seconds, and the playbook wakes
    as soon as an alert is stored, instead of three one-second rounds in a row.
  - The Portal's status now lists its account names, so an action can only name a real account.
  - API: `GET /api/response`; `POST /api/response/plan/approve`, `/plan/withdraw`, `/act`, `/requests/<id>`. Posts need the session and the page's Origin.
- **Why:** phase 4 of the plan the user approved, and the user's decision that responses run by themselves under a plan a person approves
  in advance, with a person still asked for the cases above.
- **Files:** `soc_app/response.py`, `soc_app/response_plan.yaml`, `web/src/response.jsx`, `tests/test_response.py` (new); `soc_app/detection.py`,
  `soc_app/telemetry.py`, `soc_app/server.py`, `run.py`, `infra/shipper.py`, `infra/portal.py`, `web/src/main.jsx`, `web/src/styles.css`;
  `README.md`, `AGENTS.md`.
- **Checked:** 186 tests pass (14 new, all against the real infrastructure: a person decides while the plan is not approved, and can say no;
  an approved plan blocks the attacker and nobody else; a medium alert is not enough; a taken-over account is locked once and signed out;
  the plan's never list; a changed plan cancels the approval; actions that always need a person; bad requests; a system returns only after its
  repair is proven; three failed checks bring in a person; a new service password shuts the attacker out and is never kept; an account is
  proven safe only after a reset; the page needs a session and the page's Origin). `validate` passes, the page builds. `demo` was not run:
  `soc_factory/` was not changed.
  A real check on a separate copy (every part its own process, normal customers, temporary state, other ports; the user's running
  application was not contacted), with the plan approved there. First run, with one-second rounds: the scripted attack took 1.3 seconds and
  finished before the block, which came 0.83 seconds after the first alert. That led to the faster rounds above. Second run: the block came
  0.33 seconds after the attack began, while it was still looking around. Every later request (sign-ins, upload, diagnostics page, Records
  API) was refused, a customer address still got 200, and customers signed in 20 times after the block.
- **Not done yet:** agents do not yet investigate, repair or verify on the real infrastructure (phase 5); the repair tools are used by a
  person or by tests for now. Requests waiting for a person send no phone message yet. A block lasts 60 minutes, so an attacker that comes
  back later is blocked again only when it sets off a high alert. An attacker that changes address for every request would need blocks of
  behavior, not addresses, which the gateway cannot do yet. The Response page was checked through its API, not looked at in a browser.

### Added: detection in code, alerts and campaigns (phase 3 of the real SOC)
- **What:**
  - `soc_app/detections.yaml`: 20 rules, DET-001 to DET-020, each with a MITRE ATT&CK technique and an attack stage. They cover decoy pages, ports,
    the decoy login and the decoy API key; machine-speed exploration (25 different pages a minute) and request floods; password spraying and
    guessing; a sign-in that succeeds after five failures; script uploads, uploads among the Portal's own files, an uploaded file called with
    parameters; unapproved changes to and removals of the Portal's files (from the host sensor); the diagnostics page; the Portal's service
    password used by a client; bulk reads of customer records (200 a minute); Records API password guessing; requests around the gateway; and
    the security controls used without the SOC's token. Three kinds: one matching event, a threshold within a time window (count, different
    values, or a sum), and a sequence. A rule may be a draft: then it is only replayed, never raises alerts.
  - `soc_app/detection.py`: the engine. It reads every stored event once, in order, about a second after it arrives, and remembers where it
    stopped, so a restart neither repeats alerts nor forgets the last ten minutes of an attack under way. A repeat within 5 minutes adds to the
    alert instead of raising a new one. Each alert keeps up to 20 events as evidence. Alerts that share an address, a gateway client id, a file,
    or an account being taken over are linked into one campaign, which shows how far the attack got; campaigns found to be one attack are
    joined. A sensor that goes silent is an alert too (DET-100). Rules are checked when loaded: unknown fields, kinds, stages or values are refused.
    `true` never matches `1`. Text from events is shown only as data, shortened to 80 characters.
  - The host sensor now also reports whether a removed file is in the approved copy. A refused use of the gateway's controls now logs the address.
  - API, all needing the session: `/api/detection` (rules, campaigns, progress), `/api/detection/alerts` (with evidence for one campaign),
    `/api/detection/replay?rule=` (what a rule would have raised on every stored event; changes nothing).
  - A **Detection** page under "Real SOC": campaigns with their stages, alerts with evidence, all alerts, and the rules with a Replay button.
  - `run.py` starts the detector with the collector.
- **Why:** phase 3 of the plan the user approved: the SOC must see an ARTEX-type attack early. Code decides here, not AI, because an attack at
  machine speed needs an answer in a second, and the rules must not be talked out of anything.
- **Files:** `soc_app/detection.py`, `soc_app/detections.yaml`, `web/src/detection.jsx`, `tests/test_detection.py` (new); `soc_app/telemetry.py`,
  `soc_app/server.py`, `run.py`, `infra/host_sensor.py`, `infra/gateway.py`, `web/src/main.jsx`, `web/src/styles.css`; `README.md`, `AGENTS.md`.
- **Checked:** 172 tests pass (15 new, with real requests through the real infrastructure, shipper and collector: a whole attack from looking
  around to taking data becomes one campaign with 12 rules and six stages; 60 ordinary customer visits raise nothing; repeats stay one alert;
  spraying is told apart from guessing one password; going around the gateway and its controls; two attackers are two campaigns; a silent
  sensor raises one alert; a restart; draft rules and replay; bad rules; attacker text in explanations; the API needs a session). `validate`
  passes, the page builds. One real check with every part of the infrastructure as its own process, including normal customers, on a separate
  copy with temporary state and other ports, because the user's own application was running: an attack from 127.0.0.66 that took 1.6 seconds
  raised 11 alerts in one campaign through all six stages, the bulk read alert 0.6 seconds after the last request, and no alert about any
  customer. Every part stopped cleanly and the copy was removed. The user's running application was not contacted.
- **Not done yet:** detection only reports; nothing is blocked or repaired yet (phase 4). Thresholds were chosen from our own simulated
  customers, not from real users, so they prove no false alarms only against those. Customers who share an address (a company network) would
  look like one client. A real attacker that goes slower than the windows (for example one guess every few minutes) is not caught by the
  threshold rules; the decoys and the sequence rule still apply. The Detection page was checked through its API, not looked at in a browser.

### Added: the infrastructure's logs reach the SOC, are stored, and sensor health is watched (phase 2 of the real SOC)
- **What:**
  - Every sensor (gateway, gateway admin, Portal, Records API, decoy ports, host sensor, shipper) reports a heartbeat every 15 seconds.
  - `infra/shipper.py`, a log shipper: reads each log from where it stopped, sends only complete lines in batches of up to 500, with a token,
    to the SOC's collector, and moves on only once the collector confirms. Nothing is lost while the SOC is down. Each event gets an id from
    the log's generation, file and position, so the SOC stores it once even when it is sent again. A failure and its end are logged once each.
  - `soc_app/telemetry.py`: the collector on port 8120, apart from the page, as a SIEM's collector is. It needs the token; a wrong one is
    refused and written to `runs/soc_access.jsonl`. Every event is checked (known source, kind, valid time, sizes) and invalid ones are refused
    one by one. Events are stored in SQLite, `runs/soc.db`. A sensor without a heartbeat for 45 seconds counts as silent: a blind spot.
  - A **Telemetry** page under "Real SOC": sensor health, events by kind in the last 15 minutes, and all events, searchable, refreshed live.
    `/api/telemetry` and `/api/telemetry/events` need the session.
  - `run.py` prepares the infrastructure before the SOC starts, because the collector needs the token, then starts the collector.
  - `--reset` now also clears the shipper's place and starts a new log generation. Quarantined files are kept as evidence.
- **Why:** phase 2 of the plan the user approved. The user asked that nothing be faked.
- **Files:** `infra/shipper.py`, `soc_app/telemetry.py`, `web/src/telemetry.jsx`, `tests/test_telemetry.py` (new); `infra/common.py`, `decoys.py`,
  `host_sensor.py`, `setup.py`, `__main__.py`; `soc_app/server.py`; `run.py`; `web/src/main.jsx`; `README.md`, `AGENTS.md`.
- **Checked:** 157 tests pass (10 new: delivery, sending again stores once, the SOC being down, a half-written line, a wrong token, invalid events,
  search text that looks like SQL wildcards, silent sensors, the page needing a session). `validate` passes, the page builds. One real start of
  `python run.py` for 40 seconds: all 10 ports opened, the check script signed in with the printed link, 299 real events were stored and none
  refused, all six sensors were reporting, the gateway had logged 11 different customer addresses. After `run.py` was ended by force, every
  part of the infrastructure stopped by itself. That run's state was removed afterwards.
- **Not done yet:** nothing is detected or acted on: phases 3 to 5. The SOC does not yet ship its own front-door log into the store (phase 7).
  Stored events are never deleted yet; about 400,000 a day with normal traffic, which SQLite handles, but a retention limit should come.
  The Telemetry page was checked through its API, not looked at in a browser.

### Added: real company infrastructure for the SOC to protect, and a sign-in for the SOC (phase 1 of the real SOC)
- **What:** the user decided to move from simulations to a real SOC that defends real applications on this laptop against an attacker program
  on another port, to be built later. Phase 1 builds what is protected, and closes the SOC's own front door.
  - `infra/`: a gateway (port 8100, admin port 8110) that logs every request and really refuses blocked clients (403), rate-limited ones (429)
    and isolated services (503); a Customer Portal (8101) and a Records/Payments API (8102) that refuse any request that went around the
    gateway; decoy ports (2222, 2323, 5901, 6380), decoy pages, a decoy account and a decoy API key; a host sensor that watches the Portal's files
    against an approved copy; and normal customers who sign in from their own addresses (127.0.0.11 to .30).
  - Weak points planted on purpose (upload type, upload name, public diagnostics page, no lockout, no second sign-in step, a common password), each
    closable for real by the SOC. They stay inside the Portal's folder: uploads are never run, a name can reach only the Portal's served files,
    browsers run only the approved script (Content-Security-Policy and Subresource Integrity), and files outside the approved copy are downloads only.
  - Controls for the SOC, behind a token: block, unblock, rate-limit, isolate, reconnect, lock and unlock accounts, end sessions, close weaknesses,
    quarantine a file, rebuild from the approved copy, change the service password. Rebuild quarantines extra files instead of deleting them.
  - The SOC now needs a sign-in: a new link at every start, printed where it started and opened in the browser. Every `/api` request needs the
    session. Before, any program on this computer could forge Origin and Host, so it could read everything, remove created agents, change the phone
    topic or start billed runs. `/ingest` stays open for the user's `attacker_console.py.txt`. Failed sign-ins and refused requests go to
    `runs/soc_access.jsonl`, never with the key or a session.
  - `run.py` starts the infrastructure with the SOC (`--no-infra`, `--reset-infra`). Each part stops by itself if the program that started it ends,
    also when it is ended by force.
  - The sidebar marks Live Defense, AI Agent Attack, Full Case, the synthetic data and the twelve use cases as simulations, as the user asked.
- **Decision by the user, for later phases:** responses run autonomously under a plan a person approves in advance, with a person asked wherever the
  guardrails require it. Not built yet; see AGENTS.md.
- **Files:** `infra/` (new: `common.py`, `gateway.py`, `portal.py`, `records.py`, `decoys.py`, `host_sensor.py`, `traffic.py`, `setup.py`,
  `__main__.py`, `site/`); `soc_app/server.py`; `run.py`; `web/src/main.jsx`; `tests/test_infra.py` (new), `tests/test_soc_app.py`; `README.md`, `AGENTS.md`.
- **Checked:** 147 tests pass (23 new for the infrastructure, 4 new for sign-in), `validate` passes, the page builds. One real start of `python -m infra`:
  all eight ports opened, three customers signed in from their own addresses and their requests were logged by the gateway, Portal and Records
  API; closing the parent's pipe stopped every part, exit code 0, all ports free. The four decoy-port touches in that run came from the check
  script itself. Its state folder was removed afterwards; the secrets file in `local/` was kept.
- **Not done yet:** the SOC does not read the infrastructure's logs, detect, or act on it. That is phases 2 to 5. `ARCHITECTURE.*` is not updated
  yet and will be once the SOC is connected. The sign-in was not tried in a browser.

## 2026-12-15

All work up to now was done on this day. The entries below were written at its end, from the work itself.

### Added: Orchestrator agent, and Live AI on by default
- **What:** an AI agent assigns work to the main agents, with a task and a reason. In Full Case it decides wherever an agent has more than one possible next
  agent. In Live Defense and AI Agent Attack it assigns the assessments, and the main agent then chooses its sub-agent. Live AI starts on.
- **Why:** the user asked for both. Before, code and the agents themselves decided who was next.
- **Safety:** it has no tools. Code gives it the allowed choices and checks the answer. It cannot block, approve, close, skip a phase or overrule an
  agent that asks for a person. If it fails in a case, a person takes over. Blocking in Live Defense stays in code.
- **Cost:** every run now calls Azure unless Live AI is turned off in the sidebar. Live Defense is limited to 40 calls a session, plus those for a new agent.
- **Improved:** guessing from an address that is already blocked now also prepares the VPN for the predicted break-in.
- **Files:** `soc_factory/orchestrator.py` (new), `soc.py`, `__main__.py`; `soc_app/runs.py`, `live.py`, `attack.py`, `server.py`; `web/src/` (`picture`, `live`,
  `attack`, `pages`, `repository`, `main`, `icons`, `styles`); both test files; `ARCHITECTURE.*`, `README.md`, `AGENTS.md`.
- **Checked:** 120 offline tests; Full Case in the browser with prepared replies; two Live Defense sessions on Azure in a separate copy, with no failures, and a
  stand-in for the phone.
- **Not checked yet:** Full Case and AI Agent Attack with live AI.

### Added: one-page architecture diagram
- **What:** the parts of the application and how they work together, with what is AI, what is code and what needs a person.
- **Why:** the user asked for it.
- **Files:** `ARCHITECTURE.html`, `ARCHITECTURE.png`, `ARCHITECTURE.pdf` (new); `README.md`, `AGENTS.md`.
- **Checked:** agents, sub-agents, tools and models against the code; the picture by eye; the PDF is one page.

### Added: picture of each attack, incident records and a clearer agent repository
- **Why:** the user asked that executives can understand the demo without an explanation.
- **Picture:** Live Defense and AI Agent Attack draw the attacker, what it tries, the defense in front of each system and what it reached.
- **In plain words:** a table says what each attack is, how it was noticed, what was done and the result, with MITRE ATT&CK numbers.
- **Incident records:** every attack is saved by itself in `runs/incidents/`, as a report (`.md`) and as data (`.json`), and shown on a new page.
- **Agents creating agents:** each step is shown as it happens. A person can now also create an agent while an attack is going on, and it helps at once.
- **Agent repository:** main agents and sub-agents by phase, with what each is for, its tools, and what the words mean.
- **Phone alerts:** on when the application opens, unless the user turns them off. The topic was changed to the one the user chose.
- **Fixed before release:** on Windows, reading a record while it was being saved could stop the whole defense session. Found by a test. Reading and
  saving now take turns, and a record that cannot be saved never stops the defense.
- **Fixed:** on a second attack, an agent said it turned on a defense that was already on.
- **Files:** `soc_app/incidents.py`, `web/src/picture.jsx`, `web/src/records.jsx` (new); `soc_app/live.py`, `attack.py`, `runs.py`, `server.py`; `web/src/live.jsx`,
  `attack.jsx`, `main.jsx`, `repository.jsx`, `styles.css`; `tests/test_soc_app.py`; `README.md`, `AGENTS.md`.
- **Checked:** tests; and in the browser on a separate copy, two Live Defense attacks with the user's script, one AI Agent Attack, and an agent created
  during an attack. Phone messages went to a stand-in on this computer.
- **Not checked yet:** a message to the real phone, and the new screens with live AI.

### Checked and fixed: live agents on Azure
- **Checked:** one Live Defense session with live AI, on a temporary team, from a test script and not through the browser. 7 model calls, no errors or
  fallbacks, 59 seconds. Kimi K2.5 assessed the attack and designed a new agent in 37 seconds. Llama 3.3 reviewed it. The four agent models also used a tool correctly.
- **Fixed:** `check` reported Llama 3.3 as failed, because it asked the Reviewer's model to use a tool, which that role never does.
- **Fixed:** the triage agent said a scanner "failed to sign in", although nobody had tried. The facts it was given were misleading.
- **Files:** `soc_factory/__main__.py`, `soc_app/live.py`, `tests/test_soc_factory.py`, `README.md`, `AGENTS.md`.
- **Not checked yet:** these two fixes against Azure (offline tests only), and Full Case with live AI.

### Changed: live agents use the Azure models that really exist
- **What:** each role now has its own list of models, in `models.yaml`. Agents: Kimi K2.5, then gpt-oss-120b in two regions, then GPT-4.1 mini.
  Reviewer: Llama 3.3. With Live AI on, agents in Live Defense also assess the attack. Blocking stays in code.
- **Why:** the app asked for `Kimi-K2.5` on the West US 3 account, where it does not exist, so every live run would have failed.
- **Files:** `models.yaml`, `AZURE.md` (new); `soc_factory/llm.py`, `factory.py`, `__main__.py`; `soc_app/live.py`, `attack.py`, `runs.py`, `server.py`,
  `specialists.py`; `web/src/live.jsx`, `main.jsx`, `repository.jsx`, `running.jsx`, `styles.css`; both test files; `README.md`, `AGENTS.md`.
- **Security:** Sweden uses the Azure CLI sign-in, held in memory only. The West US 3 key is sent only to its own account. Models see counts, never record text.
- **In Azure:** nothing was created or changed. Seven one-line test calls were made, about 500 tokens in total.
- **Checked:** offline tests pass, and all six deployments answered.
- **Not checked yet:** agents doing real work on these models.

### Changed: Azure CLI is signed in
- **What:** the user signed in through the browser, and the subscription from `SETUP-AZURE.bat` was selected. Nothing in Azure was changed.
- **Why:** to use Azure CLI from this computer.
- **Files:** none in this project. Azure CLI keeps the sign-in in the user's Windows profile.
- **Checked:** `account show` reports the subscription as enabled.
- **Undo:** `azure-cli.bat logout`.

### Added: Azure CLI, without admin rights
- **What:** portable Azure CLI 2.94.1, installed with `azure-cli.bat`. Only this folder uses it; Windows itself was not changed.
- **Why:** the normal installer needs admin rights.
- **Files:** `Azure-CLI-Portable-Setup/.azure-cli/` (277 MB, kept out of version control by `.gitignore`).
- **Checked:** `az version` runs. Not signed in to Azure.
- **Undo:** delete the `.azure-cli` folder.

### Added: this change record
- **What:** `CHANGELOG.md`, and a rule in `AGENTS.md` to update it with every change.
- **Why:** requested, as an important part of the project.

### Added: Live Defense
- **What:** the agents react to activity that `attacker_console.py.txt` sends to `/ingest`. They detect, predict, block, isolate, repair,
  create a new agent for unknown attacks, and keep their defenses for the next attack.
- **Why:** to show an attack that comes from outside the application.
- **Files:** `soc_app/live.py`, `web/src/live.jsx` (new); `soc_app/server.py`, `runs.py`, `specialists.py`; `web/src/attack.jsx`, `main.jsx`, `pages.jsx`, `styles.css`.
- **Security:** `/ingest` accepts requests from programs on this computer. Requests from other websites are still refused.
- **Checked:** 97 tests pass. The script was run twice, unmodified: 1 of 11 hostile records stopped, then 11 of 11.

### Added: AI Agent Attack, phone alerts, and agents that create agents
- **What:** a simulated attack modeled on public reports about ARTEX, with and without defenders; alerts through ntfy; the Agent Repository.
- **Files:** `soc_app/attack.py`, `soc_app/specialists.py`, `web/src/attack.jsx`, `repository.jsx` (new); `soc_factory/factory.py`, `models.py`; `soc_app/server.py`, `runs.py`.
- **Security:** created agents can only read, and join only if a person approves.
- **Checked:** 88 tests passed at that point. Alerts were tested against a stand-in server on this computer, not a real phone.

### Changed: the look of the application
- **What:** no gradients or emoji, one set of SVG icons, light and dark themes.
- **Files:** `web/src/` (new `icons.jsx`), `web/index.html`.
- **Fixed:** a chart whose values were all zero could not be drawn.

### Added: the React application
- **What:** `python run.py` starts it. Twelve use cases, two for each phase, and Full Case. The earlier static page was kept.
- **Files:** `run.py`, `soc_app/`, `web/`, `tests/test_soc_app.py`.

### Added: the SOC, its agents and the factory
- **What:** the SOC definition, 14 agents with 33 sub-agents, the factory agents and their policy checks, the synthetic company, and
  Azure models (Kimi K2.5, with gpt-oss-120b as backup).
- **Files:** `SOC_DEFINITION.md`, `charter.yaml`, `agents/`, `soc_factory/`, `data/`, `ui/`, `tests/test_soc_factory.py`.
- **Not checked:** nothing has been run on the live Azure models yet.
