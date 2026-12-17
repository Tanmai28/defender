# Change record

Every change to this project, newest first. Each entry says what changed, why, which files, and how it was
checked. Entries are never rewritten: a correction gets its own entry. No keys, topic names or account details.

## 2026-12-17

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
