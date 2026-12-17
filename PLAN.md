# Build plan: the Agentic SOC, live end to end

Agreed with the user on 2026-12-16. Everything shown must be live: computed from the SOC's own database, traceable to the
events behind it. What is simulated on purpose (the 20 customers, the practice attackers, the planted weak points) is labelled so. Code decides
blocking, scoring and safety; AI agents investigate, explain, choose the next agent, and write new agents, rules and patches.
The defender never reads the attacker's own log; only the scorer does, after a round.

The story: the teammate's agentic attacker attacks the real Portal (port 8100). The SOC sees it through Wazuh and its own
sensors, decides what is real, predicts the next step and hardens it first, contains and repairs under a plan a person
approved, and creates new agents, rules and patches for what got through. Round 2 fails where round 1 got in, and the
scoreboard proves it.

## Phases

| # | Phase | Status |
|---|---|---|
| 0 | Foundation: local git, any LLM provider (`.env`), pacing and token metering, `--listen`, `setup.ps1`, `ATTACKER_CONTRACT.md` | done |
| 1 | Remove the simulations; one live path; every agent step stored for the Agents page; new UI shell | done |
| 2 | Pool of signals: Wazuh (Docker) + adapter, `source` on every event, observability, the SOC's own logs, hash-chained events, retention | part. Done: the Wazuh adapter, its rules and configuration (the manager has not been run yet), observability with the silent-sensor alert, the SOC's own front door as a source. Not built: a `source` field, hash-chained events, retention |
| 3 | Against an agentic attacker: fingerprints, virtual patching, long-window risk, noise-flood and prompt-injection detection | part. Done: risk that builds and fades over hours, the gateway's client id beside the address, an attacker who comes back is recognized, text written for the SOC's AI agents is an alert (DET-032), stopping at the gateway at the first request (`infra/shield.py`, which covers three planted weak points before the SOC closes them), an alert for a client that behaves like no customer (DET-101). Not built: noise-flood detection |
| 4 | Real or fake: Verifier with reasons, risk-based focus queue, UEBA on real traffic, owner and user force-checks (answered in the SOC; phone delivery by the user) | done |
| 5 | Prediction: live attack graph, next-stage predictor with measured hit rate, pre-hardening, decoys created during an attack, approved self-scan | part. Done: the graph, the predictor and its accuracy, hardening in advance. Not built: decoys created during an attack, the self-scan |
| 6 | Agents creating agents: Supervisor, gap detection, authoring agent (agent + rule + virtual patch), replay, probation, scorecards, retirement; a live factory build of the team | part. Done: the Supervisor, gaps, authoring of agents and rules, replay, scorecards, retirement, all tested with scripted model replies. Not done: a run on a live model, virtual patches, probation |
| 7 | Governance: kill switch, change limits, undo, roles and two-person approval, business impact before acting, deadlines, LLM budget | part. Not built: roles and two-person approval |
| 8 | Arena: rounds, ground-truth upload, scorer, metrics, round 1 vs round 2 | done. Not yet run against the teammate's attacker |
| 9 | Reporting: incident report, STIX indicators, Sigma rules, README, architecture, demo script | part. Done: the report draft, STIX, Sigma, the labelled dataset, README with the architecture. Not written: the demo script |

## UI pages

Command Center, Attack Trajectory (path map, timeline, replay), Agents (agent map, handovers, lineage of created agents,
authoring, ATT&CK mapping), Signals (pool, funnel, verdicts, focus queue), Users & Entities, Business Resilience, Cases,
Response, Detection, Observability, Evaluation.

## Review, page by page

The user goes through the application one page at a time (since 2026-12-17). Each page is checked by running its own code on a
copy of the live database and comparing the result with the stored events. A fix is listed here when it is found and made when
the user says so. "Marked" means the user agreed that it is to be made.

### Attack Trajectory: marked 2026-12-17, not made yet

1. An alert whose rule is not in the attack graph (DET-100, DET-101, DET-032, the SIEM's rules, a rule the agents wrote) is put on
   the first step of its stage: a behavior alert shows as "Scan for open ports". Show it as what it is, and never predict or close
   a door from it.
2. Three rules sit on a step that says more than they show: DET-004 (a flood) on "Crawl the Portal", DET-008 (a bait key) and
   DET-018 (key guessing) on "Call the Records API with the service password". The last two made the SOC change the Records
   service password twice for nothing.
3. Warning time is measured to the moment the alert was stored. Measure it to the attacker's request, and count a prediction as
   right only when it was made before that request. The one hit on record was made 1.6 seconds after the request.
4. "Stopped at a closed door" counts every sender's events: the 226 "sign-ins stopped at the second step" were customers' normal
   sign-ins. Count only what the campaign's own sender ran into, and name it for what the event is.
5. A sender blocked at the gateway still shows as active with next steps, and "Doors closed" does not show the block.
6. Only the newest 12 campaigns are on the page: "Campaigns followed" is wrong, and a link to an older campaign opens another.
7. Two of the three "Routes to the customers' records" end at a planted file. Name each route's goal.

### Signals: found 2026-12-17, waiting for the user's word

1. An alert rated "not clear" is judged again for 30 minutes only, and the owner's question ends after 30 minutes with no answer.
   After that nothing happens: no response, nobody asked. 14 of 33 alerts were left so, 8 of them real attacks. The page still says
   "the owner is asked; the response waits".
2. "Focus on these" holds every alert ever rated real or not clear, by risk: 17 alerts whose sender was blocked hours ago stand
   above the one that waits for a person's yes. Nothing says what the SOC did about an alert.
3. No alert has been rated a false alarm, because no customer has raised an alert: there is nothing to show under "False alarms".
4. A "Sensor went silent" alert stays open after the sensor is back.
5. Figures that do not agree: the top row counts all time and the funnel the last hour, under the same names; "Signals" in the
   funnel includes refused gateway requests that the two cards below leave out; "Rule matches" counts times an alert was raised or
   grew, not events; "of the step before" is shown between counts that do not follow from each other; "Automatic actions"
   includes opening a case.
6. Only the last overrule of an alert is kept, and none is in the record of actions. Rating an alert a false alarm after the SOC
   blocked its sender leaves the block, while the question says the SOC will not respond.
7. For DET-101 the Verifier adds points for the behavior score that the same finding raised: the alert's cause counts twice.
8. The funnel reads the whole events table on every refresh, holding the store's lock: 250 ms at 20,000 events, and growing.

## Decisions

- Windows VM tomorrow; the user provides the company LLM gateway later. Until then Claude with the user's Anthropic key (since 2026-12-17; NVIDIA's API before), used only when needed.
- Phone notifications go to the team lead's phone; the user wires that part. The SOC raises the requests and accepts answers.
- Nothing is pushed to any git remote. Local commits only.
- The data is a mix (the user, 2026-12-17): about 85 of every 100 events from the customers and 15 from practice attackers
  (`infra/intruders.py`), so that the application can be tested without the teammate's attacker. `--no-attacks` for a round
  the teammate plays.
- A detection rule the SOC is missing is not written by hand. The user asked on 2026-12-17 why the SOC was being changed when
  it is agentic: finding the gap is the Supervisor's work and writing the rule is the Rule Author's, with a person's approval.
- The simulations are deleted from the app; they remain in the baseline commit.
