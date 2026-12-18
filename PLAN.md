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
| 2 | Pool of signals: Wazuh (Docker) + adapter, `source` on every event, observability, the SOC's own logs, hash-chained events, retention | part. Done: the Wazuh adapter, its rules and configuration (the manager has not been run yet), observability with the silent-sensor alert, the SOC's own front door as a source. Since 2026-12-17: asset discovery with incremental updates (`soc_app/assets.py`), and a hash-chained trail of every action and person's word (`soc_app/audit.py`). Also since 2026-12-17: the events themselves are sealed in a hash chain with a 30-day retention (`soc_app/seals.py`), connectors to outside tools, and an alert for a source that stopped sending. Not built: a `source` field |
| 3 | Against an agentic attacker: fingerprints, virtual patching, long-window risk, noise-flood and prompt-injection detection | part. Done: risk that builds and fades over hours, the gateway's client id beside the address, an attacker who comes back is recognized, text written for the SOC's AI agents is an alert (DET-032), stopping at the gateway at the first request (`infra/shield.py`, which covers three planted weak points before the SOC closes them), an alert for a client that behaves like no customer (DET-101). Since 2026-12-17: virtual patches at the gateway before the real fix, noise-flood detection (DET-106, `soc_app/guard.py`), machine-paced clients (DET-104) and slow password sprays (DET-105) |
| 4 | Real or fake: Verifier with reasons, risk-based focus queue, UEBA on real traffic, owner and user force-checks (answered in the SOC; phone delivery by the user) | done. Since 2026-12-17 also a false-alarm model (`soc_app/fpmodel.py`), used only once its measured precision is high enough |
| 5 | Prediction: live attack graph, next-stage predictor with measured hit rate, pre-hardening, decoys created during an attack, approved self-scan | part. Done: the graph, the predictor and its accuracy, hardening in advance; since 2026-12-17 the self-scan and patching before the attack (`soc_app/patching.py`), and an early-warning figure (how long before an exploit step the SOC warned). Also decoys created during an attack (`plant_decoy`) |
| 6 | Agents creating agents: Supervisor, gap detection, authoring agent (agent + rule + virtual patch), replay, probation, scorecards, retirement; a live factory build of the team | part. Done: the Supervisor, gaps, authoring of agents and rules, replay, scorecards, retirement, all tested with scripted model replies. Since 2026-12-17: virtual patches, new rules in shadow first, reviewed rules kept over a restart, and what a created agent was worth. Not done: a created agent or rule on a live model |
| 7 | Governance: kill switch, change limits, undo, roles and two-person approval, business impact before acting, deadlines, LLM budget | part. Since 2026-12-17: recovery within 15 minutes, measured per campaign (`soc_app/recovery.py`), and new rules proven in shadow first. Since 2026-12-18: autonomous mode (the plan in force without a person) with guardrails in code for the agents: only targets the case's evidence names, inside the plan, at most 30 changes per case; and a person's unblock that the same old alert cannot undo. Not built: roles and two-person approval |
| 8 | Arena: rounds, ground-truth upload, scorer, metrics, round 1 vs round 2 | done. Not yet run against the teammate's attacker |
| 9 | Reporting: incident report, STIX indicators, Sigma rules, README, architecture, demo script | done. The report draft, STIX, Sigma, the labelled dataset, `DEMO.md` (the walk-through), and since 2026-12-18 a README written for someone new: install, run, protect a real application, guardrails, troubleshooting |
| 10 | A real application and a real attacker: OWASP Juice Shop behind the gateway, a pentester on another machine, practice data off by default, counts for the chosen application only, the SOC's own security scans | done on 2026-12-18. The pentester was blocked at the gateway automatically. SAST (Bandit, Semgrep, Trivy) and DAST (`security/dast.py`, 133 checks) pass |

## UI pages

Command Center, Attack Trajectory (path map, timeline, replay), Agents (agent map, handovers, lineage of created agents,
authoring, ATT&CK mapping), Signals (pool, funnel, verdicts, focus queue), Users & Entities, Business Resilience, Cases,
Response, Detection, Observability, Evaluation.

## Review, page by page

The fixes the page-by-page review found, and what makes the application an agentic SOC, are kept in `FIXES.md`.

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
- Practice data is off by default (the user, 2026-12-18): the SOC shows only what really arrives until a person turns practice data
  on. "Start from scratch" moves all data to an archive.
- Autonomous mode (the user, 2026-12-18): no person approves the response plan or each action; the SOC responds and patches by itself.
  The safety limits in code stay, and the AI agents get guardrails against acting on anything a model made up.
- The pentester attacks only port 3000 (the user, 2026-12-18): Juice Shop moved to 3001 and the SOC's gateway took 3000.
