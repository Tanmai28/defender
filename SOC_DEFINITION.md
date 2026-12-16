# The agentic, resilient SOC

An **agentic, resilient SOC** is a Security Operations Center where AI agents know what matters,
watch it all the time, detect and stop attacks, repair the damage until a check proves it, and
manage every case to its end. People approve every action that changes a system.

- **Agentic**: each phase has its own agents. Each agent leads sub-agents that use the security
  tools, then decides where the case goes next. Factory agents create the team.
- **Resilient**: some attacks get through. The SOC keeps the business running, restores what was
  harmed, and comes back harder to attack in the same way.

## The lifecycle

**Identify -> Monitor -> Detect -> Protect -> Self-heal -> Manage -> Identify**

| Phase | Receives | Delivers | Agents |
|---|---|---|---|
| Identify | Alert, asset list, earlier lessons | Systems, accounts and weak points involved | Asset Analyst, Exposure Analyst |
| Monitor | All log events, all the time | Alerts, unusual signals, known blind spots | Sensor Manager, Signal Monitor |
| Detect | Signals, normal behavior, intelligence | Verdict, cause and spread, with evidence | Triage Analyst, Investigator, Threat Hunter |
| Protect | Confirmed scope | Attack contained, everything else shielded | Containment Lead, Hardening Lead |
| Self-heal | What was harmed | Repairs proven by a check, a tested detection | Recovery Lead, Repair Verifier, Detection Engineer |
| Manage | The whole case | Closed case, report, lessons for Identify | SOC Reporter, SOC Manager |

**Monitoring is continuous.** It is a phase of each case, and it also runs underneath all the
others. Code checks every event against every rule, so it keeps up at no AI cost. Agents look
deeper once an alert is raised.

**Two ways back make it a cycle:**

- **Self-heal to Detect**: a failed repair check is a new finding, so the case goes round again.
- **Manage to Identify**: lessons that a person approved are read at the start of the next case.

## Gaps found in the earlier flow, and how each was fixed

| Gap | Why it mattered | Fix |
|---|---|---|
| No continuous monitoring | Alerts were typed in by hand. Nothing watched the logs. | Monitor phase, and `monitor.py` checks every event |
| No Manage phase | Nobody owned reporting, figures or lessons. | Manage phase with two agents |
| No Identify agents | Cases began without knowing what was at stake. | Two agents start every case |
| Blind spots were invisible | A dead sensor looked like good news. | Sensor Manager reports what cannot be seen |
| Protect only contained | Systems not yet hit stayed open to the same attack. | Hardening Lead closes the path for everyone else |
| Nothing was repaired or checked | "Self-heal" was only advice in a report. | Recovery Lead repairs, a different agent verifies |
| No way back after a failed repair | The cycle could not repeat. | Failed checks return to Detect, at most three rounds |
| New rules were never tested | A rule could be noisy or miss the attack. | Rules are replayed on past events before they go live |
| Phases could be skipped | Order was only a suggestion in a prompt. | The policy gate and runtime enforce the order in code |
| Each agent did everything alone | Broad tools, shallow work. | 33 sub-agents, each with one job and few tools |

## Rules that hold it together

- **No skipped phases.** A confirmed attack must pass through Protect and Self-heal. Only a benign
  case may go from Detect straight to Manage.
- **No marking your own work.** The agent that repairs cannot declare a system healed. The agent
  that judges an alert cannot act on it.
- **Healed means proven.** A case cannot close while a check is failing or a system is cut off.
- **People approve changes**, including repairs, reconnections, new rules and lessons.
- **Evidence for every finding.** It cannot be changed after it is recorded.
- **Stuck means a person.** The same applies to errors, denied actions and repairs that keep failing.

# What a SOC is

A **Security Operations Center (SOC)** is the people, processes and technology an organization
uses to continuously monitor its systems, detect and investigate cyber threats, respond to
incidents, and improve its defenses from what it learns.

A SOC is a function, not a room or a product. A SIEM is a tool the SOC uses. A NOC (Network
Operations Center) keeps systems *available*; a SOC keeps them *secure*.

## What it works with

- **SIEM**: collects and searches logs
- **EDR/XDR**: endpoint activity and host isolation
- **SOAR**: automates response steps
- **Threat intelligence**: known-bad indicators and adversary behavior
- **Asset and identity inventory**: what a host or user is, and how much it matters
- **MITRE ATT&CK**: shared vocabulary for adversary techniques

## How it is measured

- **MTTD** and **MTTR**: mean time to detect, and to respond
- **False positive rate**: share of alerts that were noise
- **First-time repair rate**: share of repairs that pass their first check
- **Sensor coverage**: share of systems that can be seen
- **ATT&CK coverage**: techniques with a working detection

[charter.yaml](charter.yaml) states the phases, capabilities and limits in a form the factory
reads. Changing the charter changes the SOC the factory builds.
