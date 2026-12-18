# Fixes to make

Everything the page-by-page review of 2026-12-17 found, page by page, and what has to be true before the application is an
agentic SOC. Each finding comes from running the page's own code on a copy of the live database and comparing the result with
the stored events. "Marked" means the user agreed that the fix is to be made; "waiting for the user's word" means it is found
but not yet agreed. When a fix is made, say so here with the date, and record it in `CHANGELOG.md`.

## Where this stands (2026-12-17)

The user asked for everything pending to be built, so all 57 findings were gone through: 44 made, 10 partly, 3 open because
they need a live AI run. Each finding below starts with its state; the text after it is the finding as it was written then.

## Found and fixed on 2026-12-18, while preparing the live demo

Found on the running application with Juice Shop and a real pentester, each fixed the same day and recorded in `CHANGELOG.md`:

1. **Fixed.** The home page that Juice Shop sends for any unknown path counted as a real page: "doors" that were not doors. Pages are
   recounted, and a home-page answer is never a door (`register.home_answer`).
2. **Fixed.** Requests the gateway copied into the application's log were counted twice. Counts leave out the copies.
3. **Fixed.** The SOC's own self-test, run from this computer, was joined to the pentester's operation (DET-110) and set off the
   shield's rule (DET-109), and the plan blocked this computer. This computer is never part of an operation, and blocking it always
   needs a person.
4. **Fixed.** "Under attack" showed while the user only had Juice Shop open in a browser. Each request is now judged on its own: a
   browser's ordinary page visit from any address is not an attack request.
5. **Fixed.** Each time a person unblocked the pentester, the playbook blocked it again within a minute from the same old alert. A
   person's unblock now stands until new activity.
6. **Fixed.** The first version of the 30 s go-ahead could deadlock the response (one lock taken twice). Checked outside the lock.
7. **Fixed.** Security: every answer named the exact Python version; pages sent no `Referrer-Policy`; `az` and `npm` could be taken
   from the current folder (`SECURITY_REVIEW.md`).
8. **Made, on the user's word.** "A person approves every response" kept the SOC waiting during a live attack nobody watched. Autonomous
   mode: the plan is in force without a person, inside the code's limits, with guardrails for the AI agents. This answers the first
   point of "Across the application" below for the code's own reflexes; the agents' part still needs a live AI run.

## The goal

A SOC that decides by itself with little human help, works on attacks it has no rule for, has agents that represent it, and
agents that create agents. Everything real: no simulated results.

The user goes through the application one page at a time (since 2026-12-17). Each page is checked by running its own code on a
copy of the live database and comparing the result with the stored events. A fix is listed here when it is found and made when
the user says so. "Marked" means the user agreed that it is to be made.

### Attack Trajectory: 7 of 7 made 2026-12-17

1. **Made 2026-12-17.** An alert whose rule is not in the attack graph (DET-100, DET-101, DET-032, the SIEM's rules, a rule the agents wrote) is put on
   the first step of its stage: a behavior alert shows as "Scan for open ports". Show it as what it is, and never predict or close
   a door from it.
2. **Made 2026-12-17.** Three rules sit on a step that says more than they show: DET-004 (a flood) on "Crawl the Portal", DET-008 (a bait key) and
   DET-018 (key guessing) on "Call the Records API with the service password". The last two made the SOC change the Records
   service password twice for nothing.
3. **Made 2026-12-17.** Warning time is measured to the moment the alert was stored. Measure it to the attacker's request, and count a prediction as
   right only when it was made before that request. The one hit on record was made 1.6 seconds after the request.
4. **Made 2026-12-17.** "Stopped at a closed door" counts every sender's events: the 226 "sign-ins stopped at the second step" were customers' normal
   sign-ins. Count only what the campaign's own sender ran into, and name it for what the event is.
5. **Made 2026-12-17.** A sender blocked at the gateway still shows as active with next steps, and "Doors closed" does not show the block.
6. **Made 2026-12-17.** Only the newest 12 campaigns are on the page: "Campaigns followed" is wrong, and a link to an older campaign opens another.
7. **Made 2026-12-17.** Two of the three "Routes to the customers' records" end at a planted file. Name each route's goal.

### Signals: 8 of 8 made 2026-12-17

1. **Made 2026-12-17. Judged for six hours; after that the alert says nobody could tell and leaves the queue.** An alert rated "not clear" is judged again for 30 minutes only, and the owner's question ends after 30 minutes with no answer.
   After that nothing happens: no response, nobody asked. 14 of 33 alerts were left so, 8 of them real attacks. The page still says
   "the owner is asked; the response waits".
2. **Made 2026-12-17.** "Focus on these" holds every alert ever rated real or not clear, by risk: 17 alerts whose sender was blocked hours ago stand
   above the one that waits for a person's yes. Nothing says what the SOC did about an alert.
3. **Made 2026-12-17. Nothing to fix: the page says why it is empty.** No alert has been rated a false alarm, because no customer has raised an alert: there is nothing to show under "False alarms".
4. **Made 2026-12-17.** A "Sensor went silent" alert stays open after the sensor is back.
5. **Made 2026-12-17.** Figures that do not agree: the top row counts all time and the funnel the last hour, under the same names; "Signals" in the
   funnel includes refused gateway requests that the two cards below leave out; "Rule matches" counts times an alert was raised or
   grew, not events; "of the step before" is shown between counts that do not follow from each other; "Automatic actions"
   includes opening a case.
6. **Made 2026-12-17. Lifting the block is put before a person, never done by itself.** Only the last overrule of an alert is kept, and none is in the record of actions. Rating an alert a false alarm after the SOC
   blocked its sender leaves the block, while the question says the SOC will not respond.
7. **Made 2026-12-17.** For DET-101 the Verifier adds points for the behavior score that the same finding raised: the alert's cause counts twice.
8. **Made 2026-12-17.** The funnel reads the whole events table on every refresh, holding the store's lock: 250 ms at 20,000 events, and growing.

### Users and Entities: 6 of 8 made 2026-12-17

1. **Made 2026-12-17. The password alone no longer opens the account (second step); DET-108 for a stranger that misbehaved first.** An account taken over with a real password is not stopped. 127.66.208.33 signed in to customer19 and read records. All that
   followed: one "new address" anomaly, a forced re-check and a question to the owner that expired. No alert, no campaign, no block.
   When nobody answers, the SOC must decide by itself: investigate, and contain if the evidence holds.
2. **Partly made 2026-12-17. A client that behaved like an attacker is never learned; a quiet one with the right password still is, once it passes the second step.** The profile learns from the attacker: 127.66.208.33 is now one of customer19's usual addresses. Two more sign-ins and it would
   count as the account's own place. A sign-in should join the profile only once it is cleared.
3. **Made 2026-12-17. The bar no longer follows busy customers out of reach.** The flood threshold drifts upward: four times the typical customer's busiest minute, which grew from 36 to 47 requests. The
   threshold is now 188 a minute; the practice flood sends about 160. The third flood raised nothing here; the next will not either.
4. **Made 2026-12-17.** Owners are asked what they cannot know: 9 of the 13 force checks asked whether a bare attacker address "is expected, such as a
   test or a partner". 12 of the 13 expired unanswered. Asking a person should be the exception, kept for an account's own owner,
   with a decision the SOC takes by itself when nobody answers.
5. **Made 2026-12-17. Lifted when the owner passes the second step; a lock nobody decides ends after a day. A password reset waits on.** A forced re-check is never lifted unless the owner answers "expected": customer03 and customer15 have carried the extra step
   for hours, set off by their own phones. Requests that follow a "not expected" answer (lock customer03, reset its password) have
   waited seven hours with no end.
6. **Made 2026-12-17. For accounts: small findings add up. An address's risk still starts no question; its findings are alerts of their own.** The risk score decides nothing. The page says a force check runs "from a risk of 35"; it runs when one single finding is worth
   35 points. Many small findings that add up to 80 never set anything off, and an address's risk never does.
7. **Made 2026-12-17. By DET-101, DET-104, DET-105, DET-108 and DET-109.** Attackers that no rule names stay invisible: four attacker addresses (a scanning tool the gateway's shield recognized, a slow
   password spray, injection text, the stolen password) have a risk of 0 or close to it and the kind "unknown". The shield's
   findings, failed sign-ins and records reads add nothing to an address's risk.
8. **Partly made 2026-12-17. Browsers are followed across addresses. Hosts and the service account are not entities.** Only accounts and addresses are entities. A browser fingerprint, a device, the Records service account and the hosts are not,
   so an attacker who changes address starts with a clean record each time, and other channels' entities have nowhere to go.

### Response: 4 of 6 made 2026-12-17

1. **Partly made 2026-12-17. Agents may take unclear alerts when a person turns that on (Cases page). Never seen live: it needs the AI key.** Every response is a fixed playbook in code, run within a second of the alert. No agent decides anything here; the agents' cases
   start after the playbook has finished. For an agentic SOC the playbook should be the reflex for what is certain, and an agent
   should decide, within the approved plan, what the reflex leaves: alerts that are not clear, medium alerts, kinds nothing names.
2. **Made 2026-12-17.** A real attack of medium severity waits for a person. The plan blocks by itself only from high severity, and the playbook never
   uses the action the plan allows from medium (limiting the sender's speed): used 0 times. REQ-00005, a block for a client rated a
   real attack, has waited since 01:24.
3. **Made 2026-12-17.** Requests for a person never expire, escalate or fall back to a default. REQ-00003 (a new password for customer03) has waited
   since 19:14 yesterday. REQ-00002 (lock customer03) was approved at 02:12, seven hours after the check that raised it, and locked
   a real customer whose own phone had set that check off.
4. **Made 2026-12-17. Not yet seen passing live.** Repair checks never ran on the live application: none in the record, although the SOC closed weak points four times and changed
   the service password twice. Self-healing ends without proof that the repair holds. The cause is not found yet.
5. **Partly made 2026-12-17. Operations over several addresses (DET-110) and browsers are linked; the block itself is still by address.** Containment is by address only. No alert carries a browser fingerprint (0 of 33) and accounts are locked only from critical,
   so an attacker who changes address is a new attacker every time.
6. **Made 2026-12-17. Stop mode not seen live.** The gateway's shield is a sensor nobody listens to: 9 findings of a scanning tool and 2 of the diagnostics page were logged in
   watch mode, and nothing followed: no alert, no risk, no block, no prediction. Stop mode was on for 37 minutes and met only a
   flood, which it does not recognize, so it has not been seen working live.

### Cases: 3 of 6 made 2026-12-17

1. **Open. Needs a live AI run.** No case has reached its end. Of five live cases, CMP-0001 went to a person in its second phase. Its Exposure Analyst found
   that the alert says "decoy key" while the attack graph says "service password" (Attack Trajectory fix 2) and stopped rightly.
   The other four were in Detect when the application was stopped.
2. **Made 2026-12-17.** Those four still show "Agents working" and will forever: the desk keeps running cases in memory only, so after a restart the
   case is gone, the Follow link disappears, and automatic cases never pick the campaign up again (they open only "open" ones).
3. **Open. Needs a live AI run.** The agents never acted: 0 actions, 0 repairs, 0 repair checks, 0 lessons in the record. 593 tool calls, all read-only; 411 of
   them were search_logs. They re-investigated campaigns the code had contained minutes before.
4. **Partly made 2026-12-17. The brief, the cap on tasks and calls, and a model for lookups are built; the speed must be measured live.** Too slow and too costly to decide anything: 60 to 85 calls per case before Triage, 7 seconds a call, 7 to 10 minutes, 0.9 to
   2.2 million prompt tokens per case. Four agents and about 50 calls pass before anyone judges the alert. Without skipping a phase,
   the case needs a ready brief (alerts, verdicts, evidence, risk, prediction, what code already did) so that Identify and Monitor
   take seconds, a cheaper model for lookups, and a cap on calls per phase.
5. **Made 2026-12-17. A person turns it on.** Cases exist only for campaigns of high severity: an alert that is not clear, a medium campaign, a sensor that went silent or a
   kind nothing names never gets an agent, which is exactly where judgment is needed.
6. **Made 2026-12-17.** Six calls asked for a process tree the infrastructure cannot give. A tool that can only say "not available" should not be
   offered.

### Agents (the team, the Supervisor and the factory): 3 of 6 made 2026-12-17

1. **Made 2026-12-17. A reviewed rule now survives a restart. DET-S01 itself was lost and must be written again.** Works live: the Supervisor found that no rule watches the gateway shield's findings, the Rule Author wrote DET-S01 "Repeated
   gateway shield hits from one address", the replay on 14,544 stored events gave 5 alerts, all on attackers and none on anyone
   else, and the Reviewer (another model) approved it. It has waited for a person's yes since 01:45. Two AI calls in all.
2. **Made 2026-12-17.** The Supervisor cannot see a new attack. A gap is an event kind that no rule looks at and that an address already in a campaign
   caused. An attack made of ordinary events (requests, failed sign-ins: the scanning tool, injection text, the slow spray) can
   never be a gap, because requests count as routine and failed sign-ins are ignored, and a sender no rule caught is not an
   attacker to it. The SOC can grow only around attacks it already half sees.
3. **Made 2026-12-17.** The replay judges a rule against "attackers", meaning addresses already in a campaign. A rule for an attack nothing caught
   yet can only look noisy.
4. **Partly made 2026-12-17. A rule can use the answer's status and a true-or-false field. Not a sequence of steps or a path.** What the Rule Author can write is narrow: one event kind, fixed by the gap, counted per field (match or threshold). It cannot
   use a value, a path pattern, a status or a sequence of steps, so it cannot describe most new attacks.
5. **Open. Needs a live AI run.** The factory has never created an agent live: no created agent exists. A created agent gets read-only tools from one capability
   and is reached only as a helper of one existing agent, so it can advise, never decide or act. Its gaps ("no specialist for X")
   come from attack types the code already defends, so a new agent adds advice to an attack that is already handled.
6. **Partly made 2026-12-17. Each created agent is measured against the cases since it joined and removal is advised; a person removes it.** Nothing ties the team to outcomes: a created agent is never measured against the cases it took part in, and nothing retires or
   improves an agent that does not help.

### Business Resilience: 5 of 5 made 2026-12-17

1. **Made 2026-12-17.** It measures the customers, not what the attackers got. 567 of the attackers' 583 requests were served; 16 were refused. The SOC
   contains 0.04 seconds after an alert, but by then the attacker has done what it came for. The page should show what attacks
   achieved (records read, sign-ins that worked, files uploaded, secrets seen) and what was stopped before it happened. Today the
   record read by the attacker with the stolen password appears nowhere.
2. **Made 2026-12-17.** A request the gateway's shield refused would count as the service being unavailable to the sender: only "blocked", "rate
   limited" and "virtual patch" count as refused.
3. **Made 2026-12-17.** Attackers no rule caught count as customers (4 addresses here), so the customers' figures include them.
4. **Made 2026-12-17. Follows from the repair checks (Response 4).** Repair time is never measured: no campaign has a passed repair check (Response 4).
5. **Made 2026-12-17.** Deadlines pass with no consequence: REQ-00003 is 6.7 hours past its 15-minute deadline; nothing escalates and nothing decides.

### Evaluation: 3 of 3 made 2026-12-17

1. **Made 2026-12-17.** First round scored live: 3,211 of 3,311 practice actions caught (97.0%). Nobody knows the SOC's catch rate. One round was run (54 seconds, no attacker log uploaded, nothing scored). The practice
   attackers write their own record in the contract's format, so every practice run could be scored after it ends, by the scorer
   alone as the rules require, giving a measured share of attacks caught per kind. Without it no figure shows whether the SOC
   catches attacks it has no rule for.
2. **Made 2026-12-17.** Coverage counts rules per technique, not attacks caught. Techniques the attackers used and no rule caught (the slow spray, the
   scanning tool, injection text) do not show as missed.
3. **Made 2026-12-17.** The funnel of the day has the same faults as the Signals funnel (Signals 5 and 8).

### Detection: 1 of 3 made 2026-12-17

1. **Made 2026-12-17.** A rule the Rule Author wrote waits only inside the running process: DET-S01's question to a person is held in memory, a
   restart loses the rule and its review, and the Detection page shows no draft or rule waiting for approval.
2. **Partly made 2026-12-17. The page says which rules need Wazuh. The manager has still never run.** 8 of the 34 rules (DET-024 to DET-031) read the Wazuh manager, which has never run, so they can never fire.
3. **Partly made 2026-12-17. Behavior alerts follow the customers' baseline; the thresholds in the rules file are still fixed.** Every threshold is fixed by hand. None follows the customers' baseline, so an attacker who stays under a number is never seen;
   the slow spray did exactly that.

### Observability: 2 of 3 made 2026-12-17

1. **Made 2026-12-17.** The SOC's own polling is stored as data: 3,755 status calls from the SOC to the gateway's controls are events, about 17 of
   every 100 in the last hour. They are counted in every figure and in the practice attackers' share, which pushes the attack
   share below its target.
2. **Partly made 2026-12-17. Connectors exist (Settings); none is connected.** Only this one application's own logs arrive. The second, independent source (Wazuh) has never run, and there is no channel for
   endpoints, identity, email or cloud logs.
3. **Made 2026-12-17.** A sensor counts as healthy while it sends heartbeats, even if it stops sending events. No source has a volume baseline, and the
   collector keeps no figures per source.

### Command Center: 2 of 2 made 2026-12-17

1. **Made 2026-12-17.** It summarizes the other pages and inherits their faults: next steps from the attack graph (Attack Trajectory 1 to 3), open
   campaigns whose sender is blocked (Attack Trajectory 5), old requests under "Waiting for you" (Response 3).
2. **Made 2026-12-17.** Its summary counts the whole events table every few seconds while holding the store's lock, like the funnel (Signals 8).

### Across the application: what stands between it and an agentic SOC

These come from the pages above; each page's list has the detail.

1. Decisions: code decides everything that is certain within a second, and the rest is handed to people who do not answer (12
   of 13 owner questions expired, 14 alerts left unclear, requests waiting for hours). An agent must take those decisions,
   inside the approved plan and the code's limits, with a default when nobody answers. People are left only what the safety
   rules reserve for them.
2. New attacks: what can catch an attack no rule names is DET-101 and the shield, and both are partly cut off (DET-101 needs
   three strange things from one address; the shield's findings go nowhere). The Supervisor, the Rule Author and the replay all
   work only around attacks already caught. A hunting agent must look at what nothing flagged, and the Rule Author must be able
   to describe it.
3. Agents that act: in the live record the agents read 593 times and changed nothing. Cases must start from a ready brief, finish
   in a minute or two, decide containment and repair, and write lessons that the next case reads.
4. Agents that create agents: never run live. A created agent can only advise. It should be measured on the cases it joins, and
   improved or retired by that.
5. Proof: no repair check ran, no case ended, no round was scored. Each of these must happen live and be shown.

## When these are fixed: will it be an agentic SOC?

Yes, at the level it can be shown working, on two conditions:

1. It is proven live, not only in tests with scripted replies: a case to its end, an agent created, a rule made active by a
   person's yes, repair checks passing, practice runs scored. This calls the AI provider and needs the user's yes first.
2. Agents decide fast enough to matter: a case in a minute or two, not ten, or the code's reflex will always act first.

What cannot be promised: catching every new attack (no SOC can; what can be shown is a measured catch rate on attacks no rule
names, starting with the three kinds missed today), working with no people at all (the safety rules keep some decisions for
people on purpose), and data from many channels (a separate piece of work: today one application's logs arrive, and Wazuh has
never run).

## Suggested order

1. Agents decide: an agent takes every alert that is not clear and every request or question nobody answers, and acts inside
   the approved plan, with a person only where the safety rules require one.
2. Fast cases: a ready brief, a cheaper model for lookups, a cap per phase, cases kept across a restart, repair checks that run.
3. New attacks: a hunting agent over what nothing flagged, a Rule Author that can describe it, the shield's findings used.
4. Proof: every practice run scored after it ends; the figures corrected.
5. The marked fixes on Attack Trajectory and Signals.
