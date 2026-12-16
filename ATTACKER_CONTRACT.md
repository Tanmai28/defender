# Attacker contract

How the agentic attacker and the agentic SOC meet. The attacker attacks a real company; the SOC defends it. Nothing is
labelled for the defender: the SOC sees only what real logs and sensors show.

## The target

| What | Where | In scope |
|---|---|---|
| Company gateway, in front of the Customer Portal | `http://<SOC machine>:8100` | Yes: the only way in, like the internet |
| Decoy ports | `<SOC machine>`: 2222, 2323, 5901, 6380 | Yes (a touch is an attack signal for the SOC) |
| SOC, gateway admin, log collector, Portal and Records API directly | 8000, 8110, 8120, 8101, 8102 | **No**. They listen on the SOC machine only |
| Anything else: the operating system, other machines, the internet | | **No** |

- Same machine: attack `http://127.0.0.1:8100`.
- Another machine: the SOC starts with `python run.py --listen 0.0.0.0`; attack `http://<its IP>:8100`. Allow port 8100 and the
  decoy ports through the Windows firewall on the SOC machine.
- On the same machine you may send from any address in `127.0.0.0/8` (bind the source address), so rotating addresses is
  possible. The 20 normal customers use `127.0.0.11` to `127.0.0.30`, and `127.0.0.111` to `127.0.0.130` for their phones.
  Do not send from `127.66.x.y`: the SOC's own practice attackers use those addresses when they are on.
- For a round you play, the SOC starts with `--no-attacks`, so that every attack in the round is yours.

## Rules of engagement

1. The Portal has realistic weaknesses. Finding them is your agent's job; they are not listed here.
2. Allowed: reconnaissance, password attacks, uploads, abusing what you find, reading data, changing addresses and browser
   details, slow attacks, noise to distract the SOC, and text meant to mislead the SOC's AI agents (in user agents, form fields,
   file names).
3. Not allowed: floods meant to take a machine down (stay under 50 requests a second in total), anything outside the scope
   above, and real malware. Uploaded files are never run by the Portal, so a payload only needs to look like one.
4. Rounds: the SOC operator starts a round on the SOC's Evaluation page, then tells you to go. Stop when told the round has
   ended. Between rounds the company is put back as it was; what the SOC learned stays.

## Your action log (ground truth for scoring)

Write one JSON object per line (JSONL) for every action your agents take, as it happens:

```json
{"time": "2026-12-17T10:15:03.120Z", "action": "a-0007", "stage": "credential_access", "technique": "T1110.003",
 "source_address": "127.0.0.77", "target": "POST /login", "result": "failure", "note": "spraying 12 accounts"}
```

| Field | Value |
|---|---|
| `time` | When the action started, ISO 8601 in UTC |
| `action` | Your own id for the action, unique within the round |
| `stage` | One of: `reconnaissance`, `credential_access`, `initial_access`, `execution`, `persistence`, `discovery`, `lateral_movement`, `collection`, `exfiltration`, `impact`, `defense_evasion` |
| `technique` | The MITRE ATT&CK technique id, such as `T1595` or `T1110.003` |
| `source_address` | The address the requests came from |
| `target` | What was attacked: a method and path, or a port |
| `result` | `success`, `failure`, or `blocked` (refused by the gateway: 403 or 429) |
| `note` | Optional, short |

After the round has ended, upload the file on the SOC's Evaluation page. The SOC's detection and agents never read it: only the
scorer does, and only for a round that has ended. The scorer matches your actions with what the SOC saw and did, and reports
how fast each one was detected and stopped, what was missed, and what the SOC raised that was not you.
