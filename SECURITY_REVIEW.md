# Security review: static analysis of the code

For anyone who reviews this code. It says which tools were run, on exactly what, what they found, what was changed because of it, and
why each remaining finding is accepted. The tools' own reports are in `security/reports/`, so every finding can be checked line by line.

Run on 2026-12-18, on the code in this repository (the files `git ls-files` names: 19,415 lines of Python, and the React code in `web/src`).

## What was run

| Tool | Version | Kind | What it covered |
|---|---|---|---|
| [Bandit](https://github.com/PyCQA/bandit) | 1.9.4 | SAST, Python | `soc_app/`, `soc_factory/`, `infra/`, `run.py`. All rules |
| [Semgrep](https://semgrep.dev) (community edition) | 1.190.0 | SAST, Python and JavaScript | 159 files, the tests and the built `web/dist` left out. Rule sets `p/python`, `p/javascript`, `p/react`, `p/secrets`, `p/owasp-top-ten`. No account: Semgrep's paid rules were not used |
| [Trivy](https://trivy.dev) | 0.77.0 | Dependencies, secrets, misconfiguration | `requirements.txt` (19 packages), `web/package-lock.json` (46 packages), every file for keys, and configuration files |

The scans ran on a copy of the tracked files only. The places that hold secrets on purpose (`.env`, `local/`, `runs/`) and downloaded tools
(`tools/`) are not tracked, so no scanner read them and no report holds them.

**Not run yet: a dynamic scan (DAST)** against the running application. The tool chosen for it (Nuclei) still has to be downloaded with
the user's agreement. Until then, the tests are the dynamic evidence: each starts the real infrastructure on free ports and sends real
requests, including attacks, through the gateway (`tests/`, 417 tests, all passing on 2026-12-18).

## Result

| | Findings | Real problems | Changed |
|---|---|---|---|
| Trivy | 0 known vulnerabilities, 0 secrets, 0 misconfigurations | 0 | nothing |
| Semgrep | 5 | 0 | nothing |
| Bandit | 93 (0 high severity) | 2, both small | fixed, see below |

### Fixed

1. **Windows programs started by their bare name** (Bandit B607, `soc_app/assets.py`). The asset sweep started `netstat` and `arp` by name.
   Windows looks for such a name in the working folder before the system folder, so a file of that name placed in the project folder
   would have run with the SOC's rights. They are now started from `%SYSTEMROOT%\System32` by full path. Test: `tests/test_hardening.py`.
2. **The phone server's token over plain http** (found while checking Bandit B310, `soc_factory/notify.py`). An `http://` server was
   allowed, and `NTFY_TOKEN` would then have been sent unencrypted. The token now goes only over https or to this computer. Test:
   `tests/test_hardening.py`.

### Accepted, with the reason

| Rule | Count | Where | Why it is not a problem |
|---|---|---|---|
| Bandit B608, SQL built from a string | 46 | `soc_app/` | Every value from outside goes in as a `?` parameter. What is put into the text is the code's own: lists of `?` (`",".join("?" * n)`), fixed conditions written in the code, table names from a fixed tuple, `ASC` or `DESC`, a column chosen by a regular expression. Each of the 46 was read |
| Bandit B110, B112, an exception passed over | 15 | background loops | Each part keeps running when one step fails (a service restarting); the parts count their errors and show them on the Observability page |
| Bandit B603, B404, Semgrep subprocess rules | 15 + 5 | `run.py`, `infra/__main__.py`, `soc_app/assets.py`, `vulnscan.py`, `soc_factory/llm.py` | Every program is started with a list of arguments and never through a shell, so nothing can be injected. Semgrep marks the path built from `SYSTEMROOT` and the Python interpreter's own path: whoever can change those already controls the SOC's process |
| Bandit B105, B106, B107, passwords in the code | 6 | `infra/` and `soc_factory/` | None is a secret: the practice attackers' attack text (`admin' OR '1'='1' --`), the lab's deliberately weak password (`infra/setup.py`, one of the planted weak points), an empty default, a placeholder, and Google's token address |
| Bandit B311, `random` | 4 | practice traffic, the false-alarm model | Used to vary practice traffic and to split data for cross-validation, never for security. Sign-in keys and sessions use `secrets.token_urlsafe` (`soc_app/server.py`) |
| Bandit B104, all interfaces | 3 | `infra/gateway.py`, `intruders.py`, `soc_app/assets.py` | The gateway listens on every network only when the operator starts it with `--listen 0.0.0.0` for an attacker on another machine. The other two compare addresses and listen nowhere |
| Bandit B108, temporary folder | 2 | `infra/intruders.py`, `soc_app/register.py` | `/tmp` there is one of the paths that scanners ask web servers for, kept as text. No file is written |
| Bandit B310, opening a URL | 2 | `soc_factory/vertex.py`, `notify.py` | Google's fixed https token address; the phone server must start with `https://` or `http://` (and see fix 2) |

### Also known, and not changed

- `soc_factory/llm.py` finds the Azure CLI through `PATH` when the Azure provider is chosen. That provider is not used now; whoever
  can change `PATH` for the SOC can change more than this.
- The deliberately weak parts of the lab (the Portal's planted weak points, the weak test shop) are weak on purpose. They are what the SOC
  defends, and they are contained (`AGENTS.md`, Safety rules). Do not report them as findings of the SOC.

## Run it again

From the project folder, in PowerShell. The tools go into `tools/`, which is never committed:

```powershell
git ls-files -co --exclude-standard | tar -cf ..\code.tar -T - ; mkdir ..\code ; tar -xf ..\code.tar -C ..\code     # the tracked files only
python -m venv tools\sast ; tools\sast\Scripts\pip install bandit semgrep
cd ..\code
..\defender-main\tools\sast\Scripts\bandit -r soc_app soc_factory infra run.py -f json -o bandit.json
..\defender-main\tools\sast\Scripts\semgrep scan --metrics=off --config p/python --config p/javascript --config p/react --config p/secrets --config p/owasp-top-ten --exclude tests --exclude web/dist --json -o semgrep.json .
..\defender-main\tools\trivy\trivy.exe fs --scanners vuln,secret,misconfig --include-dev-deps --format json -o trivy.json .
```

Trivy's set-up is in `ASSETS.md`. While the SOC runs, it compares the two package lists with the published vulnerabilities every six
hours by itself (Assets page, Known vulnerabilities).
