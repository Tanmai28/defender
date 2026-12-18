# Security review: static (SAST) and dynamic (DAST) analysis of the code

## Second scan, 2026-12-18 afternoon: SAST again, and the first DAST

The same three static tools ran again on the code as it is after the day's changes (194 files, the new ones included), and a dynamic scan
ran for the first time. The reports replace the earlier ones in `security/reports/` (`bandit.json`, `semgrep.json`, `trivy.json`, `dast.json`).

| Tool | Findings | Real problems | Changed |
|---|---|---|---|
| Trivy | 0 known vulnerabilities in 19 Python and 46 JavaScript packages, 0 secrets, 0 misconfigurations | 0 | nothing |
| Semgrep | 5, the same as before (accepted below) | 0 | nothing |
| Bandit | 106 (0 high); 33 new since the morning, each read | 1 | fixed, 1 below |
| DAST (`security/dast.py`, 133 checks) | 3 failed at first | 2 | fixed, 2 and 3 below; now 133 of 133 pass |

**The DAST** starts its own SOC on free ports in a temporary folder (as `tests/test_whole.py` does), so a live SOC and its data are never
touched, and attacks it from outside with real requests. It sends nothing anywhere but this computer. What it checks: that every API page
needs a session and forged sessions fail; that guessing the sign-in key pauses sign-in; that sign-in sends only to the SOC's own page; the
session cookie's flags; another Host name (DNS rebinding) and another Origin (cross-site requests) refused; broken, non-JSON, oversized,
negative-length and chunked bodies refused without an error page; 12 injection strings (SQL, script, path, template, very long, control
characters) in every query parameter and in seven POST pages, with no server error, trace or reflected script; 14 path-traversal forms
(encoded, backslashes, drive letters, UNC paths, `.env`, `local/`, `runs/`) giving no file outside the built page; unused HTTP methods; the
security headers; 40 unfinished connections not stopping the SOC; the collector and the gateway's admin port refusing everything without
the token; and the gateway against traversal, request smuggling and folded headers. It runs as a test too (`tests/test_dast.py`).

Fixed:

1. **A program found by its bare name** (Bandit B603 on new code; the same kind as fix 1 below). The Azure log reader, the AI provider's
   Azure sign-in and `run.py --build` found `az` and `npm` through `shutil.which`, which on Windows looks in the current folder first: an
   `az.cmd` put in the project folder would have run with the SOC's rights. `soc_factory/programs.py` `find_program` looks only in the
   absolute folders on PATH, never the current folder; the copy of the Azure CLI in `tools/` comes first. Test: `tests/test_hardening.py`.
2. **The SOC's web server and collector named their program and Python version** (`Server: BaseHTTP/0.6 Python/3.12.8`), which tells an
   attacker what to look up. Now `SOC` and `SOC collector`; the gateway already said only `CompanyWeb/2.4`.
3. **No `Referrer-Policy`.** The sign-in link carries the key in its address; every answer now says `no-referrer`, so a browser never passes
   the address on.

Accepted, new since the morning (the reasons in the table below hold for each):

- Bandit B608, 19 more: every value from outside is a `?` parameter. The one value put into the query text is the application a person
  chose to show (`App._scope`), checked against `[a-z][a-z0-9-]{1,23}` when it is set and when it is read back after a restart.
- Bandit B603 and B404 in `run.py`, `soc_app/practice.py`, `soc_app/azurelogs.py`: programs started with a list of arguments, never a shell;
  the arguments are the code's own.
- Bandit B310 in `soc_app/azurelogs.py`: a fixed https address (Azure's Log Analytics API); the workspace ID in it must match the ID format.
- Bandit B110 (5 more): background loops that count their errors and carry on.
- A query parameter's text can come back inside a JSON answer (for example `/api/pipeline/profile?source=`). It is sent as
  `application/json` with `nosniff` and a strict content security policy, so a browser never runs it.

Not run: an outside scanner such as Nuclei or OWASP ZAP, which would have to be downloaded. The checks above cover what such a scanner
would try against this server; the attacker's own tool (the pentester) is the outside test.

## First scan, 2026-12-18 morning: static analysis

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

The dynamic scan of that morning was not run yet; it ran in the afternoon (above).

Run the dynamic scan: `.\.venv\Scripts\python.exe security\dast.py --json security\reports\dast.json`.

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
