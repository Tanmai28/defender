# What counts as an asset, and how this SOC finds them

## Definition

**An asset is anything that would hurt the business if it were stolen, misused or stopped, whether or not anyone wrote it down.**

A SIEM knows only what sends it logs, and a company's own list holds only what somebody remembered. So a system nobody remembers is
in neither. This SOC therefore starts from the definition, not from a list.

| Type | What it is | Where it is found here |
|---|---|---|
| Door | Every way in: web pages, APIs, open ports | Attack traffic, visitors, the SOC's own check, the sweep of this computer |
| System | What runs the business: servers, services, devices | The company's list, the sweep, what sends logs |
| Identity | Who can act: people, service accounts | The applications that hold them |
| Data | What an attacker wants: customer records, documents, payments | The applications that hold it |
| Software | What it is built from: packages, container images | The pinned lists, compared with what is installed and, by Trivy, with the published vulnerabilities |
| Supplier | Who outside has access: AI provider, connected tools | The SOC's settings |

## The least to know about each

What it is, which business service it supports, who owns it, who can reach it, how we know that it exists, and whether it is watched
and free of open weak points. **A blank is a finding**, not a reason to leave the asset out.

| State | Means |
|---|---|
| Claimed | It is on the company's list, with an owner |
| Seen | Someone used it, or the sweep of this computer found it |
| Confirmed | The SOC's own check showed that it exists |
| Protected | Confirmed, watched, with no open weak point, no more open than it is meant to be, and not reachable through a door that is |

## How an attack finds an asset, and secures it

1. **Signal.** An attacker asks for something that is on no list.
2. **Confirm.** The SOC asks the application itself whether that door exists. An attacker's request alone never adds an asset and never
   starts a fix: anyone can ask for anything, and the register could be filled with inventions.
3. **Expand.** What does the door lead to? `/debug` shows the service password, which opens the Records API, which holds every customer record.
4. **Secure.** An open weak point behind a door that attackers asked for is shielded at the gateway, then closed, then proven closed. Only
   inside the response plan that a person approved, and not while a person has paused patching.
5. **Predict.** For attackers active now: the doors they have not tried yet that earlier attackers with the same habits did.

**Ahead of an attack** the same question is asked for every address any attacker ever asked for, and for the usual ones that scanners
try everywhere, on every application behind the gateway. So a door can be found before anybody tries it.

## Which asset was attacked

Every asset has an ID, shown on the Assets page, such as `system:shop`, `door:shop/search`, `system:portal` or `system:computer:pc-7`.

- **At an application or page:** the SOC takes the asset from the request itself. Each alert on the Detection page names its assets, and the Attack
  Trajectory page lists every asset of an attack with what was asked, answered and refused there.
- **On a computer that CrowdStrike or Cortex watches:** the alert names the computer, so it becomes an asset with the tool's own ID for it. It stays
  "not confirmed", because only the tool has seen it.
- **The attacker's side:** an attack arrives with an IP address, never with an asset ID. The SOC compares the address with the devices it knows on this
  network and with this computer. When none matches, the page says so and nothing is guessed.

## What this does not cover

- Attack traffic shows only what attackers can reach, and only after somebody tried. It is one source among several.
- The applications here answer the SOC's question through a control built for it. In another company the same step needs a read-only look
  at the web server's configuration, the API's description, or an approved scan.
- Not read yet: cloud accounts, other servers and laptops, SaaS applications, and published vulnerabilities in container images, Python
  and Windows themselves.
- Nobody can prove that a register is complete. The Assets page shows how many of the applications' own doors were found without
  looking in their code.

## Known vulnerabilities: Trivy

Trivy (Aqua Security, open source) compares the Python and web packages on our lists with the published vulnerabilities, every six hours and
within about a minute after a list changed. The Assets page shows the answer under **Known vulnerabilities** and on each software asset.

- Only the file whose SHA-256 is in `CHOSEN` (`soc_app/vulnscan.py`) is started. It gets copies of the two lists and no settings, keys or sign-ins.
- The comparison runs on this computer. Only the list of vulnerabilities is downloaded, from Trivy's own address; no package name is sent.
- Each scan also holds two old packages with well-known vulnerabilities. If Trivy misses them, its answer is not believed.
- Nothing is updated by itself. Moving a package to a fixed version is a person's work, followed by the tests.

To put it on another Windows computer (a download of about 55 MB, then about 150 MB at the first scan; about 2 GB on the disk), in PowerShell from
the project root:

```powershell
$to = "tools\trivy"; New-Item -ItemType Directory -Force $to | Out-Null
Invoke-WebRequest "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip" -OutFile "$to\trivy.zip"
(Get-FileHash "$to\trivy.zip").Hash   # must be A9EDB7F1FA8CC1617368DC9012A949448F37E0649F3995028BF15D0915115CEB; stop if it is not
Expand-Archive "$to\trivy.zip" $to; Remove-Item "$to\trivy.zip"
```

For another version, compare its hash with the one Trivy publishes, read Trivy's security advisories (one release was compromised in March 2026),
and then add the SHA-256 of its `trivy.exe` to `CHOSEN`. `tools/` is never committed.

The code is `soc_app/register.py`, the page is **Assets** (`web/src/assets.jsx`), and the tests are `tests/test_register.py`
and, for Trivy (`soc_app/vulnscan.py`), `tests/test_vulnscan.py`.
