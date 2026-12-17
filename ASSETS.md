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
| Software | What it is built from: packages, container images | The pinned lists, compared with what is installed |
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

## What this does not cover

- Attack traffic shows only what attackers can reach, and only after somebody tried. It is one source among several.
- The applications here answer the SOC's question through a control built for it. In another company the same step needs a read-only look
  at the web server's configuration, the API's description, or an approved scan.
- Not read yet: cloud accounts, other servers and laptops, SaaS applications, and whether a software version has a published
  vulnerability. The register says so on each record it concerns.
- Nobody can prove that a register is complete. The Assets page shows how many of the applications' own doors were found without
  looking in their code.

The code is `soc_app/register.py`, the page is **Assets** (`web/src/assets.jsx`), and the tests are `tests/test_register.py`.
