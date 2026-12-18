# AD Security Homelab

A Windows Active Directory environment, built, instrumented, and
defended on a small self-hosted Proxmox
cluster. Bluegill & Bass LLP is a fictional law firm with a real Active Directory architecture that mirrors the basic organizational units of a real law practice. Everything here is synthetic and built to teach me
about Active Directory environments without breaking something important.

**Start here:** the [Kerberoasting & AS-REP roasting exercise](docs/kerberoasting-asrep-exercise.md)
is the clearest single read -- the attacks, their telemetry, and the detections --
followed by [hardening](docs/hardening.md) and [re-attacking](docs/reattack.md) the
same accounts. The build itself is in [`docs/infrastructure.md`](docs/infrastructure.md).

> **Note on this repo.** A sanitized copy of a private working repo. Real IPs,
> the ISP and my real domain are marked `REDACTED FOR PRIVACY`; the AD domain
> reads as `ad.bluegillbass.lab` throughout.

## Why this exists

I'm a CTI analyst with a Linux/network background but not a lot of Windows and AD experience. I'm learning Windows, AD, and
PowerShell by building a "real" enterprise environment from scratch. Doing it by hand, failures included, is the point.

| This lab does | Because |
|---|---|
| Small domain (2 DCs and a member server; workstations planned), deep instrumentation | Enough for real Kerberos/replication/GPO/SMB behavior given my hardware constraints |
| **Server Core only** — no GUI on any server | Forces me to do it the hard way and learn PowerShell. Every change becomes a script I can re-run, tweak, and refine over time as I get better. |
| SIEM on separate hardware | This is both security best practice and a hardware constraint. If the domain is compromised, the telemetry shouldn't live on the same machine. Also RAM is expensive. |
| Offense runs from its own isolated zone, through a real firewall boundary | Real network telemetry instead of loopback traffic that teaches bad habits |

The full architecture write-up is in
[`docs/infrastructure.md`](docs/infrastructure.md).

## Architecture

Two-node Proxmox cluster, five network zones behind an OPNsense firewall:

```
                         ┌─────────────────────────┐
         ISP / internet ─┤   OPNsense (FW01)       │
                         │   default-deny inbound, │
                         │   nothing opened        │
                         └───────────┬─────────────┘
                                     │
        ┌───────────────┬────────────┼────────────┬───────────────┐
        │               │            │            │               │
   MGMT/SOC (10)    RANGE (50)   CORP-SRV (60) CORP-CLI (65)  HOMELAB (70)
   jump box,        attack VM    DC01, DC02,   workstations   unrelated
   SIEM, backup                  MS01          (planned)      homelab VMs
```

RANGE's firewall path to CORP is off by default and switched on by hand only for
an exercise. Every VLAN boundary is enforced in OPNsense, and the isolation is
tested, not assumed; see [`docs/infrastructure.md`](docs/infrastructure.md).

## What this teaches, mapped to CTI work

| Building this | Pays off reading intel about |
|---|---|
| Standing up AD and DNS from PowerShell, not a wizard | Objects and services I've actually created and broken |
| Audit policy, Windows event IDs, Kerberos telemetry | What a victim org could plausibly have seen, and what a gap in their logging means |
| Designing detections and reviewing them in Sigma (my assistant drafts and translates to Wazuh) | Turning finished intel into something a SOC can deploy tomorrow |
| Hardening accounts by hand, then re-attacking them | Recommending controls that survive contact with real constraints |
| Firewall zoning and egress control on OPNsense | Assessing whether my own containment advice in a report is realistic |

## Status

The domain is built, logging to the SIEM, and has been attacked, detected, hardened and re-attacked. The write-ups, in order:

1. [Kerberoasting and AS-REP roasting](docs/kerberoasting-asrep-exercise.md): the attacks and the detections
2. [Hardening the roastable accounts](docs/hardening.md): the fixes, made by hand in PowerShell
3. [Re-attacking the hardened accounts](docs/reattack.md): what each fix actually changed

| Technique | ATT&CK | Telemetry | Detection | Fix | Re-attack |
|---|---|---|---|---|---|
| Kerberoasting | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | DC event 4769 | RC4-ticket rule + honeypot SPN | AES only, then a random password | AES alone: still cracked, RC4 rule blind. Random password: not cracked. Honeypot fired every run |
| AS-REP roasting | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | DC event 4768 | Pre-auth-disabled rule | Pre-auth on + random password | No hash, and no DC event at all |

**Known gaps:** no workstations yet; Sysmon is scripted but not deployed; no
WireGuard path into RANGE; the external WAN scan hasn't been run; allowed
firewall traffic isn't shipped to the SIEM; LAPS, gMSA and admin tiering aren't
built.

## How the repo is organized

```
docs/
  infrastructure.md                Topology, design rationale, build phases, rebuild state
  kerberoasting-asrep-exercise.md  The two attacks, their telemetry, the detections
  hardening.md                     The fixes, and what the SIEM saw of them
  reattack.md                      The same attacks against the fixed accounts
scripts/
  directory/          Build the forest from data files: OUs, groups, users
  telemetry/          Audit-policy GPO and the Windows log-forwarding agent
  simulation/         Staged weaknesses (Kerberoastable, AS-REP) and attack box
  detection/          Sigma rules and their Wazuh translations
```

Scripts are numbered in run order and **converge** — a second run makes no
change. Desired state lives in data files that a shared module validates;
AD-writing scripts support `-WhatIf`, and most have a mock test that runs
without a live domain.

## IS THIS VIBE CODED?? - Kinda

I use an AI coding assistant to help build this, and I've deliberately set
the rules of that collaboration up so it accelerates the learning instead of
replacing it:

- **I have to understand every change before it lands.** The assistant
  explains *why* a cmdlet or design choice is correct, not just what to run —
  and where AD offers two legitimate ways to do something, it tells me both
  and says which one an administrator would actually reach for.
- **It doesn't silently fix code I've reviewed and approved.** When the
  assistant flags a problem in an existing script, the rule is: say what was
  wrong first, before touching it. Some real bugs, like the invalid
  `WinThreshold` enum value, only surfaced once a reviewed script ran against a
  real domain controller.
- **High-stakes changes start in review, not execution.** Anything touching
  the firewall's internet-facing rules, a domain controller promotion, or a
  bulk GPO edit gets planned and shown to me before anything runs — nothing
  destructive executes on autopilot.
- **Synthetic data and no committed secrets are non-negotiable**, regardless
  of how a request is phrased — nothing from my employer touches this lab,
  and there's no scenario where the assistant commits a credential on my
  behalf.

The point: the assistant handles the scaffolding (idempotency checks,
boilerplate, a typo'd parameter) so I spend my time on the actual goal, like
reading `Get-WinEvent` output or working out why a correct-looking firewall rule
doesn't fire. I still hit those bugs myself, on my own domain controller. That's
the intended outcome.

## Stack

Proxmox VE · OPNsense · Windows Server 2025 (Core) · PowerShell ·
Wazuh · Sigma · Impacket · hashcat

---

*Synthetic data only. No data, credentials, or configuration from my employer
appears anywhere in this repo or the lab it describes.*
