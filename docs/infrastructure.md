# Lab infrastructure

A small Active Directory domain for a fictional law firm, Bluegill & Bass LLP,
built on two Proxmox nodes and administered from PowerShell. This page covers
what the lab is made of, why it is shaped that way, and the scripts that build
it. The attack and detection work sits on top of it and is documented
separately.

## Topology

```
                      internet
                          |
                   [ ISP router ]  (household LAN; the firewall's WAN is in its DMZ)
                          |
   +----------------------+-----------------------------------------------+
   | Node A (main)        |                       Node B (backup + SIEM)  |
   |                      |                                               |
   |   FW01  OPNsense  ---+--- 802.1Q trunk, direct cable, no switch -----+
   |    |                                                                 |
   |    +-- VLAN 60  CORP-SRV   DC01, DC02, MS01                          |
   |    +-- VLAN 65  CORP-CLI   (workstations, not built)                 |
   |    +-- VLAN 50  RANGE      ATTACK01                                  |
   |    +-- VLAN 10  MGMT/SOC   JUMP01 (admin path)   SIEM01 (on node B)  |
   |    +-- VLAN 70  HOMELAB    unrelated personal VMs                    |
   +----------------------------------------------------------------------+
```

| Host | Role | OS | Zone | Address |
|---|---|---|---|---|
| FW01 | Router, firewall, DNS resolver, NTP, Suricata IDS | OPNsense | all | `.1` in each zone |
| DC01 | Forest root DC, PDC emulator, DNS | Windows Server 2025 Core | CORP-SRV | `10.10.60.10` |
| DC02 | Second DC, DNS | Windows Server 2025 Core | CORP-SRV | `10.10.60.11` |
| MS01 | Member server (file server, attack target) | Windows Server 2025 Core | CORP-SRV | `10.10.60.12` |
| SIEM01 | Wazuh 4.14 all-in-one (manager, indexer, dashboard) | Ubuntu 24.04 | MGMT/SOC | `10.10.10.20` |
| JUMP01 | Tailscale subnet router: the only admin way in | Debian LXC | MGMT/SOC | `10.10.10.5` |
| ATTACK01 | Attack box: Impacket, hashcat | Ubuntu 24.04 | RANGE | `10.10.50.10` |

Domain `bluegillbass.lab`, NetBIOS `BLUEBASS`, at the 2016 functional level.
It holds 56 synthetic users in five department OUs (Legal, Finance, HR, IT,
Records).

## Why it is built this way

**Server Core only.** There is no GUI to fall back on, so every change has to be
a script that can be re-run, diffed and committed. That is the point of the lab:
learning to administer AD from PowerShell, not from the GUI tools.

**A small domain.** Two DCs and a member server give real replication, Kerberos,
DNS and GPO behaviour. The lab is small enough that every host and every alert
has a known explanation. The cost is that some attack paths (trusts, large ACL
graphs) don't exist here.

**The SIEM runs on different hardware from the domain.** SIEM01 is on node B,
the same node as the backup server. If the domain is compromised or node A
fails, the logs survive. That is how a production log store is placed, and it
also keeps 8 GB of indexer RAM off the busy node.

**Every zone boundary is enforced at one firewall.** Each zone is a VLAN, and
the only path between zones is FW01. Its rules are default-deny, and every
lab zone has an explicit block to the household LAN. The rule that lets
RANGE reach the domain is a single floating rule, switched on by hand for an
exercise and off afterwards.

**RANGE gets the internet and nothing else.** Its outbound HTTP/HTTPS rules
match "not RFC 1918", not "any". That keeps the attack box off the
firewall's GUI, the SIEM and the jump host, even while the domain rule is on.
Isolation is tested from inside each zone, not taken on trust.

**Management stays outside the lab.** The hypervisors' own management sits on
the household LAN, not behind FW01, so a bad firewall rule can't lock me out of
the platform it runs on. Admin access into the lab zones goes through JUMP01.

**The trunk between the nodes is one cable.** The two nodes' second NICs are
cabled directly together as an 802.1Q trunk. Both nodes see every lab VLAN
without buying a managed switch. The trade-off is no port mirroring, so
network evidence comes from the firewall (pf logs, Suricata) rather than a
packet broker.

**Detections are written in Sigma, then translated to Wazuh.** Sigma is the
portable form; the Wazuh XML is a build output that names the Sigma rule it
came from.

## How it was built

Each phase has an exit condition that had to be met before the next phase
started. Scripts are numbered in the order they run.

| Phase | Scripts | What they do | Proven by |
|---|---|---|---|
| 1. Network | `phase1-network/proxmox/` | NIC names pinned by MAC, VLAN-aware bridge, trunk uplink between nodes | Hosts on different VLANs route via FW01, cannot reach the household LAN |
| | `phase1-network/opnsense/` | VLAN interfaces, rule tables, Suricata local rules (rules documented, applied in the GUI) | Isolation tests from a host in each zone |
| 2. Templates | `post-install-common.ps1`, `build-unattend-iso.sh` | Server 2025 Core and Windows 11 templates: post-install fixups (virtio drivers, OpenSSH, guest agent), run on the guest; answer-file ISO per host | Linked clone boots to a reachable host |
| 3. Directory | `phase3-directory/00-` to `40-` | Preflight, promote DC01, promote DC02, join MS01, OUs, groups, users from CSV | `99-verify-directory.ps1`: live AD against the data files; `repadmin /replsummary` |
| 4. Telemetry | `phase4-telemetry/proxmox/`, `siem01/` | SIEM01 VM from a cloud image, Wazuh install, manager config, FW01 syslog decoders | Agents Active; FW01 decoder regression test |
| | `phase4-telemetry/windows/` | Audit-policy GPO, Sysmon, Wazuh agent | `auditpol` on each host; events indexed in Wazuh |
| 5. Simulation | `phase5-simulation/` | ATTACK01 from a cloud image; staged weaknesses with Weak/Hardened states; honeypot account | Read back from both DCs |
| 6. Detection | `phase6-detection/` | Sigma rules and their Wazuh translations | Live test: real tickets, alert expected |

Conventions every script follows:

- **The desired state lives in data files** (`data/*.psd1`, `staff.csv`), not in
  the scripts. A shared module loads and validates them, and so does the
  pre-commit lint.
- **Scripts converge.** Each one compares live state with the data file and
  changes only what differs, so a second run prints "no change". Every
  AD-writing script supports `-WhatIf`.
- **Proof comes from a separate read.** A script's own output is not evidence
  that it worked. A read-only check is: `99-verify-directory.ps1`, `doctor.sh`,
  or a read-back from the other DC.
- **Mock tests before a live run.** The AD scripts run first against an
  in-memory fake of the AD cmdlets. The Wazuh rules are compiled on the SIEM
  before they are installed.
- **No secrets in git.** Passwords come from a gitignored env file. Generated
  answer files carrying passwords never touch the disk in the repo.

## What a rebuild looks like today

| Layer | State |
|---|---|
| AD content (OUs, groups, users, placement) | Scripted, converging, verified from an empty directory |
| DC promotion, member join | Scripted, one-shot (run once per host) |
| Audit GPO, Wazuh agent, Sysmon | Scripted, converging |
| SIEM01 and ATTACK01 VMs | Scripted from a checksummed cloud image |
| Wazuh manager config and detection rules | Scripted; config is tested before restart, rolled back on failure |
| Weaknesses and decoy | Scripted, Weak/Hardened switch |
| Proxmox bridges and NIC naming | Scripted |
| OPNsense interfaces, rules, aliases, IDS | **Manual.** Rule tables are in the repo; recovery is a config backup kept outside it |
| Windows template build, cloning DC/server VMs | **Partly manual.** Template prep is scripted; the install and clone steps are written down, not scripted |
| Backups | PBS jobs on node B, configured in the GUI |

The AD and telemetry layers rebuild from the repo. The platform underneath
them (firewall, templates, VM provisioning for the Windows hosts) rebuilds from
written steps and a firewall config backup, not from a single command.

## Not built

- Windows 11 workstations (CORP-CLI) and the privileged admin workstation.
- WireGuard into RANGE. ATTACK01 sits in RANGE on the cluster for now.
- AD CS, LAPS, gMSA, and the baseline password/lockout policy.
