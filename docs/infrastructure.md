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
| MS01 | Member server; client for the detection self-tests | Windows Server 2025 Core | CORP-SRV | `10.10.60.12` |
| SIEM01 | Wazuh 4.14 all-in-one (manager, indexer, dashboard) | Ubuntu 24.04 | MGMT/SOC | `10.10.10.20` |
| JUMP01 | Tailscale subnet router: the admin path into the lab zones | Debian LXC | MGMT/SOC | `10.10.10.5` |
| ATTACK01 | Attack box: Impacket, hashcat | Ubuntu 24.04 | RANGE | `10.10.50.10` |

Domain `ad.bluegillbass.lab`, NetBIOS `BLUEBASS`, at the 2016 functional level.
It holds 56 synthetic users in five department OUs (Legal, Finance, HR, IT,
Records).

## Why it is built this way

**Server Core only.** I went with no GUI on any server so there is nothing to
fall back on: every change has to be a script I can re-run, diff and commit.
Learning to run AD from PowerShell instead of the GUI tools is the whole point.

**A small domain.** Two DCs and a member server are enough for real
replication, Kerberos, DNS and GPO behaviour, and small enough that I know every
host and can explain every alert. The cost is that some attack paths (trusts,
large ACL graphs) just don't exist here.

**The SIEM lives on the other node.** SIEM01 sits on node B with the backup
server, so if the domain is compromised or node A dies, the logs survive.
That's how you'd place a production log store anyway, and it keeps 8 GB of
indexer RAM off the busy node.

**One firewall enforces every zone boundary.** Each zone is a VLAN, and the only
path between zones is through FW01. Its rules are default-deny, and every lab
zone has an explicit block to the household LAN. The rule that lets RANGE reach
the domain is a single logged rule that I switch on by hand for an exercise and
off afterwards.

**RANGE gets the internet and nothing else.** Its outbound web rules match
"not a private address" rather than "any", so the attack box can't reach the
firewall's GUI, the SIEM or the jump host, even while the domain rule is on. I
test that from inside each zone rather than trusting the rule table.

**Management stays outside the lab.** The hypervisors are managed from the
household LAN, not from behind FW01, so a bad firewall rule can't lock me out of
the platform the firewall runs on. Admin access into the lab zones goes through
JUMP01.

**The trunk between the nodes is one cable.** I cabled the two nodes' second
NICs directly together as an 802.1Q trunk, so both nodes see every lab VLAN
without a managed switch. The trade-off is no port mirroring: network evidence
comes from the firewall (pf logs, Suricata) and stays on the firewall itself.
Allowed traffic isn't shipped to the SIEM yet.

## How it was built

Each phase has an exit condition that had to be met before the next phase
started. Scripts are numbered in the order they run.

| Phase | Published here | What it does | Proven by |
|---|---|---|---|
| 1. Network | — (config) | NIC names pinned by MAC, VLAN-aware bridge, trunk between nodes; OPNsense VLAN interfaces and rule tables | Hosts on different VLANs route via FW01, cannot reach the household LAN; isolation tested from a host in each zone |
| 2. Templates | — (config) | Server 2025 Core and Windows 11 templates: post-install fixups (virtio drivers, OpenSSH, guest agent); answer-file ISO per host | Linked clone boots to a reachable host |
| 3. Directory | `scripts/directory/` | OUs, groups, computer placement, users from CSV | `99-verify-directory.ps1`: live AD against the data files; `repadmin /replsummary` |
| 4. Telemetry | `scripts/telemetry/` | Audit-policy GPO and the Windows log-forwarding agent | `auditpol` on each host; events indexed in Wazuh |
| 5. Simulation | `scripts/simulation/` | Attack box from a cloud image; staged weaknesses with Weak/Hardened states; honeypot account | Read back from both DCs |
| 6. Detection | `scripts/detection/` | Sigma rules and their Wazuh translations | Live test: real tickets, alert expected; hardened and re-attacked (see the write-ups) |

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

Everything that touches AD rebuilds from the repo. The OUs, groups, users and
computer placement come back from an empty directory by running the numbered
scripts, and a second run changes nothing. DC promotion and domain joins are
scripted too, but they run once per host. The audit GPO and the Wazuh agent are
scripted and converge the same way (Sysmon is scripted but not deployed). The
weakness and decoy accounts flip between Weak and Hardened with one parameter.

The supporting machines are mostly scripted as well: SIEM01 and ATTACK01 build
from a checksummed cloud image, the Wazuh config and detection rules deploy by
script (tested before the restart and rolled back if the test fails), and the
Proxmox bridges and NIC names are scripted.

The rest is written-down steps, not a single command. The OPNsense interfaces,
rules and IDS are configured by hand; the rule tables are in the repo and the
real recovery path is a config backup. The Windows templates are partly scripted:
the prep is, but the install and the cloning steps are written down. Backups are
PBS jobs on node B that I set up in the GUI.

## Not built

- Windows 11 workstations (CORP-CLI) and the privileged admin workstation.
- WireGuard into RANGE. ATTACK01 sits in RANGE on the cluster for now.
- AD CS, LAPS, gMSA, and the baseline password/lockout policy.
- Sysmon on the hosts (the script exists; it isn't rolled out).
- An external scan of the firewall's WAN side.
- Shipping the firewall's allowed-traffic logs to the SIEM.
