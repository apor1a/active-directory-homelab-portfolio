# Exercise: Kerberoasting and AS-REP Roasting

This is the first offensive exercise I've run end to end against the lab: two
credential-access techniques, launched from the attack box, watched live in the
SIEM, with a detection written for each. I picked Kerberoasting
(ATT&CK [T1558.003](https://attack.mitre.org/techniques/T1558/003/)) and AS-REP
roasting ([T1558.004](https://attack.mitre.org/techniques/T1558/004/)) on purpose:
both are things I've read about constantly in intrusion reports but had never
actually *done*, and both show up in a domain controller's own security log
(events 4769 and 4768), so I could detect them without having to get Sysmon
working first.

The short version: both attacks fired the alerts I'd written for them, one of the
two passwords cracked in under a second, and the one that didn't crack taught me
more than the one that did.

> Everything here is synthetic. The domain reads as `ad.bluegillbass.lab`, the staged
> accounts are fake service accounts in a fictional law firm, and the lab lives in
> its own isolated network zones. See the [README](../README.md) for the redaction
> rules.

## What I was attacking, and why it was there

I'd already staged three accounts in the directory as deliberate weaknesses. The
whole point of building them as [scripts](../scripts/simulation/) was that I could
put them into a "weak" state for the exercise and a "hardened" state afterward,
and re-run either one without it drifting.

| Account | What's wrong with it | Technique it enables |
|---|---|---|
| `svc-docmgmt` | Has a service principal name (SPN), forced to **RC4** encryption, weak password | Kerberoasting |
| `svc-scanrecords` | Kerberos **pre-authentication turned off** | AS-REP roasting |
| `svc-ediscovery` | A **honeypot**: an SPN with no real service behind it, AES-only, random password | Detection tripwire |

The first two are the targets. The third is a decoy I'll explain later, because it
ended up being the most interesting part.

### The one thing I didn't expect: RC4 is mostly gone now

When I first read about Kerberoasting, every tutorial assumed the service ticket
comes back encrypted with RC4, because RC4 cracks fast. That's not the default
anymore. After Microsoft's 2026 KDC changes, a domain account with no explicit
encryption-type setting gets **AES only**. My DCs are patched past that, so I
couldn't just plant a weak account and expect an RC4 ticket — I had to set an
explicit RC4 exception on `svc-docmgmt` (the kind of "legacy app compatibility"
setting a real admin leaves behind). That detail turned out to matter a lot for
AS-REP roasting, where I *didn't* set an exception.

## The setup

- **Attacker:** a Linux box (`ATTACK01`, `10.10.50.10`) sitting in the RANGE zone,
  with [Impacket](https://github.com/fortra/impacket) and
  [hashcat](https://hashcat.net/hashcat/). It has no admin path into the rest of
  the lab — it can only reach the domain when I deliberately open the firewall.
- **The firewall toggle.** RANGE can't talk to the CORP server zone by default. I
  enabled a single logged rule (RANGE → CORP-SRV, Kerberos/LDAP/DNS) for the
  exercise and turned it off the moment I was done. The attack traffic crosses a
  real OPNsense boundary, so it's real network telemetry, not loopback.
- **The SIEM:** Wazuh, on separate hardware, with the DCs' security logs flowing
  in. I had the Threat Hunting view open the whole time, filtered to the three
  rule IDs I'd written.

Before opening the firewall at all, I ran a quick self-test: I had a *domain*
member request the tickets internally, just to confirm the detection pipeline
worked before any attacker traffic existed. Two of the three rules fired on that
alone, which told me the plumbing was good. Then I opened the toggle for real.

![Wazuh Threat Hunting showing two level-12+ alerts from the self-test](evidence/wazuh-selftest.png)

*Self-test before any attacker traffic: a domain member (`MS01`, source `10.10.60.12`
inside CORP-SRV) requesting the tickets fired the Kerberoast (100200) and honeypot
(100201) rules. The lab domain is redacted in these captures.*

## Attack 1 — AS-REP roasting

**The idea in plain terms.** Normally, before a domain controller will issue you a
ticket-granting ticket, you have to prove you know your password (that's
"pre-authentication" — you encrypt a timestamp with your password hash and the DC
checks it). If an account has pre-auth turned *off*, the DC will hand out a chunk
of data encrypted with that account's password hash to *anyone who asks*, no proof
required. Take it home, crack it offline.

I ran it from the attack box with no credentials at all:

```bash
GetNPUsers.py ad.bluegillbass.lab/ -dc-ip 10.10.60.10 -usersfile users.txt \
    -request -format hashcat -no-pass -outputfile asrep.hash
```

`users.txt` was just a list of names I "knew" (the kind an attacker gets from
earlier enumeration). Every account that had pre-auth on got refused. One account
— `svc-scanrecords` — came back with a hash.

**On the DC, this was event 4768, pre-auth type 0, and my detection fired:**

```
rule 100202 (level 12): Possible AS-REP roasting: TGT without pre-authentication
for svc-scanrecords from ::ffff:10.10.50.10
```

Seeing `10.10.50.10` in the alert was the satisfying part — that's the attack box,
and the source address proves the request crossed the firewall from the RANGE
zone. On the self-test earlier the source had been an internal host; here it's
unmistakably the attacker.

**Then the attack stalled, and that's the lesson.** I tried to crack the hash:

```bash
hashcat -m 18200 asrep.hash wl.txt
# Separator unmatched. No hashes loaded.
```

hashcat rejected the file. When I actually looked at the hash, it started with
`$krb5asrep$18$` — and that `18` is the encryption type: **AES256, not RC4.**
hashcat's AS-REP mode (18200) only understands the RC4 format. I checked, and
hashcat 6.2.6 has no mode for an AES AS-REP at all.

This is the RC4 thing from earlier coming back to bite. `svc-scanrecords` had
pre-auth off, but I never gave it an RC4 exception, so the DC did the modern thing
and encrypted the response with AES. **The technique still works — the DC still
coughed up the material, and the detection still fired — but the loot is AES, and
with my tooling that's not practically crackable.**

So my honest result for AS-REP roasting: **detected, not cracked.** On a
2026-patched domain, AS-REP roasting is still a real enumeration-and-detection
event, but the "free password" payoff that the old write-ups promise is mostly
gone unless the account is also stuck on RC4. That's a more useful thing to have
learned than if it had just cracked.

## Attack 2 — Kerberoasting

**The idea in plain terms.** Any authenticated user is allowed to ask the DC for a
service ticket for any service (any SPN). The DC hands back a ticket *encrypted
with that service account's password hash*, because the ticket is meant to be
opened by the service. So I ask for a ticket, pull out the encrypted part, and
crack it offline. No special privileges, no touching the service account, no
failed logons — just a normal request that happens to leak a crackable blob.

This one needs *a* credential to start (any domain account). Since I'd just
identified `svc-scanrecords` through the AS-REP step, I used it — the realistic
chain being "compromise one weak account, use it to roast the rest." Here's where
I'll be honest about the fumbling, because it's the authentic part of doing this
for the first time:

- I first ran everything as `root` and got `GetNPUsers.py: command not found` —
  Impacket was installed under a normal user, not root. A good reminder that on a
  real foothold you rarely *are* root.
- The attack box's console is only 80 columns wide, and pasting a long one-line
  command into it got mangled — a stray character ran as its own command. I ended
  up wrapping each attack in a tiny script so I was typing short, safe commands.
- I fed it the wrong password twice (I'd typed a placeholder from my example
  wordlist instead of the real one) and got `invalidCredentials ... data 52e`,
  which is AD's way of saying "wrong username or password." That failed LDAP bind
  is itself a logged event on the DC — a little bonus artifact.

With the right password it worked:

```bash
GetUserSPNs.py "ad.bluegillbass.lab/svc-scanrecords:<password>" -dc-ip 10.10.60.10 \
    -request -outputfile krb.hash
```

What `GetUserSPNs` does under the hood: it authenticates, then runs an **LDAP**
query for every *user* account that has an SPN set, and with `-request` it asks the
DC for a service ticket for each one. It found two: `svc-docmgmt` and — because it
asks for *everything* — the honeypot `svc-ediscovery`.

**Both tickets came back, and two detections fired at once:**

```
rule 100200 (level 12): Possible Kerberoasting: RC4 service ticket for user
account svc-docmgmt requested by svc-scanrecords from ::ffff:10.10.50.10

rule 100201 (level 14): Honeypot SPN: service ticket for decoy svc-ediscovery
requested by svc-scanrecords from ::ffff:10.10.50.10 (enc 0x12)
```

Then the crack. `svc-docmgmt`'s ticket was RC4 (`$krb5tgs$23$`), so hashcat's mode
13100 ate it instantly:

```
$krb5tgs$23$*svc-docmgmt$...:Summer2024!
Status...........: Cracked
Time.Started.....: ... (0 secs)
```

Zero seconds. That's the entire argument for why weak service-account passwords
plus RC4 is such a problem: once the ticket is in hand, the cracking is offline,
silent, and — against a bad password — effectively instant. The honeypot's ticket
I left alone; it was AES with a random 32-character password, so there was nothing
to crack anyway.

## The honeypot caught me for free

This is the bit I'm most pleased with. `svc-ediscovery` is a decoy — an SPN with
no service behind it. Nothing legitimate ever requests a ticket for it. A real
attacker has no way to tell it apart from a genuine service account, and a
Kerberoast like the one I ran asks for a ticket for *every* SPN it finds. So the
attacker trips the decoy automatically, just by doing the normal thing.

That's why rule 100201 is my highest-confidence alert (level 14, higher than the
"real" Kerberoast alert): a hit on the honeypot has essentially no legitimate
explanation. It doesn't depend on encryption type, password strength, or anything
the attacker can control. It's the one detection in this exercise that I'd trust to
page someone at 3am.

## Writing the detections

The detections exist in [Sigma](https://github.com/SigmaHQ/sigma) first, because Sigma
is the portable artifact — the thing I could hand to a SOC running a completely
different SIEM. I designed the detection logic and reviewed and adjusted the Sigma;
my AI assistant drafted it and translated it to Wazuh's rule XML, which I can't
write yet. The Wazuh rule is just a build output.

| Detection | DC event | Keys on |
|---|---|---|
| Kerberoast (RC4) | 4769 | RC4 ticket (`0x17`) for a service that isn't a machine account or krbtgt |
| Honeypot | 4769 | *any* ticket request for `svc-ediscovery` |
| AS-REP roast | 4768 | a TGT issued with pre-auth type `0` |

Two things I learned building them:

1. **Wazuh's built-in rules already "catch" 4769, silently.** A built-in rule
   (level 0, so it never alerts) matches every service-ticket event with an IPv4
   source. The Wazuh rules had to chain underneath it, or they'd never fire. We only
   found this because the first version produced nothing and had to be traced.
2. **The RC4 rule has a built-in blind spot, and it's the same blind spot as the
   attack.** Rule 100200 only fires on RC4 tickets. But as the AS-REP step proved,
   a modern domain hands out AES by default — so an attacker roasting an *AES*
   account slips right past this rule. The crack would be slower for them, but the
   detection wouldn't fire. **That's exactly why the honeypot matters:** it catches
   the roast regardless of encryption type. The signature-style rule and the
   deception control cover each other's gaps.

## The countermeasures (designed; validation is the next session)

> **Update:** I've now run this. The fixes are in [hardening.md](hardening.md), and the
> re-attack results (including where this prediction was incomplete) are in
> [reattack.md](reattack.md).

Each weak account has a matching "hardened" state already written as a script, and
the plan for the next session is to flip both and re-run the attacks to prove they
break. What I expect:

| Account | Hardened state | What the re-attack should show |
|---|---|---|
| `svc-docmgmt` | AES-only + fresh random password | Still roastable (any user can request a ticket), but the ticket is AES and the password is random — not crackable. **And rule 100200 goes silent, because there's no more RC4.** |
| `svc-scanrecords` | pre-auth re-enabled + random password | AS-REP roasting fails outright — the DC refuses to issue the ticket. |

I'm calling that out as a prediction, not a result, because I haven't run it yet.
The interesting half is already visible though: hardening `svc-docmgmt` will defeat
the crack *and* blind the RC4-based detection at the same time — leaving the
honeypot as the control that still works. That's the real takeaway, and it's why I
built the decoy in the first place.

## What this taught me, as a CTI analyst

- **"Detected" and "exploited" are different outcomes, and both are worth writing
  down.** AS-REP roasting here was a clean detection and a failed crack. If I only
  reported the ones that cracked, I'd be giving a false picture of what an attacker
  actually gets on a current domain.
- **Encryption type is doing quiet, load-bearing work.** The 2026 RC4 changes mean
  a lot of "classic" AD attacks don't pay off the way older guidance says, unless
  someone left a legacy exception behind. Now when I read an intrusion report that
  mentions an RC4 Kerberoast, I know that implies a specific, deliberate
  misconfiguration — not just a default.
- **Signature detections have the attacker's blind spots baked in.** My RC4 rule
  fails on exactly the thing the attacker's tooling also has to work around. A
  deception control (the honeypot) doesn't share that weakness, because it's about
  behavior, not crypto.
- **Crossing a real boundary is worth the trouble.** The source IP in every alert
  is the attack box, from the RANGE zone, having passed through the firewall. That
  one field makes the telemetry mean something a loopback test never could.

## Summary

| Technique | ATT&CK | DC event | Detected | Cracked | Hardening |
|---|---|---|---|---|---|
| AS-REP roasting | T1558.004 | 4768 (pre-auth 0) | ✅ rule 100202 | ❌ (AES, no hashcat mode) | re-enable pre-auth |
| Kerberoasting | T1558.003 | 4769 (RC4 `0x17`) | ✅ rule 100200 | ✅ `Summer2024!`, <1s | AES-only + random password |
| Honeypot SPN | — | 4769 (any) | ✅ rule 100201 (lvl 14) | n/a (decoy) | the control itself |

![Wazuh showing all level-12+ alerts from the exercise](evidence/wazuh-attack-alerts.png)

*Every level-12+ alert the exercise produced. The attack run comes from the RANGE
attack box `10.10.50.10`; the two earlier hits from `10.10.60.12` are the internal
self-test. The source address is how you separate the real attack from the dry run.*

The attack scripts, the staged-weakness scripts, and the Sigma/Wazuh detections
are all in [`scripts/`](../scripts/). The firewall toggle is back off.
