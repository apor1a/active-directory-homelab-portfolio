# Exercise: Re-attacking the Hardened Accounts

The [first exercise](kerberoasting-asrep-exercise.md) ended with a prediction: hardening
`svc-docmgmt` would defeat the crack *and* blind my RC4-based Kerberoast detection at the same
time, leaving the honeypot as the only control that still worked. This write-up tests that
prediction against the fixes in the [hardening write-up](hardening.md).

The short version: the prediction was right, but incomplete. Switching to AES alone **didn't
stop the attack at all**. The password still cracked, and my main detection went silent
while it happened. Only the password change stopped the crack. And the fixed AS-REP account
taught me something I didn't expect: once an attack fails, it can stop leaving evidence too.

> Synthetic data only. The domain reads as `ad.bluegillbass.lab`. See the [README](../README.md).

## How I ran it

Same setup as before: the attack box (`ATTACK01`, `10.10.50.10`) in the RANGE zone, one logged
firewall rule from RANGE to the server zone turned on for the exercise and off afterwards, and
Wazuh watching the DCs' security logs. Two things were different:

- **The foothold.** Last time I Kerberoasted as `svc-scanrecords`, whose password I never
  actually cracked. This time I started as `jpike`, an ordinary Legal associate, as an explicit
  assumed breach. (Details in the hardening write-up.)
- **The predictions were written down first**, step by step, in the plan before anything ran. It's easy to
  look at a result afterwards and decide it was what you expected all along.

Before each run I noted the line count of Wazuh's alert log. "No alert fired" then means
"nothing new after line N," which I could check, rather than "I didn't see one."

The order was: a **control run** against the still-weak accounts, then fix → attack → fix →
attack, one change at a time.

## R0: control run, nothing fixed yet

```bash
GetUserSPNs.py "ad.bluegillbass.lab/jpike:<password>" -dc-ip 10.10.60.10 -request -outputfile r0.hash
hashcat -m 13100 r0.hash wl.txt
```

The same result as last time, from a different starting account: `svc-docmgmt`'s ticket came
back RC4 and cracked to `Summer2024!` in zero seconds. The Kerberoast rule (100200) and the
honeypot (100201) both fired, naming `jpike` from `10.10.50.10`.

What *didn't* fire mattered too. Last time the AS-REP rule (100202) fired during the
Kerberoast, because I was logging in as an account with pre-auth off. With `jpike` it stayed
quiet. That confirms the old alert was a side effect of my shortcut, not a real detection of
the Kerberoast.

The control run showed me two things I hadn't noticed before:

- **Impacket leaves a fingerprint on a 2026 domain.** Every run as `jpike` produced a failed
  pre-auth event (4771, status `0xE`, "encryption type not supported") immediately followed by
  a successful logon ticket. Impacket asks for an RC4 ticket first. `jpike` is AES-only by
  default after Microsoft's 2026 changes, so the DC says no, and Impacket quietly retries with
  AES. A normal Windows client asks for AES from the start. A `0xE` failure followed by a
  success from the same address looks like attack tooling to me. I haven't checked how often
  real clients produce it, though, so for now it's a hunting lead, not a rule.
- **The honeypot has a tell.** `GetUserSPNs` prints each account's last logon. My real service
  account showed a date. The decoy showed `<never>`. A careful attacker could reasonably skip
  an SPN account that has never logged on, and then the honeypot never fires. The usual fix
  is to have the decoy log on now and then so it looks alive. I haven't built that yet.

## R1: AES only, weak password unchanged

After the first fix, `svc-docmgmt` only accepts AES. Same attack, but this time cracked with
hashcat mode 19700, which is the AES256 version of the same attack:

```bash
GetUserSPNs.py "ad.bluegillbass.lab/jpike:<password>" -dc-ip 10.10.60.10 -request -outputfile r1.hash
hashcat -m 19700 r1.hash wl.txt
```

The ticket came back as `$krb5tgs$18$`, AES256, so the fix had done what it says. And:

```
$krb5tgs$18$svc-docmgmt$AD.BLUEGILLBASS.LAB$...:Summer2024!
Status...........: Exhausted
Recovered........: 1/2 (50.00%) Digests
```

**It still cracked.** "Exhausted" only refers to the honeypot's ticket, which has a random
password. `svc-docmgmt` fell in about a second.

AES does make cracking much slower. Each guess costs thousands of rounds of hashing instead
of one. hashcat reported 64 guesses a second against 28,309 for RC4, though on a 7-word list
those numbers are mostly noise. But slower doesn't help when the password is near the top of
every wordlist. Against `Summer2024!`, slow is still instant.

Now the alerts:

```
rule 100201 (level 14): Honeypot SPN: service ticket for decoy svc-ediscovery
requested by jpike@AD.BLUEGILLBASS.LAB from ::ffff:10.10.50.10 (enc 0x12)
```

That's the only one. **Rule 100200 stayed silent while the attack succeeded.**

I wanted to prove the DC had actually seen the request and the rule simply ignored it, so I
pulled the raw events on DC01:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddMinutes(-10)} |
  ForEach-Object { $d = ([xml]$_.ToXml()).Event.EventData.Data
    [pscustomobject]@{ Time = $_.TimeCreated
      Svc = ($d | Where-Object Name -eq 'ServiceName').'#text'
      Enc = ($d | Where-Object Name -eq 'TicketEncryptionType').'#text'
      Ip  = ($d | Where-Object Name -eq 'IpAddress').'#text' } } |
  Where-Object Svc -like 'svc-*'
```

```
Time                  Svc            Enc  Ip
12/18/2026 1:29:45 PM svc-docmgmt    0x12 ::ffff:10.10.50.10   <- R1, AES
12/18/2026 1:29:45 PM svc-ediscovery 0x12 ::ffff:10.10.50.10
12/18/2026 1:22:40 PM svc-docmgmt    0x17 ::ffff:10.10.50.10   <- R0, RC4
12/18/2026 1:22:39 PM svc-ediscovery 0x12 ::ffff:10.10.50.10
```

That table is the whole lesson in four lines. Same attacker, same target, same password,
seven minutes apart. The only thing that changed is `0x17` → `0x12`, and that one field
decides whether my Kerberoast rule fires. **The fix moved the attack out of the detection's
view without stopping it.**

## R2: AES only, random password

After the second fix (a 32-character random password), the same attack:

```
Status...........: Exhausted
Recovered........: 0/2 (0.00%) Digests
```

Nothing cracked. The SIEM again showed only the honeypot alert. One extra detail from the
attacker's side: the LDAP listing now showed `svc-docmgmt`'s *password last set* as a few
minutes ago. An attacker who sees a service account's password change mid-intrusion can
reasonably guess someone has noticed them. Defensive actions are visible to the attacker too.

## R3: AS-REP roasting against the fixed account

With pre-auth back on, I ran the exact same unauthenticated command as the first exercise:

```bash
GetNPUsers.py ad.bluegillbass.lab/ -dc-ip 10.10.60.10 -usersfile users.txt \
    -request -format hashcat -no-pass -outputfile r3.hash
```

```
[-] User svc-scanrecords doesn't have UF_DONT_REQUIRE_PREAUTH set
[-] User svc-docmgmt doesn't have UF_DONT_REQUIRE_PREAUTH set
[-] User fbluegill doesn't have UF_DONT_REQUIRE_PREAUTH set
...
```

No hash. Then, logged in as `jpike`, I asked the directory directly which accounts have
pre-auth off. That's an LDAP search, which any user can run:

```bash
GetNPUsers.py "ad.bluegillbass.lab/jpike:<password>" -dc-ip 10.10.60.10
No entries found!
```

So the fix works. Two things about it surprised me.

**The failed attack left no trace on the DC.** I expected the refused requests to show up as
failed pre-auth events (4771). There was nothing: no 4768, no 4771, no alert of any level
in Wazuh, for any of the names I tried. The DC turned them away without logging anything
under my audit policy. The only place that traffic exists is the firewall's own log, and I
don't ship the firewall's *allowed* traffic to the SIEM.

That's the opposite of the Kerberoast. A fixed Kerberoast target still gets requested, so the
honeypot still catches the attempt. A fixed AS-REP target simply refuses, and refusals here
aren't logged. That's fine when the attack fails, but it means my AS-REP detection only exists
while the weakness exists.

**The fix doesn't stop enumeration.** Every "doesn't have UF_DONT_REQUIRE_PREAUTH set"
message is the DC confirming *that account exists*. A name that doesn't exist gets a different
error. So with no credentials at all, I confirmed five real account names, including
`administrator` and both founding partners. Turning pre-auth back on closes the roast, not the
reconnaissance.

**A correction to the first write-up:** I said `svc-scanrecords`' AS-REP hash didn't crack
and treated that as a good outcome. The weak password I'd set was in my wordlist. The only
thing that saved it was the AES encryption type and my version of hashcat lacking a mode for
it. Current hashcat has modes for exactly this hash (32100 and 32200), so with a newer version
and that wordlist it would have fallen. "Not cracked" was luck, not strength.

## What worked, what didn't

| Run | State | Attack result | 100200 (RC4) | 100201 (honeypot) | 100202 (AS-REP) |
|---|---|---|---|---|---|
| R0 | weak | Kerberoast cracked, 0 s | ✅ | ✅ | — |
| R1 | AES only, weak password | **Kerberoast cracked**, ~1 s | ❌ **silent** | ✅ | — |
| R2 | AES + random password | not cracked | ❌ | ✅ | — |
| R3 | pre-auth on + random password | no hash returned | — | — | ❌ nothing to see |

The honeypot was the only detection that fired in every Kerberoast run, weak or hardened. That
was the reason I built it, and this exercise is the first time I've seen it prove itself
rather than just argued for it.

## What this taught me, as a CTI analyst

- **"Use AES" is not a fix for Kerberoasting.** It's a speed bump. The actual fix is a
  password no one can guess, ideally a managed (gMSA) password that nobody ever types.
  If I read a report that a victim "enforced AES on service accounts," I now know that tells
  me nothing about whether their service accounts were roastable.
- **Hardening can blind a detection.** The RC4 rule was a good rule on the day it was written. One
  sensible fix made it irrelevant without anyone touching the rule. Detections depend on the
  environment, and changing the environment can silently change what a rule covers.
- **Deception controls don't care about crypto.** The honeypot keys on *which account* was
  requested, not how the ticket was encrypted, so it kept working through every change. It
  has its own weakness (that `<never>` last logon), but it's a different weakness from the
  signature rule's, which is why the two together are worth more than either alone.
- **A failed attack can be invisible.** The fixed AS-REP account refused the attacker and
  logged nothing. When I read "no evidence of AS-REP roasting" in an incident report, I'll
  want to know whether the accounts were already fixed and what the firewall saw.
- **Write the prediction down first.** The R1 prediction held, but having it written down beforehand
  is what made the R3 surprise (no log at all) stand out instead of getting explained away.

## Honest gaps

- The firewall's record of the allowed attack traffic stays on the firewall. I didn't collect
  it centrally, and for the fixed AS-REP account it's the only evidence there is.
- Changing an account's encryption types (in either direction) isn't audited in my lab, so the
  creation of the RC4 weakness itself was invisible (see the hardening write-up).
- The Impacket "RC4 refused, then AES" fingerprint is one observation from one tool. It needs
  testing against normal clients before it's a rule.
- The honeypot's `<never>` last logon is still a tell.
- My crack timings come from a 7-word list. They prove "cracked" vs "not cracked," not speed.

The firewall rule is back off, and both accounts are in their scripted hardened state.
