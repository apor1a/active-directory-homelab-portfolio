# Exercise: Hardening the Roastable Accounts

At the end of the [Kerberoasting and AS-REP roasting exercise](kerberoasting-asrep-exercise.md)
I had two weak accounts, three detections that worked, and a prediction I hadn't tested yet.
This write-up covers the fix. The [re-attack write-up](reattack.md) covers what happened
when I ran the same attacks against the fixed accounts.

I did every change by hand in PowerShell on the domain controller, even though the
"hardened" state was already written as a script. I wanted to understand each change
before trusting a script to make it, and I wanted to see whether my manual fix and the
script agreed. (They did. That's at the end.)

> Everything here is synthetic. The domain reads as `ad.bluegillbass.lab`, the accounts belong
> to a fictional law firm, and the lab runs in its own isolated network zones. See the
> [README](../README.md).

## What needed fixing

| Account | The problem | The fix |
|---|---|---|
| `svc-docmgmt` | SPN, RC4 forced on, weak password | AES only, then a long random password |
| `svc-scanrecords` | Kerberos pre-authentication turned off, weak password | Pre-auth back on, long random password |
| `svc-ediscovery` | The honeypot. Not a problem | Left alone, on purpose |

I split the `svc-docmgmt` fix into **two separate changes with an attack in between**. Most
hardening guides list "use AES" and "use a strong password" together, as if they were one
fix. I wanted to know which one actually stops the attack, and what each one does to my
detections. That turned out to be the most useful decision of the day.

## Before touching anything: a new foothold

Last time I ran the Kerberoast as `svc-scanrecords`, the account I'd just AS-REP roasted.
Looking back, that was a cheat. The AS-REP hash never cracked, so a real attacker would
never have had that password. And the fix rotates that password anyway, so the re-attack
needed a different account.

So I used a plain **assumed breach**: one ordinary user, `jpike`, a Legal associate, standing
in for someone who clicked a phishing link. Kerberoasting only needs *a* valid domain account,
and assumed breach is the honest way to say "I'm starting from here."

That ran into a real-world problem straight away. `jpike`'s password had **expired**. All 56
of my synthetic users were created in October, the domain's maximum password age is 42 days,
and nobody has logged in as them since. A lab domain ages just like a real one. I reset one
account and left the rest expired:

```powershell
Get-ADUser jpike -Properties PasswordExpired, PasswordLastSet
Set-ADAccountPassword jpike -Reset -NewPassword (Read-Host -AsSecureString 'new password')
Get-ADUser jpike -Properties PasswordExpired, PasswordLastSet -Server DC02
```

`-Reset` is the admin path: it sets a password without knowing the old one. The last line
reads the result back from the *second* DC, which I made a habit for every change. A change
on one DC isn't done until the other one has it.

I fumbled the first attempt. I typed the password I wanted *as the prompt text* of
`Read-Host`. The argument is the label PowerShell shows, not the value. It's harmless,
but that label then got recorded in my session transcript.

## Fix 1: AES only (and nothing else)

```powershell
Set-ADUser svc-docmgmt -KerberosEncryptionType AES128, AES256
Get-ADUser svc-docmgmt -Properties msDS-SupportedEncryptionTypes -Server DC02
```

`msDS-SupportedEncryptionTypes` is a bitmask: RC4 is 4, AES128 is 8, AES256 is 16. So the
value should go from **4** to **24**. My staging script writes the integer directly. Here I
used the named flags, which is what an admin would actually type. Same attribute, two ways
to write it.

**The second DC still said 4.** I'd read it back maybe two seconds after the change. Within
a site, a DC waits about 15 seconds before telling its partners about a change, so I'd simply
beaten replication. The right tool for "did my change replicate, and from where" is the
replication metadata, not a re-read:

```powershell
Get-ADReplicationAttributeMetadata -Object (Get-ADUser svc-docmgmt) -Server DC02 `
    -Attribute msDS-SupportedEncryptionTypes |
  Select-Object AttributeValue, Version, LastOriginatingChangeTime, LastOriginatingChangeDirectoryServerIdentity
```

That shows the value, a version number that goes up with each change, and which DC made the
change. A few seconds later it said 24, originating from DC01.

I deliberately **left the weak password in place** here. Then I re-ran the Kerberoast. That
result is in the re-attack write-up, and it's the headline of the whole project.

## Fix 2: rotate the password

```powershell
Import-Module .\lib\LabWeakness.psm1
Set-ADAccountPassword svc-docmgmt -Reset `
    -NewPassword (ConvertTo-SecureString (New-LabRandomPassword) -AsPlainText -Force)
```

`New-LabRandomPassword` is a helper from my weakness scripts that returns 32 random
characters. I never see the password and it isn't stored anywhere, which is the point. A
service account's password is something no human should know. In a real environment this
account would become a **group Managed Service Account (gMSA)**, where the domain generates
and rotates the password on its own and nobody ever types it. I didn't do the gMSA
migration today. It's the real fix, though, and I'd lead with it in a recommendation.

## Fix 3: turn pre-authentication back on

```powershell
Set-ADAccountControl svc-scanrecords -DoesNotRequirePreAuth $false
Set-ADAccountPassword svc-scanrecords -Reset `
    -NewPassword (ConvertTo-SecureString (New-LabRandomPassword) -AsPlainText -Force)
```

"Doesn't require pre-auth" is one bit (`0x400000`) inside `userAccountControl`, an attribute
that packs about twenty account settings into one number. `Set-ADAccountControl` flips just
that bit. You *can* write the whole attribute with `Set-ADUser -Replace`, but then you have to
get every other flag right too. A typo there could disable the account or mark the password as
never required. The targeted cmdlet is the idiomatic choice.

## What the SIEM saw of my own changes

I watched Wazuh while I made each change, because an administrator changing security settings
on service accounts is itself something a SOC should see.

| My change | Event | In the SIEM? |
|---|---|---|
| Reset `jpike`'s password | 4738 "user account changed" | Yes |
| `svc-docmgmt` → AES only | — | **No** |
| `svc-docmgmt` password reset | 4738 | Yes |
| `svc-scanrecords` pre-auth on, password reset | 4738 ×2 | Yes |

Two findings:

**1. The pre-auth change is readable in the event, if you know the encoding.** The 4738
showed `OldUacValue 0x10210` → `NewUacValue 0x210`. Those aren't the LDAP numbers I'd been
using. The event uses the SAM protocol's flag values
([MS-SAMR 2.2.1.12](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/b10cfda1-f24f-441b-8f43-80cb93e786ec)),
where `0x10` is a normal account, `0x200` is "password never expires" and `0x10000` is
"don't require pre-authentication." So `0x10210` → `0x210` literally says "pre-auth
requirement switched back on."
Run it backwards and it's a detection idea: **a 4738 that *adds* `0x10000` is the moment
someone creates an AS-REP-roastable account**, long before anyone roasts it.

**2. The encryption-type change was invisible.** Changing `msDS-SupportedEncryptionTypes`
produced no 4738 at all. That attribute isn't one 4738 reports on, and the event that would
catch it (5136, directory service changes) isn't in my audit policy. Which means the
*original* weakness, someone adding an RC4 exception to a service account, would also have
been invisible. In the attack write-up I said an RC4 Kerberoast on a 2026 domain implies
"a specific, deliberate misconfiguration." True, but I couldn't have seen that
misconfiguration being made. That's a gap I'd close next.

## Did my manual fix match the script?

The whole repo runs on the rule that every change is a script you can re-run. So the final
check was to run the scripted "hardened" state on top of my hand-made changes and see whether
it wanted to change anything:

```powershell
.\10-kerberoastable-svc.ps1 -State Hardened -WhatIf
.\10-kerberoastable-svc.ps1 -State Hardened
.\20-asrep-user.ps1 -State Hardened -WhatIf
.\20-asrep-user.ps1 -State Hardened
```

```
svc-docmgmt (Hardened) - no change.
svc-scanrecords (Hardened) - no change.
```

"No change" is exactly what I wanted to see. My manual fix and the script describe the same
end state, so the script is a trustworthy record of the fix and I can re-apply it after any
rebuild.

One side effect: the hardened script checks that the *old* weak password no longer works by
trying to log in with it. That produced a failed logon (4625) for each account, from the DC
itself, right after the fix. That's expected, but if I'd been triaging alerts cold, "failed
logons for the service accounts we just fixed" would have looked alarming. Knowing what your
own tooling generates is part of reading the logs.

## Things that went wrong (and what I took from them)

- **My session transcript died early.** I started `Start-Transcript` to record every command
  for this write-up. Later I pasted a block of *output* back into the console by accident,
  and PowerShell tried to run every line of it as a command (`Name : svc-docmgmt` → "not
  recognized"). The transcript ends right there, with no end marker, which means the
  PowerShell session itself ended. I didn't notice, kept working in a fresh session, and only
  found out when `Stop-Transcript` told me nothing was being recorded. Everything after that
  point I rebuilt from my console scrollback and the SIEM's timestamps. Lesson: if a recording
  matters, check that it's still growing before you rely on it.
- **Pasting a prompt is dangerous.** One paste started with `PS C:\Users\Administrator>`. In
  PowerShell, `PS` is an alias for `Get-Process` and `>` is a file redirect, so that line
  is a real command. It failed harmlessly, but on a DC I'd rather not find that out by
  accident.
- **Replication is not instant.** Reading back from the second DC two seconds after a change
  shows the old value. Check the metadata, don't panic.

## Summary

| Fix | How | Verified | SIEM saw it |
|---|---|---|---|
| `svc-docmgmt` AES only | `Set-ADUser -KerberosEncryptionType AES128, AES256` (4 → 24) | Both DCs, replication metadata | **No** |
| `svc-docmgmt` new password | `Set-ADAccountPassword -Reset`, 32 random chars | `pwdLastSet` updated | Yes (4738) |
| `svc-scanrecords` pre-auth on + new password | `Set-ADAccountControl`, `Set-ADAccountPassword -Reset` | Both DCs | Yes (4738, flag change visible) |
| Scripts agree | `-State Hardened` | "no change" on both | — |

What each fix actually did to the attacks is in the [re-attack write-up](reattack.md).
