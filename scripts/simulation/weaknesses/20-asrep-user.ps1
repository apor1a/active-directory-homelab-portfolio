<#
Converges the AS-REP roasting account in data/weaknesses.psd1 (T1558.004).
Weak: pre-authentication off, the operator's weak password. Hardened:
pre-authentication on, a fresh random password. Needs $env:LAB_WEAK_ASREP_PASSWORD.
Run on a DC:  .\20-asrep-user.ps1 -State Weak|Hardened [-WhatIf] [-Server DC02]
Before Weak: confirm a DC backup exists. Detections: docs/kerberoasting-asrep-exercise.md
#>
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][ValidateSet('Weak', 'Hardened')][string]$State, [string]$Server = $env:COMPUTERNAME)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
Import-Module (Join-Path $PSScriptRoot 'lib\LabWeakness.psm1') -Force
$a = (Import-LabWeakness).AsRep
$want = $a[$State]
$weak = Get-LabWeakPassword -EnvName $a.PasswordEnv

$r = Sync-LabWeaknessAccount -Cmdlet $PSCmdlet -Account $a -State $State -Server $Server -WeakPassword $weak `
    -Properties 'DoesNotRequirePreAuth'
if (-not $r) { return }
$u = $r.User; $did = $r.Did

# DONT_REQ_PREAUTH is bit 0x400000 of userAccountControl; Set-ADAccountControl
# flips just that bit, where a raw -Replace would rewrite every flag.
if ([bool]$u.DoesNotRequirePreAuth -ne $want.DoesNotRequirePreAuth -and
    $PSCmdlet.ShouldProcess($u.DistinguishedName, "Set DoesNotRequirePreAuth $($want.DoesNotRequirePreAuth)")) {
    Set-ADAccountControl -Identity $u.ObjectGUID -DoesNotRequirePreAuth $want.DoesNotRequirePreAuth
    $did.Add("DoesNotRequirePreAuth $($want.DoesNotRequirePreAuth)")
}

if ($did.Count) { Write-Host "$($a.Sam) ($State): $($did -join '; ')." } else { Write-Host "$($a.Sam) ($State) - no change." }
