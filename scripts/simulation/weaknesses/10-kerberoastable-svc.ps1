<#
Converges the Kerberoasting account in data/weaknesses.psd1 (T1558.003).
Weak: SPN, RC4-only, the operator's weak password. Hardened: same SPN, AES only,
a fresh random password. Needs $env:LAB_WEAK_SVC_PASSWORD in both states.
Run on a DC:  .\10-kerberoastable-svc.ps1 -State Weak|Hardened [-WhatIf] [-Server DC02]
Before Weak: confirm a DC backup exists. Detections: docs/kerberoasting-asrep-exercise.md
#>
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][ValidateSet('Weak', 'Hardened')][string]$State, [string]$Server = $env:COMPUTERNAME)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
Import-Module (Join-Path $PSScriptRoot 'lib\LabWeakness.psm1') -Force
$a = (Import-LabWeakness).Kerberoast
$want = $a[$State]
$weak = Get-LabWeakPassword -EnvName $a.PasswordEnv

# A duplicate SPN breaks Kerberos for both owners, so refuse rather than add it.
$owners = @(Get-ADObject -LDAPFilter "(servicePrincipalName=$($a.Spn))" | Where-Object { $_.Name -ne $a.Sam })
if ($owners) { throw "SPN $($a.Spn) is already on $($owners.DistinguishedName -join ', '). Nothing was changed." }

$r = Sync-LabWeaknessAccount -Cmdlet $PSCmdlet -Account $a -State $State -Server $Server -WeakPassword $weak `
    -Properties 'servicePrincipalName', 'msDS-SupportedEncryptionTypes'
if (-not $r) { return }
$u = $r.User; $did = $r.Did

if (@($u.servicePrincipalName) -notcontains $a.Spn -and $PSCmdlet.ShouldProcess($u.DistinguishedName, "Add SPN $($a.Spn)")) {
    Set-ADUser -Identity $u.ObjectGUID -ServicePrincipalNames @{ Add = $a.Spn }
    $did.Add("SPN $($a.Spn)")
}

# Set-ADUser -KerberosEncryptionType writes the same attribute by name; the
# integer is used here so the value in the data file is exactly what AD stores.
$have = $u.'msDS-SupportedEncryptionTypes'
if ($have -ne $want.EncryptionTypes -and
    $PSCmdlet.ShouldProcess($u.DistinguishedName, "Set msDS-SupportedEncryptionTypes $($want.EncryptionTypes) (is $(if ($null -eq $have) { 'unset' } else { $have }))")) {
    Set-ADUser -Identity $u.ObjectGUID -Replace @{ 'msDS-SupportedEncryptionTypes' = $want.EncryptionTypes }
    $did.Add("encryption types $($want.EncryptionTypes)")
}

if ($did.Count) { Write-Host "$($a.Sam) ($State): $($did -join '; ')." } else { Write-Host "$($a.Sam) ($State) - no change." }
