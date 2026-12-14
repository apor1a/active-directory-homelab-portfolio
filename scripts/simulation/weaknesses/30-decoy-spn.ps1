<#
Converges the honeypot SPN account in data/weaknesses.psd1 (detection decoy for
Wazuh rule 100201): SPN, AES only, a random password set once and never shown.
No state switch: the decoy stays in place through both weakness states.
Run on a DC:  .\30-decoy-spn.ps1 [-WhatIf] [-Server DC02]
Notes: docs/detections.md
#>
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
[CmdletBinding(SupportsShouldProcess)]
param([string]$Server = $env:COMPUTERNAME)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
Import-Module (Join-Path $PSScriptRoot 'lib\LabWeakness.psm1') -Force
$a = (Import-LabWeakness).Decoy

# A duplicate SPN breaks Kerberos for both owners, so refuse rather than add it.
$owners = @(Get-ADObject -LDAPFilter "(servicePrincipalName=$($a.Spn))" | Where-Object { $_.Name -ne $a.Sam })
if ($owners) { throw "SPN $($a.Spn) is already on $($owners.DistinguishedName -join ', '). Nothing was changed." }

$r = Sync-LabWeaknessAccount -Cmdlet $PSCmdlet -Account $a -State Decoy -Server $Server `
    -Properties 'servicePrincipalName', 'msDS-SupportedEncryptionTypes'
if (-not $r) { return }
$u = $r.User; $did = $r.Did

if (@($u.servicePrincipalName) -notcontains $a.Spn -and $PSCmdlet.ShouldProcess($u.DistinguishedName, "Add SPN $($a.Spn)")) {
    Set-ADUser -Identity $u.ObjectGUID -ServicePrincipalNames @{ Add = $a.Spn }
    $did.Add("SPN $($a.Spn)")
}

$have = $u.'msDS-SupportedEncryptionTypes'
if ($have -ne $a.EncryptionTypes -and
    $PSCmdlet.ShouldProcess($u.DistinguishedName, "Set msDS-SupportedEncryptionTypes $($a.EncryptionTypes) (is $(if ($null -eq $have) { 'unset' } else { $have }))")) {
    Set-ADUser -Identity $u.ObjectGUID -Replace @{ 'msDS-SupportedEncryptionTypes' = $a.EncryptionTypes }
    $did.Add("encryption types $($a.EncryptionTypes)")
}

if ($did.Count) { Write-Host "$($a.Sam) (decoy): $($did -join '; ')." } else { Write-Host "$($a.Sam) (decoy) - no change." }
