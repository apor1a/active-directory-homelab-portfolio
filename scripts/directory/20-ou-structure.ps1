<#
Builds the OU tree in data/directory.psd1, parents first, each protected from
accidental deletion. Converges: creates missing OUs, re-protects unprotected ones.
Run on a DC:  .\20-ou-structure.ps1 [-WhatIf] [-Server DC02]
Check with:   .\99-verify-directory.ps1
#>
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
[CmdletBinding(SupportsShouldProcess)]
param([string]$Server = $env:COMPUTERNAME)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
Import-Module (Join-Path $PSScriptRoot 'lib\LabDirectory.psm1') -Force
$dir = Import-LabDirectory

foreach ($ou in $dir.OUs) {
    $existing = Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$($ou.DN)'" -Properties ProtectedFromAccidentalDeletion
    if (-not $existing) {
        if ($PSCmdlet.ShouldProcess($ou.DN, 'Create OU')) {
            New-ADOrganizationalUnit -Name $ou.Name -Path $ou.ParentDN -ProtectedFromAccidentalDeletion $true
            Write-Host "Created $($ou.DN)."
        }
    } elseif (-not $existing.ProtectedFromAccidentalDeletion) {
        if ($PSCmdlet.ShouldProcess($ou.DN, 'Protect from accidental deletion')) {
            Set-ADOrganizationalUnit -Identity $ou.DN -ProtectedFromAccidentalDeletion $true
            Write-Host "Protected $($ou.DN)."
        }
    } else {
        Write-Host "$($ou.DN) - no change."
    }
}
