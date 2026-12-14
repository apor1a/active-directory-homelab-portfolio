<#
Moves member computers into the OUs listed under Computers in data/directory.psd1.
Runs on a DC so it needs no second hop. A computer not yet joined is reported, not
an error. Run after 20-ou-structure.ps1 and after joining (17-join-ms01.ps1).
Run on a DC:  .\25-computer-placement.ps1 [-WhatIf] [-Server DC02]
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

foreach ($c in $dir.Computers) {
    $computer = Get-ADComputer -Filter "Name -eq '$($c.Name)'"
    if (-not $computer) {
        Write-Warning "$($c.Name) has no computer object; join it to the domain, then re-run."
        continue
    }
    $parentDN = ($computer.DistinguishedName -split '(?<!\\),', 2)[1]
    if ($parentDN -eq $c.OUDN) {
        Write-Host "$($c.Name) is in $($c.OUDN) - no change."
    } elseif ($PSCmdlet.ShouldProcess($computer.DistinguishedName, "Move to $($c.OUDN)")) {
        Move-ADObject -Identity $computer.DistinguishedName -TargetPath $c.OUDN
        Write-Host "Moved $($c.Name) from $parentDN to $($c.OUDN)."
    }
}
