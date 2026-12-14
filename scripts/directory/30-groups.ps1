<#
Creates the Global Security groups in data/directory.psd1 inside the Groups OU,
and converges their descriptions. Run after 20-ou-structure.ps1.
Run on a DC:  .\30-groups.ps1 [-WhatIf] [-Server DC02]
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

if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$($dir.GroupsOUDN)'")) {
    if ($WhatIfPreference) { Write-Warning "$($dir.GroupsOUDN) does not exist yet; showing creates only." }
    else { throw "$($dir.GroupsOUDN) does not exist. Run 20-ou-structure.ps1 first." }
}

foreach ($g in $dir.Groups) {
    # Matched on DN, not Name: a same-named group elsewhere in the domain is not this one.
    $existing = Get-ADGroup -Filter "DistinguishedName -eq '$($g.DN)'" -Properties Description
    if (-not $existing) {
        if ($PSCmdlet.ShouldProcess($g.DN, 'Create Global Security group')) {
            New-ADGroup -Name $g.Name -SamAccountName $g.Name -GroupCategory Security -GroupScope Global `
                -Path $dir.GroupsOUDN -Description $g.Description
            Write-Host "Created $($g.Name)."
        }
    } elseif ($existing.Description -cne $g.Description) {
        if ($PSCmdlet.ShouldProcess($g.DN, "Set description to '$($g.Description)'")) {
            Set-ADGroup -Identity $g.DN -Description $g.Description
            Write-Host "Updated description of $($g.Name)."
        }
    } else {
        Write-Host "$($g.Name) - no change."
    }
}
