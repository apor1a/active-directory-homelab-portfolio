<#
Converges data/staff.csv into AD: each user exists, sits in its department OU,
has the CSV's attributes, has a password, is enabled, and is in SG-<Dept>.
All users share one password: $env:DEFAULT_USER_PASSWORD, else prompted twice.
Run on a DC after 20 and 30:  .\40-users-import.ps1 [-WhatIf] [-Server DC02]
Check with: .\99-verify-directory.ps1. Rationale: the private working repo
#>
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '',
    Justification = 'Lab password supplied by the operator via env var or prompt; never stored in the repo.')]
[CmdletBinding(SupportsShouldProcess)]
param([string]$Server = $env:COMPUTERNAME)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
Import-Module (Join-Path $PSScriptRoot 'lib\LabDirectory.psm1') -Force
$dir = Import-LabDirectory

# --- Preconditions: every target OU and group exists -------------------------
$groupDN = @{}
foreach ($g in $dir.Groups) { $groupDN[$g.Name] = $g.DN }
$missing = @()
foreach ($ouDN in ($dir.Staff.OUDN | Sort-Object -Unique)) {
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDN'")) { $missing += $ouDN }
}
foreach ($name in ($dir.Staff.Group | Sort-Object -Unique)) {
    if (-not (Get-ADGroup -Filter "DistinguishedName -eq '$($groupDN[$name])'")) { $missing += $groupDN[$name] }
}
if ($missing) {
    $msg = "Missing (run 20 and 30 first):`n  " + ($missing -join "`n  ")
    if ($WhatIfPreference) { Write-Warning $msg } else { throw $msg }
}

# --- Password: obtain once, check against domain policy before any write -----
if ($env:DEFAULT_USER_PASSWORD) {
    $plain = $env:DEFAULT_USER_PASSWORD
} else {
    $a = Read-Host -AsSecureString -Prompt 'Default password for the synthetic users'
    $b = Read-Host -AsSecureString -Prompt 'Confirm'
    $toPlain = {
        param($s)
        $p = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
        try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($p) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p) }
    }
    $plain = & $toPlain $a
    if ($plain -cne (& $toPlain $b)) { throw 'Passwords do not match. Nothing was changed.' }
}
$policy = Get-ADDefaultDomainPasswordPolicy
$problems = @()
if ($plain.Length -lt $policy.MinPasswordLength) { $problems += "shorter than the domain minimum of $($policy.MinPasswordLength)" }
if ($policy.ComplexityEnabled) {
    $classes = @('[A-Z]', '[a-z]', '[0-9]', '[^A-Za-z0-9]' | Where-Object { $plain -cmatch $_ }).Count
    if ($classes -lt 3) { $problems += 'needs 3 of: uppercase, lowercase, digit, symbol' }
    # Complexity also rejects a password containing the account name, or any
    # 3+ character token of the display name.
    foreach ($s in $dir.Staff) {
        $tokens = @($s.Sam) + ($s.Name -split '[\s,.\-_#]' | Where-Object { $_.Length -ge 3 })
        $hit = $tokens | Where-Object { $plain.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1
        if ($hit) { $problems += "contains '$hit', which complexity rejects for $($s.Sam)" }
    }
}
if ($problems) { throw ("Password fails domain policy; nothing was changed:`n  " + ($problems -join "`n  ")) }
$password = ConvertTo-SecureString $plain -AsPlainText -Force
Remove-Variable plain

# --- Converge each user -------------------------------------------------------
# Membership is read from the user's own memberOf, re-read after any move: a
# group's member list cached up front holds DNs that a move makes stale.
$props = 'GivenName', 'Surname', 'DisplayName', 'Department', 'Title', 'UserPrincipalName', 'pwdLastSet', 'Enabled', 'memberOf'
$count = @{ created = 0; changed = 0; unchanged = 0 }
foreach ($s in $dir.Staff) {
    $did = @()
    $u = Get-ADUser -Filter "SamAccountName -eq '$($s.Sam)'" -Properties $props

    if (-not $u) {
        if (-not $PSCmdlet.ShouldProcess("$($s.Sam) in $($s.OUDN)", 'Create user, set password, enable, add to group')) { continue }
        # Created disabled with no password; each later step is checked on its own.
        $u = New-ADUser -Name $s.Name -SamAccountName $s.Sam -UserPrincipalName $s.UPN `
            -GivenName $s.GivenName -Surname $s.Surname -DisplayName $s.Name `
            -Department $s.Department -Title $s.Title -Path $s.OUDN -Enabled $false -PassThru
        $u = Get-ADUser -Identity $u.ObjectGUID -Properties $props
        $did += 'created'
    }

    $parentDN = ($u.DistinguishedName -split '(?<!\\),', 2)[1]
    if ($parentDN -ne $s.OUDN -and $PSCmdlet.ShouldProcess($u.DistinguishedName, "Move to $($s.OUDN)")) {
        $u = Move-ADObject -Identity $u.DistinguishedName -TargetPath $s.OUDN -PassThru
        $u = Get-ADUser -Identity $u.ObjectGUID -Properties $props
        $did += "moved from $parentDN"
    }

    if ($u.Name -cne $s.Name -and $PSCmdlet.ShouldProcess($u.DistinguishedName, "Rename to '$($s.Name)'")) {
        Rename-ADObject -Identity $u.DistinguishedName -NewName $s.Name
        $u = Get-ADUser -Identity $u.ObjectGUID -Properties $props
        $did += 'renamed'
    }

    $want = @{ GivenName = $s.GivenName; Surname = $s.Surname; DisplayName = $s.Name
               Department = $s.Department; Title = $s.Title; UserPrincipalName = $s.UPN }
    $set = @{}
    foreach ($k in $want.Keys) { if ($u.$k -cne $want[$k]) { $set[$k] = $want[$k] } }
    if ($set.Count -and $PSCmdlet.ShouldProcess($u.DistinguishedName, "Set $($set.Keys -join ', ')")) {
        Set-ADUser -Identity $u.ObjectGUID @set
        $did += "set $($set.Keys -join ',')"
    }

    if ($u.pwdLastSet -eq 0 -and $PSCmdlet.ShouldProcess($u.DistinguishedName, 'Set password')) {
        Set-ADAccountPassword -Identity $u.ObjectGUID -Reset -NewPassword $password
        $did += 'password set'
    }

    if (-not $u.Enabled -and $PSCmdlet.ShouldProcess($u.DistinguishedName, 'Enable account')) {
        Enable-ADAccount -Identity $u.ObjectGUID
        $did += 'enabled'
    }

    if (@($u.memberOf) -notcontains $groupDN[$s.Group] -and
        $PSCmdlet.ShouldProcess($groupDN[$s.Group], "Add member $($s.Sam)")) {
        Add-ADGroupMember -Identity $groupDN[$s.Group] -Members $u.ObjectGUID
        $did += "added to $($s.Group)"
    }

    if (-not $did) { $count.unchanged++; Write-Host "$($s.Sam) - no change." }
    else {
        if ($did[0] -eq 'created') { $count.created++ } else { $count.changed++ }
        Write-Host "$($s.Sam): $($did -join '; ')."
    }
}
Write-Host "`n$($dir.Staff.Count) users: $($count.created) created, $($count.changed) changed, $($count.unchanged) no change."
