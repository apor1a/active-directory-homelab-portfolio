<#
Read-only check of live AD against data/directory.psd1 and staff.csv; output is
pipeline text, so | Select-String FAIL works.
This, not a script's own output, is what says 20/25/30/40 worked. Exit 1 on FAIL.
Run on a DC:  .\99-verify-directory.ps1 [-Server DC02]
Run against both DCs after a change to prove it replicated.
#>
#Requires -Modules ActiveDirectory
[CmdletBinding()]
param([string]$Server = $env:COMPUTERNAME)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
Import-Module (Join-Path $PSScriptRoot 'lib\LabDirectory.psm1') -Force
$dir = Import-LabDirectory

$script:n = @{ PASS = 0; FAIL = 0; WARN = 0 }
function Out-Check([bool]$ok, [string]$msg, [string]$level = 'FAIL') {
    $l = if ($ok) { 'PASS' } else { $level }
    $script:n[$l]++
    Write-Output ('{0,-5} {1}' -f $l, $msg)
}
Write-Output "Checking against $Server"

# --- OUs ----------------------------------------------------------------------
foreach ($ou in $dir.OUs) {
    $o = Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$($ou.DN)'" -Properties ProtectedFromAccidentalDeletion
    Out-Check ([bool]$o -and $o.ProtectedFromAccidentalDeletion) "OU $($ou.DN) exists and is protected"
}

# --- Groups -------------------------------------------------------------------
$groups = @{}
foreach ($g in $dir.Groups) {
    $o = Get-ADGroup -Filter "DistinguishedName -eq '$($g.DN)'" -Properties Description, member
    $groups[$g.Name] = $o
    Out-Check ([bool]$o -and $o.GroupScope -eq 'Global' -and $o.GroupCategory -eq 'Security' -and $o.Description -ceq $g.Description) `
        "group $($g.Name) exists as Global Security with the expected description"
}
$extra = @(Get-ADGroup -Filter "Name -like 'SG-*'" | Where-Object { $dir.Groups.DN -notcontains $_.DistinguishedName })
Out-Check ($extra.Count -eq 0) "no SG-* groups outside the expected set ($(@($extra.DistinguishedName) -join '; '))" 'WARN'

# --- Computers ----------------------------------------------------------------
foreach ($c in $dir.Computers) {
    $o = Get-ADComputer -Filter "Name -eq '$($c.Name)'"
    Out-Check ([bool]$o -and $o.DistinguishedName -eq "CN=$($c.Name),$($c.OUDN)") "computer $($c.Name) is in $($c.OUDN)"
}

# --- Users --------------------------------------------------------------------
$props = 'GivenName', 'Surname', 'DisplayName', 'Department', 'Title', 'UserPrincipalName', 'pwdLastSet', 'Enabled'
$userFails = 0
foreach ($s in $dir.Staff) {
    $u = Get-ADUser -Filter "SamAccountName -eq '$($s.Sam)'" -Properties $props
    $why = @()
    if (-not $u) { $why += 'missing' }
    else {
        if ($u.DistinguishedName -ne "CN=$($s.Name),$($s.OUDN)") { $why += "at $($u.DistinguishedName)" }
        foreach ($k in 'GivenName', 'Surname', 'Department', 'Title') {
            $want = @{ GivenName = $s.GivenName; Surname = $s.Surname; Department = $s.Department; Title = $s.Title }[$k]
            if ($u.$k -cne $want) { $why += "$k='$($u.$k)'" }
        }
        if ($u.DisplayName -cne $s.Name) { $why += "DisplayName='$($u.DisplayName)'" }
        if ($u.UserPrincipalName -cne $s.UPN) { $why += "UPN='$($u.UserPrincipalName)'" }
        if ($u.pwdLastSet -eq 0) { $why += 'no password set' }
        if (-not $u.Enabled) { $why += 'disabled' }
        $g = $groups[$s.Group]
        if (-not $g -or @($g.member) -notcontains $u.DistinguishedName) { $why += "not in $($s.Group)" }
    }
    if ($why) { $userFails++; Out-Check $false "user $($s.Sam): $($why -join '; ')" }
}
Out-Check ($userFails -eq 0) "all $($dir.Staff.Count) staff.csv users present, placed, enabled, with password and group ($userFails failing)"

$corpUsersDN = $dir.UsersOUDN
$extraUsers = @()
if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$corpUsersDN'") {
    $extraUsers = @(Get-ADUser -Filter * -SearchBase $corpUsersDN | Where-Object { $dir.Staff.Sam -notcontains $_.SamAccountName })
}
Out-Check ($extraUsers.Count -eq 0) "no users under $corpUsersDN outside staff.csv ($(@($extraUsers.SamAccountName) -join ', '))" 'WARN'

foreach ($dept in ($dir.Staff | Group-Object Department)) {
    $g = $groups["SG-$($dept.Name)"]
    $have = if ($g) { @($g.member).Count } else { 0 }
    Out-Check ($have -eq $dept.Count) "SG-$($dept.Name) has $have member(s) (want $($dept.Count))"
}

Write-Output "`n$($n.PASS) pass, $($n.WARN) warn, $($n.FAIL) fail"
exit ([int]($n.FAIL -gt 0))
