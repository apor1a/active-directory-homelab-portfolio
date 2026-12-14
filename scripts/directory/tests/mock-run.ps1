<#
Runs 20/30/25/40/99 against an in-memory fake of the AD cmdlets they call, on
the workstation, with no domain. Proves control flow, idempotency and repair of
a half-created user; it cannot prove AD semantics, which 99 checks on a real DC.
Run from Windows PowerShell 5.1:  .\scripts\directory\tests\mock-run.ps1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Fakes mirror real cmdlet signatures.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Fake cmdlet; no secret.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The fake directory must outlive each fake call.')]
param()
$ErrorActionPreference = 'Stop'
# --- Fake directory -----------------------------------------------------------
$global:AD = @{}   # DN -> hashtable of attributes
$base = 'DC=ad,DC=bluegillbass,DC=lab'
$global:AD["CN=MS01,CN=Computers,$base"] = @{ Class = 'computer'; Name = 'MS01' }
function global:Get-Parent($dn) { ($dn -split '(?<!\\),', 2)[1] }
function global:Out-Obj($dn) {
    if (-not $AD.ContainsKey($dn)) { return }
    $o = [pscustomobject]($AD[$dn].Clone()); $o | Add-Member DistinguishedName $dn -Force
    if ($AD[$dn].Class -eq 'user') {   # memberOf is computed from groups, as AD's back-link is
        $o | Add-Member memberOf @($AD.Keys | Where-Object { $AD[$_].Class -eq 'group' -and @($AD[$_].member) -contains $dn }) -Force
    }
    $o
}
function global:Find([string]$class, [string]$Filter) {
    if ($Filter -match "^(\w+) -(eq|like) '(.*)'$") { $attr, $op, $val = $Matches[1], $Matches[2], $Matches[3] }
    elseif ($Filter -eq '*') { $attr = $null }
    else { throw "mock: unsupported filter $Filter" }
    foreach ($dn in @($AD.Keys)) {
        $e = $AD[$dn]; if ($e.Class -ne $class) { continue }
        if (-not $attr) { Out-Obj $dn; continue }
        $v = if ($attr -eq 'DistinguishedName') { $dn } else { $e[$attr] }
        if (($op -eq 'eq' -and $v -eq $val) -or ($op -eq 'like' -and $v -like $val)) { Out-Obj $dn }
    }
}
function global:Resolve($id) {
    $id = "$id"
    if ($AD.ContainsKey($id)) { return $id }
    foreach ($dn in $AD.Keys) { if ("$($AD[$dn].ObjectGUID)" -eq $id) { return $dn } }
    throw "mock: cannot find object '$id'"
}
function global:Add-Obj($dn, $h) {
    if ($AD.ContainsKey($dn)) { throw "mock: $dn already exists" }
    $parent = Get-Parent $dn
    if ($parent -ne $base -and -not $AD.ContainsKey($parent)) { throw "mock: parent $parent does not exist" }
    $AD[$dn] = $h
}
function global:Get-ADOrganizationalUnit { [CmdletBinding()] param($Filter, $Properties, $Server) Find 'ou' $Filter }
function global:New-ADOrganizationalUnit { [CmdletBinding()] param($Name, $Path, $ProtectedFromAccidentalDeletion, $Server)
    Add-Obj "OU=$Name,$Path" @{ Class = 'ou'; Name = $Name; ProtectedFromAccidentalDeletion = [bool]$ProtectedFromAccidentalDeletion } }
function global:Set-ADOrganizationalUnit { [CmdletBinding()] param($Identity, $ProtectedFromAccidentalDeletion, $Server)
    $AD[(Resolve $Identity)].ProtectedFromAccidentalDeletion = [bool]$ProtectedFromAccidentalDeletion }
function global:Get-ADGroup { [CmdletBinding()] param($Filter, $Properties, $Server) Find 'group' $Filter }
function global:New-ADGroup { [CmdletBinding()] param($Name, $SamAccountName, $GroupCategory, $GroupScope, $Path, $Description, $Server)
    Add-Obj "CN=$Name,$Path" @{ Class = 'group'; Name = $Name; GroupCategory = "$GroupCategory"; GroupScope = "$GroupScope"; Description = $Description; member = @() } }
function global:Set-ADGroup { [CmdletBinding()] param($Identity, $Description, $Server) $AD[(Resolve $Identity)].Description = $Description }
function global:Get-ADComputer { [CmdletBinding()] param($Filter, $Server) Find 'computer' $Filter }
function global:Move-ADObject { [CmdletBinding()] param($Identity, $TargetPath, [switch]$PassThru, $Server)
    $dn = Resolve $Identity; $rdn = ($dn -split '(?<!\\),', 2)[0]; $new = "$rdn,$TargetPath"
    Add-Obj $new $AD[$dn]; $AD.Remove($dn)
    foreach ($g in $AD.Values) { if ($g.Class -eq 'group') { $g.member = @($g.member | ForEach-Object { if ($_ -eq $dn) { $new } else { $_ } }) } }
    if ($PassThru) { Out-Obj $new } }
function global:Rename-ADObject { [CmdletBinding()] param($Identity, $NewName, $Server)
    $dn = Resolve $Identity; $new = "CN=$NewName," + (Get-Parent $dn); $e = $AD[$dn]; $e.Name = $NewName; Add-Obj $new $e; $AD.Remove($dn) }
function global:Get-ADUser { [CmdletBinding()] param($Filter, $Identity, $Properties, $SearchBase, $Server)
    if ($Identity) { return Out-Obj (Resolve $Identity) }
    Find 'user' $Filter | Where-Object { -not $SearchBase -or $_.DistinguishedName -like "*,$SearchBase" } }
function global:New-ADUser { [CmdletBinding()] param($Name, $SamAccountName, $UserPrincipalName, $GivenName, $Surname, $DisplayName,
        $Department, $Title, $Path, $Enabled, [switch]$PassThru, $Server)
    $dn = "CN=$Name,$Path"
    Add-Obj $dn @{ Class = 'user'; Name = $Name; SamAccountName = $SamAccountName; UserPrincipalName = $UserPrincipalName; GivenName = $GivenName
        Surname = $Surname; DisplayName = $DisplayName; Department = $Department; Title = $Title; Enabled = [bool]$Enabled; pwdLastSet = 0; ObjectGUID = [guid]::NewGuid() }
    if ($PassThru) { Out-Obj $dn } }
function global:Set-ADUser { [CmdletBinding()] param($Identity, $GivenName, $Surname, $DisplayName, $Department, $Title, $UserPrincipalName, $Server)
    $e = $AD[(Resolve $Identity)]
    foreach ($k in $PSBoundParameters.Keys) { if ($k -notin 'Identity', 'Server') { $e[$k] = $PSBoundParameters[$k] } } }
function global:Set-ADAccountPassword { [CmdletBinding()] param($Identity, [switch]$Reset, $NewPassword, $Server) $AD[(Resolve $Identity)].pwdLastSet = 1 }
function global:Enable-ADAccount { [CmdletBinding()] param($Identity, $Server)
    $e = $AD[(Resolve $Identity)]; if (-not $e.pwdLastSet) { throw 'mock: cannot enable an account with no password' }; $e.Enabled = $true }
function global:Add-ADGroupMember { [CmdletBinding()] param($Identity, $Members, $Server)
    $g = $AD[(Resolve $Identity)]; $m = Resolve $Members
    if (@($g.member) -contains $m) { throw "mock: $m is already a member of $Identity" }
    $g.member = @($g.member) + $m }
function global:Get-ADDefaultDomainPasswordPolicy { [CmdletBinding()] param($Server) [pscustomobject]@{ MinPasswordLength = 7; ComplexityEnabled = $true } }

if ($args -contains '-DefineOnly') { return }
$src = Split-Path $PSScriptRoot -Parent
$work = Join-Path ([IO.Path]::GetTempPath()) ("phase3-mock-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $work | Out-Null
Copy-Item (Join-Path $src '*.ps1'), (Join-Path $src 'lib'), (Join-Path $src 'data') $work -Recurse
# The fake replaces the ActiveDirectory module, and nothing here needs elevation.
Get-ChildItem $work -Filter *.ps1 | ForEach-Object {
    (Get-Content $_.FullName) | Where-Object { $_ -notmatch '^#Requires' } | Set-Content $_.FullName -Encoding ASCII
}

# --- Scenario -----------------------------------------------------------------
$env:DEFAULT_USER_PASSWORD = 'Lab-Mock-Pw-91'
$results = New-Object System.Collections.Generic.List[string]
function Step($label, $script, [switch]$Preview, [switch]$ExpectNoChange, [int]$ExpectExit = -1) {
    $ErrorActionPreference = 'Continue'   # a step's own stderr is data here, not a harness failure
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "
        . '$PSCommandPath' -DefineOnly; `$global:AD = Import-Clixml '$work\state.xml'
        & '$work\$script' $(if ($Preview) { '-WhatIf' }) *>&1 | ForEach-Object { `"`$_`" }
        `$code = `$LASTEXITCODE; `$global:AD | Export-Clixml '$work\state.xml'; exit `$code" 2>&1
    $code = $LASTEXITCODE
    $changed = @($out | Where-Object { $_ -notmatch 'no change|^\s*$|^What if|^Checking|^PASS|^WARN|^FAIL|pass, .* fail|users: 0 created, 0 changed' })
    $ok = $true
    if ($ExpectNoChange -and $changed) { $ok = $false }
    if ($ExpectExit -ge 0 -and $code -ne $ExpectExit) { $ok = $false }
    if ($ExpectExit -lt 0 -and $code -ne 0) { $ok = $false }
    $results.Add(('{0}  {1}' -f $(if ($ok) { 'ok  ' } else { 'FAIL' }), $label))
    if (-not $ok) { $out | Select-Object -First 25 | ForEach-Object { $results.Add("        $_") } }
}

$global:AD | Export-Clixml "$work\state.xml"

Step '99 on empty directory fails'          '99-verify-directory.ps1' -ExpectExit 1
Step '20 -WhatIf'                           '20-ou-structure.ps1' -Preview
Step '99 still fails after -WhatIf'         '99-verify-directory.ps1' -ExpectExit 1
Step '20'                                   '20-ou-structure.ps1'
Step '20 re-run: no change'                 '20-ou-structure.ps1' -ExpectNoChange
Step '30 -WhatIf'                           '30-groups.ps1' -Preview
Step '30'                                   '30-groups.ps1'
Step '30 re-run: no change'                 '30-groups.ps1' -ExpectNoChange
Step '25'                                   '25-computer-placement.ps1'
Step '25 re-run: no change'                 '25-computer-placement.ps1' -ExpectNoChange
Step '40 -WhatIf'                           '40-users-import.ps1' -Preview
Step '40'                                   '40-users-import.ps1'
Step '40 re-run: no change'                 '40-users-import.ps1' -ExpectNoChange
Step '99 passes'                            '99-verify-directory.ps1' -ExpectExit 0

# Damage: a user left disabled with no password and outside its group (the state
# New-ADUser leaves when the password fails policy), one with a stale title, and
# one in the wrong OU. 40 must repair all three.
$s = Import-Clixml "$work\state.xml"
$dn = @($s.Keys | Where-Object { $s[$_].SamAccountName -eq 'ntrout' })[0]
$s[$dn].Enabled = $false; $s[$dn].pwdLastSet = 0
foreach ($g in $s.Values) { if ($g.Class -eq 'group') { $g.member = @($g.member | Where-Object { $_ -ne $dn }) } }
$dn2 = @($s.Keys | Where-Object { $s[$_].SamAccountName -eq 'fbluegill' })[0]; $s[$dn2].Title = 'Stale'
$dn3 = @($s.Keys | Where-Object { $s[$_].SamAccountName -eq 'bbass' })[0]
$s[($dn3 -replace 'OU=Legal', 'OU=Finance')] = $s[$dn3]; $s.Remove($dn3)
foreach ($g in $s.Values) { if ($g.Class -eq 'group') { $g.member = @($g.member | ForEach-Object { $_ -replace "^$([regex]::Escape($dn3))$", ($dn3 -replace 'OU=Legal', 'OU=Finance') }) } }
$s | Export-Clixml "$work\state.xml"

Step '99 detects the damage'                '99-verify-directory.ps1' -ExpectExit 1
Step '40 repairs it'                        '40-users-import.ps1'
Step '40 re-run: no change'                 '40-users-import.ps1' -ExpectNoChange
Step '99 passes after repair'               '99-verify-directory.ps1' -ExpectExit 0

$env:DEFAULT_USER_PASSWORD = 'short'
Step '40 rejects a weak password'           '40-users-import.ps1' -ExpectExit 1

$results
Remove-Item $work -Recurse -Force
if ($results -match '^FAIL') { exit 1 }
