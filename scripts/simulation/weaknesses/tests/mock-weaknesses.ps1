<#
Runs 10-, 20- and 30- against an in-memory fake of the AD cmdlets they call, on the
workstation. Proves Weak <-> Hardened convergence, idempotency, -WhatIf and the
refusals; it cannot prove AD or KDC behaviour, which the exercise itself checks.
Run from Windows PowerShell 5.1:  .\scripts\simulation\weaknesses\tests\mock-weaknesses.ps1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Fakes mirror real cmdlet signatures.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The fake directory must outlive each fake call.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '', Justification = 'Mock passwords only.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Fakes and test helpers.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Fake cmdlet signatures.')]
param()
$ErrorActionPreference = 'Stop'
$base = 'DC=ad,DC=bluegillbass,DC=lab'
$svcOU = "OU=ServiceAccounts,$base"

function Reset-Fake {
    $global:OUs = @{ $svcOU = $true; "OU=Corp,$base" = $true }
    $global:Users = @{}       # sam -> hashtable
    $global:Others = @{}      # DN -> SPN list, for objects that are not ours
}
function global:Find-User($id) {
    foreach ($u in $Users.Values) { if ("$($u.ObjectGUID)" -eq "$id" -or $u.DistinguishedName -eq "$id") { return $u } }
    throw "mock: no user '$id'"
}
function global:Out-User($u) {
    $o = [pscustomobject]$u.Clone()
    $o | Add-Member servicePrincipalName @($u.SPNs) -Force
    $o | Add-Member 'msDS-SupportedEncryptionTypes' $u.EncTypes -Force
    $o
}
function global:Get-ADOrganizationalUnit { [CmdletBinding()] param($Filter, $Server)
    if ($Filter -match "^DistinguishedName -eq '(.+)'$" -and $OUs.ContainsKey($Matches[1])) { [pscustomobject]@{ DistinguishedName = $Matches[1] } } }
function global:Get-ADUser { [CmdletBinding()] param($Filter, $Identity, $Properties, $Server)
    if ($Identity) { return Out-User (Find-User $Identity) }
    if ($Filter -match "^SamAccountName -eq '(.+)'$" -and $Users.ContainsKey($Matches[1])) { Out-User $Users[$Matches[1]] } }
function global:New-ADUser { [CmdletBinding()] param($Name, $SamAccountName, $UserPrincipalName, $Path, $Description, $Enabled, [switch]$PassThru, $Server)
    if ($Users.ContainsKey($SamAccountName)) { throw "mock: $SamAccountName exists" }
    if (-not $OUs.ContainsKey($Path)) { throw "mock: no OU $Path" }
    $Users[$SamAccountName] = @{ SamAccountName = $SamAccountName; Name = $Name; DistinguishedName = "CN=$Name,$Path"; ObjectGUID = [guid]::NewGuid()
        Description = $Description; Enabled = [bool]$Enabled; PasswordNeverExpires = $false; Password = $null; SPNs = @(); EncTypes = $null; DoesNotRequirePreAuth = $false }
    if ($PassThru) { Out-User $Users[$SamAccountName] } }
function global:Set-ADAccountPassword { [CmdletBinding()] param($Identity, [switch]$Reset, $NewPassword, $Server)
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($NewPassword)
    try { (Find-User $Identity).Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) } }
function global:Set-ADUser { [CmdletBinding()] param($Identity, $Description, $PasswordNeverExpires, $ServicePrincipalNames, $Replace, $Server)
    $u = Find-User $Identity
    if ($PSBoundParameters.ContainsKey('Description')) { $u.Description = $Description }
    if ($PSBoundParameters.ContainsKey('PasswordNeverExpires')) { $u.PasswordNeverExpires = [bool]$PasswordNeverExpires }
    if ($ServicePrincipalNames) { $u.SPNs = @($u.SPNs) + $ServicePrincipalNames.Add }
    if ($Replace) { $u.EncTypes = $Replace['msDS-SupportedEncryptionTypes'] } }
function global:Enable-ADAccount { [CmdletBinding()] param($Identity, $Server)
    $u = Find-User $Identity; if (-not $u.Password) { throw 'mock: cannot enable an account with no password' }; $u.Enabled = $true }
function global:Set-ADAccountControl { [CmdletBinding()] param($Identity, $DoesNotRequirePreAuth, $Server) (Find-User $Identity).DoesNotRequirePreAuth = [bool]$DoesNotRequirePreAuth }
function global:Get-ADObject { [CmdletBinding()] param($LDAPFilter, $Server)
    if ($LDAPFilter -notmatch '^\(servicePrincipalName=(.+)\)$') { throw "mock: unsupported filter $LDAPFilter" }
    $spn = $Matches[1]
    foreach ($u in $Users.Values) { if (@($u.SPNs) -contains $spn) { [pscustomobject]@{ Name = $u.Name; DistinguishedName = $u.DistinguishedName } } }
    foreach ($dn in $Others.Keys) { if (@($Others[$dn]) -contains $spn) { [pscustomobject]@{ Name = ($dn -split ',')[0].Substring(3); DistinguishedName = $dn } } } }

# --- Copy the scripts; swap the module's real bind for a lookup in the fake ---
$src = Split-Path $PSScriptRoot -Parent
$work = Join-Path ([IO.Path]::GetTempPath()) ('phase5-mock-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $work | Out-Null
Copy-Item (Join-Path $src '*.ps1'), (Join-Path $src 'lib'), (Join-Path $src 'data') $work -Recurse
Get-ChildItem $work -Filter *.ps1 | ForEach-Object {
    (Get-Content $_.FullName) | Where-Object { $_ -notmatch '^#Requires' } | Set-Content $_.FullName -Encoding ASCII
}
$mod = Join-Path $work 'lib\LabWeakness.psm1'
$text = Get-Content $mod -Raw
$bind = '(?s)(function Test-LabPassword \{.*?param\([^\n]*\)\s*\n).*?\n\}'
if ($text -notmatch $bind) { throw 'mock: could not find Test-LabPassword in the module' }
[regex]::Replace($text, $bind, '$1    $global:Users.ContainsKey($Sam) -and $global:Users[$Sam].Password -ceq $Password' + "`n}") | Set-Content $mod -Encoding ASCII

# --- Scenario -------------------------------------------------------------------
$weakSvc = 'Winter2026!'; $weakScan = 'Scanner123!'
$results = New-Object System.Collections.Generic.List[string]
function Step($label, [scriptblock]$run, [scriptblock]$check, [switch]$ExpectNoChange, [switch]$ExpectThrow) {
    $out = @(); $threw = $null
    try { $out = @(& $run 6>&1 2>&1 | ForEach-Object { "$_" }) } catch { $threw = $_.Exception.Message }
    $ok = $true; $why = ''
    if ($ExpectThrow) { if (-not $threw) { $ok = $false; $why = 'did not throw' } }
    elseif ($threw) { $ok = $false; $why = "THREW: $threw" }
    if ($ok -and $ExpectNoChange -and -not ($out -match 'no change')) { $ok = $false; $why = 'expected no change' }
    if ($ok -and $check) { try { if (-not (& $check)) { $ok = $false; $why = 'state check failed' } } catch { $ok = $false; $why = "check threw: $_" } }
    $results.Add(('{0}  {1}' -f $(if ($ok) { 'ok  ' } else { 'FAIL' }), $label))
    if (-not $ok) { $results.Add("        $why"); $out | Select-Object -First 10 | ForEach-Object { $results.Add("        $_") } }
}
$k = Join-Path $work '10-kerberoastable-svc.ps1'
$a = Join-Path $work '20-asrep-user.ps1'
$d = Join-Path $work '30-decoy-spn.ps1'
$dspn = 'MSSQLSvc/ediscovery.ad.bluegillbass.lab:1433'
$spn = 'MSSQLSvc/ms01.ad.bluegillbass.lab:1433'

Reset-Fake
$env:LAB_WEAK_SVC_PASSWORD = $weakSvc; $env:LAB_WEAK_ASREP_PASSWORD = $weakScan
Step 'kerberoast -WhatIf on empty changes nothing' { & $k -State Weak -WhatIf } { $Users.Count -eq 0 }
Step 'kerberoast Weak creates the account' { & $k -State Weak } {
    $u = $Users['svc-docmgmt']; $u.Enabled -and $u.PasswordNeverExpires -and $u.Password -ceq $weakSvc -and $u.EncTypes -eq 4 -and @($u.SPNs) -contains $spn -and $u.DistinguishedName -eq "CN=svc-docmgmt,$svcOU" }
Step 'kerberoast Weak re-run: no change' { & $k -State Weak } -ExpectNoChange
Step 'kerberoast Hardened -WhatIf changes nothing' { & $k -State Hardened -WhatIf } { $Users['svc-docmgmt'].EncTypes -eq 4 -and $Users['svc-docmgmt'].Password -ceq $weakSvc }
Step 'kerberoast Hardened: AES only, password rotated, SPN kept' { & $k -State Hardened } {
    $u = $Users['svc-docmgmt']; $u.EncTypes -eq 24 -and $u.Password -cne $weakSvc -and $u.Password.Length -eq 32 -and @($u.SPNs) -contains $spn }
Step 'kerberoast Hardened re-run: no change' { & $k -State Hardened } -ExpectNoChange
Step 'kerberoast back to Weak' { & $k -State Weak } { $Users['svc-docmgmt'].EncTypes -eq 4 -and $Users['svc-docmgmt'].Password -ceq $weakSvc }
Step 'kerberoast repairs a cleared encryption type' { $Users['svc-docmgmt'].EncTypes = $null; & $k -State Weak } { $Users['svc-docmgmt'].EncTypes -eq 4 }

$env:LAB_WEAK_SVC_PASSWORD = ''
Step 'kerberoast without the env var throws' { & $k -State Hardened } -ExpectThrow
$env:LAB_WEAK_SVC_PASSWORD = $weakSvc

Reset-Fake
$Others["CN=SQL01,CN=Computers,$base"] = @($spn)
Step 'kerberoast refuses a duplicate SPN' { & $k -State Weak } { $Users.Count -eq 0 } -ExpectThrow

Reset-Fake
$OUs.Remove($svcOU)
Step 'missing ServiceAccounts OU throws' { & $k -State Weak } { $Users.Count -eq 0 } -ExpectThrow

Reset-Fake
New-ADUser -Name 'svc-scanrecords' -SamAccountName 'svc-scanrecords' -Path "OU=Corp,$base" -Enabled $false | Out-Null
Step 'account in the wrong OU throws' { & $a -State Weak } { -not $Users['svc-scanrecords'].DoesNotRequirePreAuth } -ExpectThrow

Reset-Fake
Step 'asrep Weak creates the account, preauth off' { & $a -State Weak } {
    $u = $Users['svc-scanrecords']; $u.Enabled -and $u.DoesNotRequirePreAuth -and $u.Password -ceq $weakScan -and @($u.SPNs).Count -eq 0 }
Step 'asrep Weak re-run: no change' { & $a -State Weak } -ExpectNoChange
Step 'asrep Hardened: preauth on, password rotated' { & $a -State Hardened } {
    $u = $Users['svc-scanrecords']; -not $u.DoesNotRequirePreAuth -and $u.Password -cne $weakScan }
Step 'asrep Hardened re-run: no change' { & $a -State Hardened } -ExpectNoChange
Step 'asrep repairs a disabled account' { $Users['svc-scanrecords'].Enabled = $false; & $a -State Hardened } { $Users['svc-scanrecords'].Enabled }

Reset-Fake
$env:LAB_WEAK_SVC_PASSWORD = ''; $env:LAB_WEAK_ASREP_PASSWORD = ''
Step 'decoy -WhatIf on empty changes nothing' { & $d -WhatIf } { $Users.Count -eq 0 }
Step 'decoy creates the account without any weak password' { & $d } {
    $u = $Users['svc-ediscovery']; $u.Enabled -and $u.PasswordNeverExpires -and $u.Password.Length -eq 32 -and $u.EncTypes -eq 24 -and
    @($u.SPNs) -contains $dspn -and $u.DistinguishedName -eq "CN=svc-ediscovery,$svcOU" -and $u.Description -ceq 'eDiscovery review platform SQL service' }
$global:decoyPw = $Users['svc-ediscovery'].Password
Step 'decoy re-run: no change, password kept' { & $d } { $Users['svc-ediscovery'].Password -ceq $decoyPw } -ExpectNoChange
Step 'decoy repairs a cleared SPN and encryption type' { $Users['svc-ediscovery'].SPNs = @(); $Users['svc-ediscovery'].EncTypes = 4; & $d } {
    $u = $Users['svc-ediscovery']; @($u.SPNs) -contains $dspn -and $u.EncTypes -eq 24 -and $u.Password -ceq $decoyPw }
$env:LAB_WEAK_SVC_PASSWORD = $weakSvc; $env:LAB_WEAK_ASREP_PASSWORD = $weakScan
Step 'decoy and kerberoast coexist' { & $k -State Weak } { @($Users['svc-docmgmt'].SPNs) -contains $spn -and @($Users['svc-ediscovery'].SPNs) -contains $dspn }

Reset-Fake
$Others["CN=SQL02,CN=Computers,$base"] = @($dspn)
Step 'decoy refuses a duplicate SPN' { & $d } { $Users.Count -eq 0 } -ExpectThrow

$results
Remove-Item $work -Recurse -Force
if ($results -match '^FAIL') { exit 1 }
