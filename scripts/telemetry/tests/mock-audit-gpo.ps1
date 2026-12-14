<#
Runs 40-audit-gpos.ps1 against in-memory fakes of the GroupPolicy and AD
cmdlets it calls, with a temp folder as SYSVOL. Proves convergence, -WhatIf,
idempotency, version bumps and extension-name ordering; it cannot prove that
Windows applies the result, which auditpol on a real host checks.
Run from Windows PowerShell 5.1:  .\scripts\telemetry\tests\mock-audit-gpo.ps1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Fakes mirror real cmdlet signatures.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The fake state must outlive each fake call.')]
param()
$ErrorActionPreference = 'Stop'

$work = Join-Path ([IO.Path]::GetTempPath()) ("audit-gpo-mock-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$sysvol = Join-Path $work 'SYSVOL'
New-Item -ItemType Directory "$work\data", $sysvol | Out-Null
$src = Split-Path $PSScriptRoot -Parent
Copy-Item "$src\data\audit-baseline.psd1" "$work\data\"
# The fakes replace both modules, and nothing here needs elevation.
(Get-Content "$src\40-audit-gpos.ps1") | Where-Object { $_ -notmatch '^#Requires' } | Set-Content "$work\40-audit-gpos.ps1" -Encoding ASCII

# --- Fakes --------------------------------------------------------------------
$global:FakeDns = 'ad.bluegillbass.lab'
$global:FakeDomainDN = 'DC=ad,DC=bluegillbass,DC=lab'
$global:FakeGpos = @{}    # name -> @{ Id; Reg = @{ 'key\value' = @{Type; Value} } }
$global:FakeLinks = @{}   # gpo id -> enabled
$global:FakeGpc = @{}     # DN -> @{ versionNumber; gPCMachineExtensionNames }
$global:FakeRegCse = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
function global:GptDir($id) { Join-Path $sysvol "$FakeDns\Policies\{$("$id".ToUpper())}" }
function global:GpcDN($id) { "CN={$("$id".ToUpper())},CN=Policies,CN=System,$FakeDomainDN" }
function global:Get-ADDomain { [CmdletBinding()] param($Server) [pscustomobject]@{ DNSRoot = $FakeDns; DistinguishedName = $FakeDomainDN } }
function global:Get-ADObject { [CmdletBinding()] param($Identity, $Properties, $Server)
    if (-not $FakeGpc.ContainsKey($Identity)) { throw "mock: no object $Identity" }
    [pscustomobject]$FakeGpc[$Identity].Clone() }
function global:Set-ADObject { [CmdletBinding()] param($Identity, [hashtable]$Replace, $Server)
    foreach ($k in $Replace.Keys) { $FakeGpc[$Identity][$k] = $Replace[$k] } }
function global:Get-GPO { [CmdletBinding()] param([switch]$All, $Domain, $Server)
    foreach ($n in $FakeGpos.Keys) { [pscustomobject]@{ DisplayName = $n; Id = $FakeGpos[$n].Id } } }
function global:New-GPO { [CmdletBinding()] param($Name, $Comment, $Domain, $Server)
    if ($FakeGpos.ContainsKey($Name)) { throw "mock: GPO $Name exists" }
    $id = [guid]::NewGuid(); $FakeGpos[$Name] = @{ Id = $id; Reg = @{} }
    $FakeGpc[(GpcDN $id)] = @{ versionNumber = 0; gPCMachineExtensionNames = $null }
    New-Item -ItemType Directory (GptDir $id) | Out-Null
    [IO.File]::WriteAllLines("$(GptDir $id)\gpt.ini", [string[]]@('[General]', 'Version=0'))
    [pscustomobject]@{ DisplayName = $Name; Id = $id } }
function global:Get-GPInheritance { [CmdletBinding()] param($Target, $Domain, $Server)
    [pscustomobject]@{ GpoLinks = @($FakeLinks.Keys | ForEach-Object { [pscustomobject]@{ GpoId = $_; Enabled = $FakeLinks[$_] } }) } }
function global:New-GPLink { [CmdletBinding()] param($Guid, $Target, $LinkEnabled, $Domain, $Server)
    if ($FakeLinks.ContainsKey($Guid)) { throw 'mock: already linked' }; $FakeLinks[$Guid] = $true }
function global:Set-GPLink { [CmdletBinding()] param($Guid, $Target, $LinkEnabled, $Domain, $Server) $FakeLinks[$Guid] = ($LinkEnabled -eq 'Yes') }
function global:FindGpo($id) { $FakeGpos.Values | Where-Object { $_.Id -eq $id } }
function global:Get-GPRegistryValue { [CmdletBinding()] param($Guid, $Key, $ValueName, $Domain, $Server)
    $r = (FindGpo $Guid).Reg["$Key\$ValueName"]
    if (-not $r) { throw "mock: $Key\$ValueName was not found" }
    [pscustomobject]@{ PolicyState = 'Set'; Type = $r.Type; Value = $r.Value } }
function global:Set-GPRegistryValue { [CmdletBinding()] param($Guid, $Key, $ValueName, $Type, $Value, $Domain, $Server)
    # As GPMC does: store, register the Registry CSE in sorted position, bump machine version in AD and gpt.ini.
    (FindGpo $Guid).Reg["$Key\$ValueName"] = @{ Type = "$Type"; Value = $Value }
    $o = $FakeGpc[(GpcDN $Guid)]
    $pairs = @([regex]::Matches("$($o.gPCMachineExtensionNames)", '\[[^\]]+\]') | ForEach-Object { $_.Value }) + $FakeRegCse | Sort-Object -Unique
    $o.gPCMachineExtensionNames = $pairs -join ''
    $o.versionNumber = $o.versionNumber + 1
    [IO.File]::WriteAllLines("$(GptDir $Guid)\gpt.ini", [string[]]@('[General]', "Version=$($o.versionNumber)")) }

# --- Harness ------------------------------------------------------------------
$results = New-Object System.Collections.Generic.List[string]
function Run([switch]$Preview) {
    & "$work\40-audit-gpos.ps1" -Server DC01 -SysvolRoot $sysvol -WhatIf:$Preview *>&1 | ForEach-Object { "$_" }
}
function Check($label, [bool]$ok, $out) {
    $results.Add(('{0}  {1}' -f $(if ($ok) { 'ok  ' } else { 'FAIL' }), $label))
    if (-not $ok -and $out) { $out | Select-Object -First 25 | ForEach-Object { $results.Add("        $_") } }
}
function Changes($out) { @($out | Where-Object { $_ -notmatch 'no change|^\s*$' }) }
function State {
    $g = $FakeGpos['BB-Audit-Baseline']; if (-not $g) { return $null }
    $o = $FakeGpc[(GpcDN $g.Id)]; $d = GptDir $g.Id
    [pscustomobject]@{
        Id = $g.Id; Version = $o.versionNumber; Names = $o.gPCMachineExtensionNames
        Ini = [int]("$((Get-Content "$d\gpt.ini") -match '^Version=')" -replace 'Version=', '')
        Csv = "$d\Machine\Microsoft\Windows NT\Audit\audit.csv"
        Inf = "$d\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    }
}
$sorted = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]' +
          '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]' +
          '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'

# --- Scenario -----------------------------------------------------------------
$out = Run -Preview
Check '-WhatIf on empty domain creates nothing' (-not (State) -and $FakeLinks.Count -eq 0) $out

$out = Run
$s = State
Check 'first run creates and links the GPO' ($s -and $FakeLinks[$s.Id] -eq $true) $out
Check 'four Registry.pol values set' ((FindGpo $s.Id).Reg.Count -eq 4) $out
Check 'extension names: three pairs, sorted' ($s.Names -ceq $sorted) $s.Names
Check 'AD and gpt.ini versions match, machine > 0' ($s.Version -eq $s.Ini -and ($s.Version -band 0xFFFF) -gt 0) "$($s.Version) / $($s.Ini)"
$csv = [IO.File]::ReadAllBytes($s.Csv); $csvText = [Text.Encoding]::UTF8.GetString($csv)
Check 'audit.csv: no BOM, CRLF, header + 19 rows' ($csv[0] -ne 0xEF -and ($csvText -split "`r`n" | Where-Object { $_ }).Count -eq 20 -and $csvText -notmatch "[^`r]`n") $csvText
Check 'audit.csv: Process Creation row' ($csvText -match "`r`n,System,Process Creation,\{0CCE922B-69AE-11D9-BED3-505054503030\},Success,,1`r`n") $csvText
$inf = [IO.File]::ReadAllBytes($s.Inf); $infText = [Text.Encoding]::Unicode.GetString($inf, 2, $inf.Length - 2)
Check 'GptTmpl.inf: UTF-16LE BOM and the Lsa value' ($inf[0] -eq 0xFF -and $inf[1] -eq 0xFE -and $infText -match '(?m)^MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\SCENoApplyLegacyAuditPolicy=4,1\r$') $infText

$v = $s.Version
$out = Run
Check 're-run: no change' ((Changes $out).Count -eq 0 -and (State).Version -eq $v) $out
$out = Run -Preview
Check '-WhatIf re-run: nothing would change' (@($out | Where-Object { $_ -match '^What if' }).Count -eq 0) $out

[IO.File]::WriteAllText($s.Csv, $csvText.Replace('Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success,,1', 'Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,,4'))
$out = Run -Preview
Check '-WhatIf with a damaged audit.csv changes nothing' ([IO.File]::ReadAllText($s.Csv) -match 'No Auditing,,4' -and (State).Version -eq $v) $out
$out = Run
Check 'damaged audit.csv is rewritten, machine version +1 exactly' ([IO.File]::ReadAllText($s.Csv) -ceq $csvText -and (State).Version -eq $v + 1 -and (State).Ini -eq $v + 1) $out
Check 're-run after repair: no change' ((Changes (Run)).Count -eq 0) $null

$FakeGpc[(GpcDN $s.Id)].gPCMachineExtensionNames = $sorted.ToLower()
Check 'lower-case extension names are not a change' ((Changes (Run)).Count -eq 0) $null
$FakeGpc[(GpcDN $s.Id)].gPCMachineExtensionNames = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]' + $FakeRegCse
$v = (State).Version
$out = Run
Check 'unsorted extension names are re-sorted and versioned' ((State).Names -ceq $sorted -and (State).Version -eq $v + 1) $out

$FakeLinks[$s.Id] = $false
$out = Run
Check 'disabled link is re-enabled' ($FakeLinks[$s.Id] -eq $true) $out
(FindGpo $s.Id).Reg['HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging'].Value = 0
$out = Run
Check 'drifted registry value is reset' ((FindGpo $s.Id).Reg['HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging'].Value -eq 1) $out

[IO.File]::WriteAllLines("$(GptDir $s.Id)\gpt.ini", [string[]]@('[General]', 'Version=7'))
Remove-Item $s.Inf
$v = (State).Version
$out = Run
Check 'gpt.ini/AD mismatch warns and both end equal' (($out -match 'differs from AD') -and (State).Ini -eq (State).Version -and (State).Version -eq $v + 1) $out
Check 'final re-run: no change' ((Changes (Run)).Count -eq 0) $null

$results
Remove-Item $work -Recurse -Force
if ($results -match '^FAIL') { exit 1 }
