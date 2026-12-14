<#
Converges the BB-Audit-Baseline GPO from data\audit-baseline.psd1: creates it,
links it at the domain root, and sets its Registry.pol, audit.csv and
GptTmpl.inf content. Run on a DC as a Domain Admin, after a DC backup:
  .\40-audit-gpos.ps1 [-WhatIf] [-Server DC02]
Check on each host: gpupdate /force; gpresult /r; auditpol /get /category:*
#>
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory, GroupPolicy
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Server = $env:COMPUTERNAME,
    # The DC's own SYSVOL share, so files land on the same DC as the AD writes.
    [string]$SysvolRoot = "\\$Server\SYSVOL"
)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*-AD*:Server'] = $Server
$PSDefaultParameterValues['*-GP*:Server'] = $Server
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'data\audit-baseline.psd1')

# CSE and tool-extension GUID pairs (MS-GPAC 1.9, MS-GPSB 1.9). Registry.pol's
# pair is maintained by Set-GPRegistryValue itself.
$CseAudit    = '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}', '{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}'
$CseSecurity = '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}', '{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}'
$InclusionLabel = @{ 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

foreach ($s in $cfg.AuditSubcategories) {
    if ($s.Guid -notmatch '^\{[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}$') { throw "Bad GUID for $($s.Name): $($s.Guid)" }
    if (-not $InclusionLabel.ContainsKey([int]$s.Value)) { throw "Bad value for $($s.Name): $($s.Value) (use 1, 2 or 3)" }
}

function Merge-ExtensionName([string]$Current, [object[]]$Pairs) {
    # gPCMachineExtensionNames is [{CSE}{TOOL}...] sorted ascending by CSE GUID,
    # case-insensitive (MS-GPOL 2.2.3). Processing stops at the first CSE out of order.
    $map = @{}
    foreach ($m in [regex]::Matches($Current, '\[(\{[0-9A-Fa-f-]{36}\})((?:\{[0-9A-Fa-f-]{36}\})+)\]')) {
        $tools = [regex]::Matches($m.Groups[2].Value, '\{[0-9A-Fa-f-]{36}\}') | ForEach-Object { $_.Value.ToUpper() }
        $map[$m.Groups[1].Value.ToUpper()] = @($map[$m.Groups[1].Value.ToUpper()]) + $tools
    }
    foreach ($p in $Pairs) { $map[$p[0]] = @($map[$p[0]]) + $p[1] }
    [string[]]$keys = @($map.Keys)
    [Array]::Sort($keys, [StringComparer]::OrdinalIgnoreCase)
    ($keys | ForEach-Object {
        [string[]]$t = @($map[$_] | Where-Object { $_ } | Select-Object -Unique)
        [Array]::Sort($t, [StringComparer]::OrdinalIgnoreCase)
        '[' + $_ + ($t -join '') + ']'
    }) -join ''
}

function Sync-GptFile {
    # Returns $true when the file differs (and was written, unless -WhatIf).
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Root, [string]$RelativePath, [byte[]]$Bytes)
    $path = Join-Path $Root $RelativePath
    # Assigned, not returned from an if-expression, which would unroll an empty array to $null.
    $current = New-Object byte[] 0
    if (Test-Path -LiteralPath $path) { $current = [IO.File]::ReadAllBytes($path) }
    if ([Convert]::ToBase64String($current) -ceq [Convert]::ToBase64String($Bytes)) {
        Write-Host "$RelativePath - no change."
        return $false
    }
    if ($PSCmdlet.ShouldProcess($path, 'Write')) {
        $null = New-Item -ItemType Directory -Path (Split-Path $path) -Force
        [IO.File]::WriteAllBytes($path, $Bytes)
        Write-Host "Wrote $RelativePath."
    }
    return $true
}

$domain = Get-ADDomain
$dns = $domain.DNSRoot

# --- The GPO and its link -----------------------------------------------------
$gpo = Get-GPO -All -Domain $dns | Where-Object { $_.DisplayName -eq $cfg.GpoName }
if (-not $gpo) {
    if (-not $PSCmdlet.ShouldProcess($cfg.GpoName, 'Create GPO')) {
        Write-Warning "$($cfg.GpoName) does not exist yet; its link and content would be set after creation."
        return
    }
    $gpo = New-GPO -Name $cfg.GpoName -Comment $cfg.GpoComment -Domain $dns
    Write-Host "Created GPO $($cfg.GpoName) {$($gpo.Id)}."
} else {
    Write-Host "GPO $($cfg.GpoName) - no change."
}

$link = (Get-GPInheritance -Target $domain.DistinguishedName -Domain $dns).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id }
if (-not $link) {
    if ($PSCmdlet.ShouldProcess($domain.DistinguishedName, "Link $($cfg.GpoName)")) {
        $null = New-GPLink -Guid $gpo.Id -Target $domain.DistinguishedName -LinkEnabled Yes -Domain $dns
        Write-Host "Linked $($cfg.GpoName) at $($domain.DistinguishedName)."
    }
} elseif (-not $link.Enabled) {
    if ($PSCmdlet.ShouldProcess($domain.DistinguishedName, "Enable link to $($cfg.GpoName)")) {
        $null = Set-GPLink -Guid $gpo.Id -Target $domain.DistinguishedName -LinkEnabled Yes -Domain $dns
        Write-Host "Enabled link to $($cfg.GpoName)."
    }
} else {
    Write-Host "Link at domain root - no change."
}

# --- Registry.pol (Administrative Templates) ----------------------------------
# Set-GPRegistryValue bumps the GPO version and registers its own CSE, so it is
# called only for a value that differs. It runs before the file-based parts
# below, which then read gPCMachineExtensionNames after it has written it.
foreach ($r in $cfg.RegistryValues) {
    $cur = try { Get-GPRegistryValue -Guid $gpo.Id -Key $r.Key -ValueName $r.ValueName -Domain $dns -ErrorAction Stop } catch { $null }
    $label = "$($r.Key)\$($r.ValueName)"
    if ($cur -and "$($cur.PolicyState)" -eq 'Set' -and "$($cur.Type)" -eq $r.Type -and "$($cur.Value)" -ceq "$($r.Value)") {
        Write-Host "$label - no change."
    } elseif ($PSCmdlet.ShouldProcess($label, "Set $($r.Type) $($r.Value)")) {
        $null = Set-GPRegistryValue -Guid $gpo.Id -Key $r.Key -ValueName $r.ValueName -Type $r.Type -Value $r.Value -Domain $dns
        Write-Host "Set $label = $($r.Value)."
    }
}

# --- audit.csv and GptTmpl.inf (written directly; no cmdlet exists) ----------
$id = '{' + $gpo.Id.ToString().ToUpper() + '}'
$gpcDN = "CN=$id,CN=Policies,CN=System,$($domain.DistinguishedName)"
$gptRoot = Join-Path $SysvolRoot "$dns\Policies\$id"

# MS-GPAC 2.2: UTF-8, CRLF. Machine Name and Inclusion Setting are display only.
$csv = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
$csv += $cfg.AuditSubcategories | ForEach-Object { ",System,$($_.Name),$($_.Guid),$($InclusionLabel[[int]$_.Value]),,$($_.Value)" }
$csvBytes = (New-Object Text.UTF8Encoding $false).GetBytes(($csv -join "`r`n") + "`r`n")

# MS-GPSB 2.2: UTF-16LE with a byte order mark; Unicode and Version preambles first.
$inf = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Registry Values]')
$inf += $cfg.SecurityRegistryValues | ForEach-Object { "$($_.Name)=$($_.Type),$($_.Value)" }
$infBytes = [Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes(($inf -join "`r`n") + "`r`n")

$changed = Sync-GptFile $gptRoot 'Machine\Microsoft\Windows NT\Audit\audit.csv' $csvBytes
$changed = (Sync-GptFile $gptRoot 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' $infBytes) -or $changed

$gpc = Get-ADObject -Identity $gpcDN -Properties versionNumber, gPCMachineExtensionNames
$names = Merge-ExtensionName "$($gpc.gPCMachineExtensionNames)" @($CseAudit, $CseSecurity)
if ($names -ne "$($gpc.gPCMachineExtensionNames)") { $changed = $true }   # -ne ignores case, as GP does

if (-not $changed) {
    Write-Host "gPCMachineExtensionNames and version - no change."
    return
}

# Clients re-read a GPO only when its machine version rises, and it must rise in
# AD (versionNumber) and in gpt.ini together: user in the high 16 bits, machine
# in the low 16 (MS-GPOL 3.3.4.5).
$v = [int]$gpc.versionNumber
$machine = ($v -band 0xFFFF) + 1
if ($machine -gt 0xFFFF) { $machine = 1 }
$newVersion = ($v -band 0x7FFF0000) -bor $machine
$iniPath = Join-Path $gptRoot 'gpt.ini'
$ini = [IO.File]::ReadAllLines($iniPath, [Text.Encoding]::Default)
$iniVersion = ($ini | Where-Object { $_ -match '^\s*Version\s*=\s*(\d+)' } | ForEach-Object { [int]$Matches[1] }) | Select-Object -First 1
if ($null -eq $iniVersion) { throw "$iniPath has no Version= line." }
if ($iniVersion -ne $v) { Write-Warning "gpt.ini Version=$iniVersion differs from AD versionNumber=$v; both are set to $newVersion." }

if ($PSCmdlet.ShouldProcess($gpcDN, "Set gPCMachineExtensionNames and versionNumber $v -> $newVersion")) {
    Set-ADObject -Identity $gpcDN -Replace @{ gPCMachineExtensionNames = $names; versionNumber = $newVersion }
    $ini = $ini | ForEach-Object { if ($_ -match '^\s*Version\s*=') { "Version=$newVersion" } else { $_ } }
    [IO.File]::WriteAllLines($iniPath, [string[]]$ini, [Text.Encoding]::Default)
    Write-Host "Set gPCMachineExtensionNames; version $v -> $newVersion in AD and gpt.ini."
}
