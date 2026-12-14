<#
Converges the Wazuh agent from data\telemetry.psd1: installs or upgrades it to
the pinned version, enrolled with the manager in the configured group, and
keeps its service Automatic and Running. Refuses a newer agent, or an install
that points at a different manager. Run as an administrator, after 50-sysmon:
  .\60-wazuh-agent.ps1 [-WhatIf]
Check on SIEM01: /var/ossec/bin/agent_control -l
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cfg = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'data\telemetry.psd1')).Wazuh
$pinned = [version]$cfg.Version
$ossecConf = Join-Path $cfg.InstallDir 'ossec.conf'
$clientKeys = Join-Path $cfg.InstallDir 'client.keys'

function Get-InstalledAgentVersion {
    # The agent is a 32-bit MSI, so its uninstall entry is normally under WOW6432Node.
    $keys = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $entry = Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like "$($cfg.DisplayName)*" } | Select-Object -First 1
    if ($entry) { [version]$entry.DisplayVersion } else { $null }
}

function Test-Enrolled { (Test-Path -LiteralPath $clientKeys) -and (Get-Item -LiteralPath $clientKeys).Length -gt 0 }

# --- Package --------------------------------------------------------------------
$installed = Get-InstalledAgentVersion
if ($installed -and $installed -gt $pinned) {
    throw "Wazuh agent $installed is newer than the pinned $pinned; an agent must not be newer than the manager. Not downgrading."
}

if (-not $installed -or $installed -lt $pinned) {
    $action = if ($installed) { "Upgrade Wazuh agent $installed to $pinned" } else { "Install Wazuh agent $pinned" }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "$action from $($cfg.MsiUrl)")) { return }
    $work = Join-Path ([IO.Path]::GetTempPath()) ('wazuh-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $work
    # The log stays outside $work so a failed install leaves it behind to read.
    $log = Join-Path ([IO.Path]::GetTempPath()) 'wazuh-agent-install.log'
    try {
        $msi = Join-Path $work (Split-Path $cfg.MsiUrl -Leaf)
        Invoke-WebRequest -Uri $cfg.MsiUrl -OutFile $msi -UseBasicParsing
        $sig = Get-AuthenticodeSignature -LiteralPath $msi
        if ("$($sig.Status)" -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $cfg.SignerPattern) {
            throw "$msi signature is $($sig.Status), signer '$($sig.SignerCertificate.Subject)'; expected Valid and $($cfg.SignerPattern)."
        }
        # Properties from Wazuh's Windows deployment variables. The agent name
        # defaults to the computer name, which agent.conf's per-DC blocks rely on.
        $msiArgs = "/i `"$msi`" /q /l*v `"$log`" WAZUH_MANAGER=`"$($cfg.Manager)`" " +
                   "WAZUH_REGISTRATION_SERVER=`"$($cfg.Manager)`" WAZUH_AGENT_GROUP=`"$($cfg.Group)`""
        # No -WhatIf here: Windows PowerShell 5.1's Start-Process does not have one.
        $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
        if ($p.ExitCode -eq 3010) { Write-Warning 'msiexec reports a reboot is required.' }
        elseif ($p.ExitCode -ne 0) { throw "msiexec exited $($p.ExitCode); see $log." }
        Write-Host "$action done."
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -WhatIf:$false -ErrorAction SilentlyContinue
    }
    $installed = Get-InstalledAgentVersion
    if ($installed -ne $pinned) { throw "After install, the uninstall entry says '$installed', not $pinned." }
} else {
    Write-Host "Wazuh agent $installed - no change."
}

# --- Manager address: checked, never edited -------------------------------------
$addresses = @([regex]::Matches((Get-Content -LiteralPath $ossecConf -Raw), '<address>\s*([^<\s]+)\s*</address>') |
    ForEach-Object { $_.Groups[1].Value })
if ($addresses.Count -ne 1 -or $addresses[0] -ne $cfg.Manager) {
    throw "$ossecConf lists manager address(es) '$($addresses -join ', ')', expected only $($cfg.Manager). Fix it by hand or reinstall."
}
Write-Host "Manager address $($cfg.Manager) - no change."

# --- Service --------------------------------------------------------------------
$svc = Get-Service -Name $cfg.ServiceName
if ("$($svc.StartType)" -ne 'Automatic') {
    if ($PSCmdlet.ShouldProcess($cfg.ServiceName, "Set StartupType Automatic (is $($svc.StartType))")) {
        Set-Service -Name $cfg.ServiceName -StartupType Automatic
        Write-Host "Set $($cfg.ServiceName) to Automatic."
    }
} else {
    Write-Host "$($cfg.ServiceName) startup Automatic - no change."
}
if ("$($svc.Status)" -ne 'Running') {
    if ($PSCmdlet.ShouldProcess($cfg.ServiceName, 'Start')) {
        Start-Service -Name $cfg.ServiceName
        Write-Host "Started $($cfg.ServiceName)."
    }
} else {
    Write-Host "$($cfg.ServiceName) running - no change."
}

# --- Enrollment: the agent enrolls on its first start, so allow it a minute ----
if ($WhatIfPreference) {
    if (-not (Test-Enrolled)) { Write-Warning "$clientKeys is empty: the agent is not enrolled yet." }
    return
}
$deadline = (Get-Date).AddSeconds(60)
while (-not (Test-Enrolled) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
if (-not (Test-Enrolled)) {
    throw "Not enrolled after 60 s. Check TCP 1515 to $($cfg.Manager) through FW01 and $($cfg.InstallDir)\ossec.log."
}
Write-Host "Check: enrolled ($clientKeys has a key)."
