# Shared helpers for the staged-weakness scripts: loads and validates
# data/weaknesses.psd1, makes random passwords, checks a password by binding
# with it, and converges the parts every weakness account shares (existence,
# OU, description, password state, enabled). Writes go through the caller's
# ShouldProcess, so -WhatIf on the script covers them.

Set-StrictMode -Version 2.0

function Import-LabWeakness {
    [CmdletBinding()]
    param([string]$DataDir = (Join-Path (Split-Path $PSScriptRoot -Parent) 'data'))

    $d = Import-PowerShellDataFile (Join-Path $DataDir 'weaknesses.psd1')
    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($k in 'DomainDN', 'DomainDns', 'Kerberoast', 'AsRep', 'Decoy') {
        if (-not $d.ContainsKey($k)) { $problems.Add("missing key '$k'.") }
    }
    if (-not $problems.Count) {
        foreach ($name in 'Kerberoast', 'AsRep') {
            $a = $d[$name]
            foreach ($k in 'Sam', 'OU', 'Description', 'PasswordEnv', 'Weak', 'Hardened') {
                if (-not $a.ContainsKey($k)) { $problems.Add("$name is missing '$k'.") }
            }
            if ($a.ContainsKey('Sam') -and $a.Sam -notmatch '^[A-Za-z0-9._-]{1,20}$') { $problems.Add("$name Sam '$($a.Sam)' must be 1-20 of A-Z a-z 0-9 . _ -.") }
        }
        $k = $d.Kerberoast
        if ($k.ContainsKey('Spn') -and $k.Spn -notmatch '^[A-Za-z]+/[^/\s]+$') { $problems.Add("Kerberoast Spn '$($k.Spn)' is not service/host[:port].") }
        foreach ($state in 'Weak', 'Hardened') {
            if ($k.ContainsKey($state) -and $k[$state].EncryptionTypes -isnot [int]) { $problems.Add("Kerberoast.$state.EncryptionTypes must be an integer.") }
            if ($d.AsRep.ContainsKey($state) -and $d.AsRep[$state].DoesNotRequirePreAuth -isnot [bool]) { $problems.Add("AsRep.$state.DoesNotRequirePreAuth must be `$true or `$false.") }
        }
        $dc = $d.Decoy
        foreach ($k in 'Sam', 'OU', 'Description', 'Spn', 'EncryptionTypes') {
            if (-not $dc.ContainsKey($k)) { $problems.Add("Decoy is missing '$k'.") }
        }
        if ($dc.ContainsKey('Sam') -and $dc.Sam -notmatch '^[A-Za-z0-9._-]{1,20}$') { $problems.Add("Decoy Sam '$($dc.Sam)' must be 1-20 of A-Z a-z 0-9 . _ -.") }
        if ($dc.ContainsKey('Spn') -and $dc.Spn -notmatch '^[A-Za-z]+/[^/\s]+$') { $problems.Add("Decoy Spn '$($dc.Spn)' is not service/host[:port].") }
        if ($dc.ContainsKey('EncryptionTypes') -and $dc.EncryptionTypes -isnot [int]) { $problems.Add('Decoy.EncryptionTypes must be an integer.') }
        $sams = @($d.Kerberoast.Sam, $d.AsRep.Sam, $dc.Sam)
        if (@($sams | Select-Object -Unique).Count -ne $sams.Count) { $problems.Add('Kerberoast, AsRep and Decoy must be different accounts.') }
        if ($dc.Spn -eq $d.Kerberoast.Spn) { $problems.Add('Decoy and Kerberoast must have different SPNs.') }
    }
    if ($problems.Count) { throw ("Weakness data is invalid; nothing was changed:`n  " + ($problems -join "`n  ")) }

    foreach ($name in 'Kerberoast', 'AsRep', 'Decoy') {
        $d[$name].OUDN = "$($d[$name].OU),$($d.DomainDN)"
        $d[$name].UPN = "$($d[$name].Sam)@$($d.DomainDns)"
    }
    $d
}

function New-LabRandomPassword {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns a string; changes nothing.')]
    # 32 characters from a cryptographic RNG; always meets complexity.
    [CmdletBinding()]
    [OutputType([string])]
    param([int]$Length = 32)
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-.:=?@^_'
    $all = -join $sets
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] 4
    $pick = { param($s) $rng.GetBytes($buf); $s[[BitConverter]::ToUInt32($buf, 0) % $s.Length] }
    $chars = @($sets | ForEach-Object { & $pick $_ }) + @(1..($Length - $sets.Count) | ForEach-Object { & $pick $all })
    -join ($chars | Sort-Object { $rng.GetBytes($buf); [BitConverter]::ToUInt32($buf, 0) })
}

function Test-LabPassword {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'ValidateCredentials takes a string.')]
    # True if the account accepts this password. A real bind, so it is logged on
    # the DC (4768/4776, or 4771/4625 when wrong); lockout must stay off.
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Sam, [Parameter(Mandatory)][string]$Password)
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $ctx = New-Object DirectoryServices.AccountManagement.PrincipalContext('Domain', $Server)
    try { $ctx.ValidateCredentials($Sam, $Password) } finally { $ctx.Dispose() }
}

function Get-LabWeakPassword {
    # The deliberately weak password comes from the operator, never the repo.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$EnvName)
    $v = [Environment]::GetEnvironmentVariable($EnvName)
    if ([string]::IsNullOrEmpty($v)) { throw "Set `$env:$EnvName to the weak password (kept in secrets/lab-credentials.env). Nothing was changed." }
    $v
}

function Sync-LabWeaknessAccount {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '',
        Justification = 'Weak lab password from the operator env var, or a random one never shown.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Same.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Justification = 'Gated by the calling script''s ShouldProcess, passed as -Cmdlet.')]
    # Converges what both weakness accounts share. Weak: the account accepts the
    # operator's weak password. Hardened: it does not (a fresh random password is
    # set and never shown, so a cracked password is dead). Returns the account
    # (re-read) and the list of changes, or $null under -WhatIf when it does not exist.
    # Decoy: a random password at creation, never tested or changed after.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Cmdlet,
        [Parameter(Mandatory)][hashtable]$Account,
        [Parameter(Mandatory)][ValidateSet('Weak', 'Hardened', 'Decoy')][string]$State,
        [Parameter(Mandatory)][string]$Server,
        [string]$WeakPassword,
        [string[]]$Properties = @()
    )
    if ($State -ne 'Decoy' -and -not $WeakPassword) { throw 'Sync-LabWeaknessAccount: -WeakPassword is required for Weak and Hardened.' }
    $props = @('Description', 'Enabled', 'PasswordNeverExpires') + $Properties
    $did = New-Object System.Collections.Generic.List[string]

    if (-not (Get-ADOrganizationalUnit -Server $Server -Filter "DistinguishedName -eq '$($Account.OUDN)'")) {
        throw "$($Account.OUDN) does not exist. Run scripts/directory/20-ou-structure.ps1 first."
    }

    $u = Get-ADUser -Server $Server -Filter "SamAccountName -eq '$($Account.Sam)'" -Properties $props
    $fresh = $false
    if (-not $u) {
        if (-not $Cmdlet.ShouldProcess("$($Account.Sam) in $($Account.OUDN)", "Create ($State), set password, enable")) { return $null }
        # Created disabled with no password; each later step is checked on its own.
        $u = New-ADUser -Server $Server -Name $Account.Sam -SamAccountName $Account.Sam -UserPrincipalName $Account.UPN `
            -Path $Account.OUDN -Description $Account.Description -Enabled $false -PassThru
        $pw = if ($State -eq 'Weak') { $WeakPassword } else { New-LabRandomPassword }
        Set-ADAccountPassword -Server $Server -Identity $u.ObjectGUID -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force)
        $did.Add('created'); $did.Add("password set ($State)")
        $u = Get-ADUser -Server $Server -Identity $u.ObjectGUID -Properties $props
        $fresh = $true
    }

    $parentDN = ($u.DistinguishedName -split '(?<!\\),', 2)[1]
    if ($parentDN -ne $Account.OUDN) {
        throw "$($Account.Sam) exists at $($u.DistinguishedName), not in $($Account.OUDN). Move or remove it by hand first."
    }

    if ($u.Description -cne $Account.Description -and $Cmdlet.ShouldProcess($u.DistinguishedName, "Set description '$($Account.Description)'")) {
        Set-ADUser -Server $Server -Identity $u.ObjectGUID -Description $Account.Description
        $did.Add('description')
    }

    # Service accounts are rotated by hand, not by maxPwdAge.
    if (-not $u.PasswordNeverExpires -and $Cmdlet.ShouldProcess($u.DistinguishedName, 'Set PasswordNeverExpires')) {
        Set-ADUser -Server $Server -Identity $u.ObjectGUID -PasswordNeverExpires $true
        $did.Add('password never expires')
    }

    if (-not $fresh -and $State -ne 'Decoy') {
        $weakWorks = Test-LabPassword -Server $Server -Sam $Account.Sam -Password $WeakPassword
        if ($State -eq 'Weak' -and -not $weakWorks -and $Cmdlet.ShouldProcess($u.DistinguishedName, 'Reset password to the weak one')) {
            Set-ADAccountPassword -Server $Server -Identity $u.ObjectGUID -Reset -NewPassword (ConvertTo-SecureString $WeakPassword -AsPlainText -Force)
            $did.Add('password set (Weak)')
        } elseif ($State -eq 'Hardened' -and $weakWorks -and $Cmdlet.ShouldProcess($u.DistinguishedName, 'Reset password to a random 32-character one')) {
            Set-ADAccountPassword -Server $Server -Identity $u.ObjectGUID -Reset -NewPassword (ConvertTo-SecureString (New-LabRandomPassword) -AsPlainText -Force)
            $did.Add('password rotated (Hardened)')
        }
    }

    if (-not $u.Enabled -and $Cmdlet.ShouldProcess($u.DistinguishedName, 'Enable account')) {
        Enable-ADAccount -Server $Server -Identity $u.ObjectGUID
        $did.Add('enabled')
    }

    [pscustomobject]@{ User = (Get-ADUser -Server $Server -Identity $u.ObjectGUID -Properties $props); Did = $did }
}

Export-ModuleMember -Function Import-LabWeakness, New-LabRandomPassword, Test-LabPassword, Get-LabWeakPassword, Sync-LabWeaknessAccount
