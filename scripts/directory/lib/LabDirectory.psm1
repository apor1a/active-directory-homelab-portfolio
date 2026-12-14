# Loads and validates data/directory.psd1 and data/staff.csv. Every Phase 3
# directory script, 99-verify and the pre-commit lint use this one loader, so the
# data is checked the same way before a live run and at lint time.
# No AD calls here: it works on a workstation without the ActiveDirectory module.

Set-StrictMode -Version 2.0

function ConvertTo-LabDN {
    # 'Corp/Users/Legal' -> 'OU=Legal,OU=Users,OU=Corp,<DomainDN>'
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$DomainDN)
    $parts = $Path -split '/'
    [array]::Reverse($parts)
    (@($parts | ForEach-Object { "OU=$_" }) + $DomainDN) -join ','
}

function Import-LabDirectory {
    [CmdletBinding()]
    param([string]$DataDir = (Join-Path (Split-Path $PSScriptRoot -Parent) 'data'))

    $d = Import-PowerShellDataFile (Join-Path $DataDir 'directory.psd1')
    $problems = New-Object System.Collections.Generic.List[string]

    # OUs: parent listed first, no duplicates.
    $seen = @{}
    foreach ($ou in $d.OUs) {
        if ($seen.ContainsKey($ou)) { $problems.Add("OU '$ou' listed twice.") }
        $parent = ($ou -split '/' | Select-Object -SkipLast 1) -join '/'
        if ($parent -and -not $seen.ContainsKey($parent)) { $problems.Add("OU '$ou' listed before its parent '$parent'.") }
        $seen[$ou] = $true
    }

    $groupNames = @($d.Groups | ForEach-Object { $_.Name })
    foreach ($dept in $d.Departments) {
        if (-not $seen.ContainsKey("$($d.UsersOU)/$dept")) { $problems.Add("Department '$dept' has no OU '$($d.UsersOU)/$dept'.") }
        if ($groupNames -cnotcontains "SG-$dept") { $problems.Add("Department '$dept' has no group 'SG-$dept'.") }
    }
    if (-not $seen.ContainsKey($d.GroupsOU)) { $problems.Add("GroupsOU '$($d.GroupsOU)' is not in OUs.") }
    foreach ($c in $d.Computers) {
        if (-not $seen.ContainsKey($c.OU)) { $problems.Add("Computer '$($c.Name)' targets OU '$($c.OU)', which is not in OUs.") }
    }

    # Staff roster.
    $csvPath = Join-Path $DataDir $d.StaffCsv
    $staff = @(Import-Csv $csvPath)
    $required = 'First', 'Last', 'Sam', 'Dept', 'Title'
    $header = @($staff[0].PSObject.Properties.Name)
    $missing = @($required | Where-Object { $header -cnotcontains $_ })
    if ($missing) { throw "staff.csv is missing column(s): $($missing -join ', '). Nothing was changed." }
    $sams = @{}; $cns = @{}
    $row = 1
    foreach ($s in $staff) {
        $row++
        foreach ($col in $required) { if ([string]::IsNullOrWhiteSpace($s.$col)) { $problems.Add("staff.csv line ${row}: empty $col.") } }
        if ($d.Departments -cnotcontains $s.Dept) { $problems.Add("staff.csv line ${row}: Dept '$($s.Dept)' is not a department (case-sensitive).") }
        if ($s.Sam -notmatch '^[A-Za-z0-9._-]{1,20}$') { $problems.Add("staff.csv line ${row}: Sam '$($s.Sam)' must be 1-20 of A-Z a-z 0-9 . _ -.") }
        if ($sams.ContainsKey($s.Sam.ToLower())) { $problems.Add("staff.csv line ${row}: Sam '$($s.Sam)' duplicates line $($sams[$s.Sam.ToLower()]).") }
        $sams[$s.Sam.ToLower()] = $row
        $cn = "$($s.First) $($s.Last)"
        if ($cn -match '[,+"\\<>;=#/]') { $problems.Add("staff.csv line ${row}: name '$cn' contains a character that needs DN escaping.") }
        $key = "$($s.Dept)|$($cn.ToLower())"
        if ($cns.ContainsKey($key)) { $problems.Add("staff.csv line ${row}: '$cn' duplicates line $($cns[$key]) in the same OU.") }
        $cns[$key] = $row
    }

    if ($problems.Count) {
        throw ("Directory data is invalid; nothing was changed:`n  " + ($problems -join "`n  "))
    }

    $dn = { param($p) ConvertTo-LabDN -Path $p -DomainDN $d.DomainDN }
    [pscustomobject]@{
        DomainDN   = $d.DomainDN
        DomainDns  = $d.DomainDns
        OUs        = @($d.OUs | ForEach-Object { [pscustomobject]@{ Name = ($_ -split '/')[-1]; DN = & $dn $_; ParentDN = $(if ($_ -like '*/*') { & $dn (($_ -split '/' | Select-Object -SkipLast 1) -join '/') } else { $d.DomainDN }) } })
        UsersOUDN  = & $dn $d.UsersOU
        GroupsOUDN = & $dn $d.GroupsOU
        Groups     = @($d.Groups | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Description = $_.Description; DN = "CN=$($_.Name)," + (& $dn $d.GroupsOU) } })
        Computers  = @($d.Computers | ForEach-Object { [pscustomobject]@{ Name = $_.Name; OUDN = & $dn $_.OU } })
        Staff      = @($staff | ForEach-Object {
                        [pscustomobject]@{
                            Sam = $_.Sam; GivenName = $_.First; Surname = $_.Last; Name = "$($_.First) $($_.Last)"
                            Department = $_.Dept; Title = $_.Title
                            OUDN = & $dn "$($d.UsersOU)/$($_.Dept)"; Group = "SG-$($_.Dept)"
                            UPN = "$($_.Sam)@$($d.DomainDns)"
                        } })
    }
}

Export-ModuleMember -Function Import-LabDirectory, ConvertTo-LabDN
