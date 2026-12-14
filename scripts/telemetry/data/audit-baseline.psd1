# Desired state of the BB-Audit-Baseline GPO, read by 40-audit-gpos.ps1.
# Data only: Import-PowerShellDataFile refuses anything that is not a literal.
# Subcategory GUIDs are from MS-GPAC 2.2.1.2. Value: 1 Success, 2 Failure,
# 3 Success and Failure. The list repeats the Windows Server defaults on
# purpose, so the effective policy is the whole list and nothing is implied.
@{
    GpoName    = 'BB-Audit-Baseline'
    GpoComment = 'Advanced audit, 4688 command line, PowerShell logging. Managed by scripts/telemetry/40-audit-gpos.ps1.'

    AuditSubcategories = @(
        # System
        @{ Name = 'Security State Change';              Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Value = 1 }
        @{ Name = 'System Integrity';                   Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'; Value = 3 }
        @{ Name = 'Other System Events';                Guid = '{0CCE9214-69AE-11D9-BED3-505054503030}'; Value = 3 }
        # Logon/Logoff (4624, 4625, 4634, 4672)
        @{ Name = 'Logon';                              Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Value = 3 }
        @{ Name = 'Logoff';                             Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; Value = 1 }
        @{ Name = 'Account Lockout';                    Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; Value = 3 }
        @{ Name = 'Special Logon';                      Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Value = 1 }
        @{ Name = 'Network Policy Server';              Guid = '{0CCE9243-69AE-11D9-BED3-505054503030}'; Value = 3 }
        # Object Access (5140)
        @{ Name = 'File Share';                         Guid = '{0CCE9224-69AE-11D9-BED3-505054503030}'; Value = 3 }
        # Detailed Tracking (4688)
        @{ Name = 'Process Creation';                   Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Value = 1 }
        # Policy Change
        @{ Name = 'Audit Policy Change';                Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Value = 1 }
        @{ Name = 'Authentication Policy Change';       Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'; Value = 1 }
        # Account Management (4720, 4728, 4740)
        @{ Name = 'User Account Management';            Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Value = 3 }
        @{ Name = 'Computer Account Management';        Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; Value = 1 }
        @{ Name = 'Security Group Management';          Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Value = 1 }
        # DS Access
        @{ Name = 'Directory Service Access';           Guid = '{0CCE923B-69AE-11D9-BED3-505054503030}'; Value = 1 }
        # Account Logon (4768, 4769, 4776)
        @{ Name = 'Credential Validation';              Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Value = 3 }
        @{ Name = 'Kerberos Service Ticket Operations'; Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Value = 3 }
        @{ Name = 'Kerberos Authentication Service';    Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Value = 3 }
    )

    # Administrative Template values, written to Registry.pol with Set-GPRegistryValue.
    # All sit under a Policies key, so removing the GPO removes them.
    RegistryValues = @(
        @{ Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; ValueName = 'ProcessCreationIncludeCmdLine_Enabled'; Type = 'DWord'; Value = 1 }
        @{ Key = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; ValueName = 'EnableScriptBlockLogging'; Type = 'DWord'; Value = 1 }
        @{ Key = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; ValueName = 'EnableModuleLogging'; Type = 'DWord'; Value = 1 }
        @{ Key = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'; ValueName = '*'; Type = 'String'; Value = '*' }
    )

    # Security Options, written to GptTmpl.inf [Registry Values] (MS-GPSB 2.2.5).
    # Type 4 is REG_DWORD. "Audit: Force audit policy subcategory settings".
    SecurityRegistryValues = @(
        @{ Name = 'MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy'; Type = 4; Value = '1' }
    )
}
