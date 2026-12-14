# Desired state of the directory. Data only: read with Import-PowerShellDataFile,
# which refuses anything that is not a literal, so no code can run from here.
# OU paths are written parent-first with '/' separators and are relative to
# DomainDN. Order matters: a parent must be listed before its children.
@{
    DomainDN  = 'DC=ad,DC=bluegillbass,DC=lab'
    DomainDns = 'ad.bluegillbass.lab'

    OUs = @(
        'Tier0'
        'Corp'
        'ServiceAccounts'
        'Disabled'
        'Corp/Users'
        'Corp/Groups'
        'Corp/Workstations'
        'Corp/Servers'
        'Corp/Users/Legal'
        'Corp/Users/Finance'
        'Corp/Users/HR'
        'Corp/Users/IT'
        'Corp/Users/Records'
    )

    # Each department has an OU at UsersOU/<Dept> and a group named SG-<Dept>.
    Departments = @('Legal', 'Finance', 'HR', 'IT', 'Records')
    UsersOU     = 'Corp/Users'
    GroupsOU    = 'Corp/Groups'

    Groups = @(
        @{ Name = 'SG-Legal';         Description = 'Members of the Legal department' }
        @{ Name = 'SG-Finance';       Description = 'Members of the Finance department' }
        @{ Name = 'SG-HR';            Description = 'Members of the HR department' }
        @{ Name = 'SG-IT';            Description = 'Members of the IT department' }
        @{ Name = 'SG-Records';       Description = 'Members of the Records department' }
        @{ Name = 'SG-FileServer-RW'; Description = 'Read/write access to the MS01 file share' }
    )

    # Domain controllers are deliberately absent: they stay in the built-in
    # OU=Domain Controllers, which carries the Default Domain Controllers Policy.
    Computers = @(
        @{ Name = 'MS01'; OU = 'Corp/Servers' }
    )

    StaffCsv = 'staff.csv'
}
