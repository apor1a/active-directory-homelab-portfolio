# Desired state of the staged weaknesses (10-, 20-) and the decoy (30-). Data only.
# Each account has two states: Weak (the exercise) and Hardened (the fix).
# Passwords are never here: the weak one comes from the env var named in
# PasswordEnv, and Hardened always sets a fresh random one.
@{
    DomainDN  = 'DC=ad,DC=bluegillbass,DC=lab'
    DomainDns = 'ad.bluegillbass.lab'

    # T1558.003. A legacy document-management service account with an SPN.
    # msDS-SupportedEncryptionTypes: 4 = RC4 only, 24 = AES128 + AES256.
    # Since the 2026 KDC changes an account with no value gets AES only, so
    # RC4 tickets need this explicit legacy exception.
    Kerberoast = @{
        Sam         = 'svc-docmgmt'
        OU          = 'OU=ServiceAccounts'
        Description = 'Document management SQL service'
        Spn         = 'MSSQLSvc/ms01.ad.bluegillbass.lab:1433'
        PasswordEnv = 'LAB_WEAK_SVC_PASSWORD'
        Weak        = @{ EncryptionTypes = 4 }
        Hardened    = @{ EncryptionTypes = 24 }
    }

    # T1558.004. A Records scan-to-folder account with Kerberos
    # pre-authentication turned off (DONT_REQ_PREAUTH).
    AsRep = @{
        Sam         = 'svc-scanrecords'
        OU          = 'OU=ServiceAccounts'
        Description = 'Records department scan-to-folder account'
        PasswordEnv = 'LAB_WEAK_ASREP_PASSWORD'
        Weak        = @{ DoesNotRequirePreAuth = $true }
        Hardened    = @{ DoesNotRequirePreAuth = $false }
    }

    # Detection decoy for Sigma 310be3f0 / Wazuh 100201, not a weakness. An SPN
    # with no service behind it, so any ticket request for it is enumeration.
    # AES only with a random 32-character password: requested, never cracked.
    Decoy = @{
        Sam             = 'svc-ediscovery'
        OU              = 'OU=ServiceAccounts'
        Description     = 'eDiscovery review platform SQL service'
        Spn             = 'MSSQLSvc/ediscovery.ad.bluegillbass.lab:1433'
        EncryptionTypes = 24
    }
}
