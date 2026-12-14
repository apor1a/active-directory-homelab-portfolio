# Desired state of Sysmon and the Wazuh agent on lab Windows hosts, read by
# 50-sysmon.ps1 and 60-wazuh-agent.ps1. Data only (Import-PowerShellDataFile).
# A signer pattern is a regex matched against the Authenticode signer subject.
@{
    Sysmon = @{
        Url            = 'https://download.sysinternals.com/files/Sysmon.zip'
        # Installed binaries older than this are replaced; newer ones are kept.
        MinimumVersion = '15.22'
        SignerPattern  = '^CN=Microsoft Corporation,'
        ServiceName    = 'Sysmon64'
        Channel        = 'Microsoft-Windows-Sysmon/Operational'
        # sysmon-modular balanced profile for Sysmon 15.21 (schema 4.91), MIT licence.
        # Release configs-a45dedb13a43, built from commit a45dedb13a43c0d8ea1fc6b580a0ac396fa74457.
        # The hash is the one in that release's SHA256SUMS.
        ConfigFile     = 'sysmonconfig.xml'
        ConfigSource   = 'https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig-15.21.xml'
        ConfigSha256   = '64BEC37BA849C5F2934A55D2A29E7DDFAE46A30D56F7F2908D1F8A454898797E'
    }

    Wazuh = @{
        # Must not be newer than the manager on SIEM01 (held at 4.14.8).
        Version       = '4.14.8'
        MsiUrl        = 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.8-1.msi'
        SignerPattern = '^CN="?Wazuh'
        DisplayName   = 'Wazuh Agent'
        ServiceName   = 'WazuhSvc'
        InstallDir    = 'C:\Program Files (x86)\ossec-agent'
        Manager       = '10.10.10.20'
        Group         = 'windows'
    }
}
