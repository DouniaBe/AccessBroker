function Get-ABRuntimePaths {
    <#
    .SYNOPSIS
        Resolves the AccessBroker runtime storage paths.

    .DESCRIPTION
        Returns a structured object containing the directory and file
        paths used by AccessBroker.

        Uses the current user's home directory by default and supports
        a custom runtime location for isolated environments and testing.

        This function does not create, modify or delete any files
        or directories.

    .PARAMETER RuntimePath
        The root directory for AccessBroker runtime data.
        Defaults to the .accessbroker directory in the user's home.

    .EXAMPLE
        Get-ABRuntimePaths

        Returns the default runtime storage paths.

    .EXAMPLE
        Get-ABRuntimePaths -RuntimePath './runtime'

        Returns the storage paths for a custom runtime directory.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>

    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns',
        '',
        Justification = 'This private helper returns a structured collection of runtime paths. The existing name is retained for consistency with its callers.'
    )]
    [CmdletBinding()]
    param (
        [Parameter()]
        [ValidateScript(
            { -not [string]::IsNullOrWhiteSpace($_) },
            ErrorMessage = 'RuntimePath must not be null, empty or whitespace.'
        )]
        [string]$RuntimePath = (Join-Path -Path $HOME -ChildPath '.accessbroker')
    )

    # Resolve the path without requiring the directory to exist.
    $provider = $null
    $drive = $null

    $rootPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        $RuntimePath,
        [ref]$provider,
        [ref]$drive
    )

    # Runtime data must be stored on the file system.
    if ($provider.Name -ne 'FileSystem') {
        throw 'RuntimePath must refer to a file system path.'
    }

    # Derive all runtime directories from a single root path.
    $caPath = Join-Path -Path $rootPath -ChildPath 'ca'
    $certificatesPath = Join-Path -Path $rootPath -ChildPath 'certificates'
    $registryPath = Join-Path -Path $rootPath -ChildPath 'registry'
    $logsPath = Join-Path -Path $rootPath -ChildPath 'logs'
    $configPath = Join-Path -Path $rootPath -ChildPath 'config'
    $sshPath = Join-Path -Path $rootPath -ChildPath 'ssh'

    # Return named paths so callers use a consistent storage structure.
    [PSCustomObject]@{
        RootPath          = $rootPath
        CAPath            = $caPath
        CAPrivateKeyPath  = Join-Path -Path $caPath -ChildPath 'ca_key'
        CAPublicKeyPath   = Join-Path -Path $caPath -ChildPath 'ca_key.pub'
        CertificatesPath  = $certificatesPath
        RegistryPath      = $registryPath
        RegistryFilePath  = Join-Path -Path $registryPath -ChildPath 'certificates.json'
        RegistryLockPath  = Join-Path -Path $registryPath -ChildPath 'registry.lock'
        LogsPath          = $logsPath
        ConfigPath        = $configPath
        PolicyFilePath    = Join-Path -Path $configPath -ChildPath 'Policy.psd1'
        InventoryFilePath = Join-Path -Path $configPath -ChildPath 'Inventory.csv'
        SSHPath           = $sshPath
        KnownHostsPath    = Join-Path -Path $sshPath -ChildPath 'known_hosts'
    }
}