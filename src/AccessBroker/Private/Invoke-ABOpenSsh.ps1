function Invoke-ABOpenSsh {

    <#
    .SYNOPSIS
        Executes an approved remote action through OpenSSH.

    .DESCRIPTION
        Uses validated inventory information to establish a
        non-interactive SSH connection to a remote Linux server.

        Host verification is restricted to the supplied trusted
        known_hosts file. Unknown or changed host keys are rejected.

        Remote actions are selected from an explicit allowlist.
        Arbitrary remote shell commands are not accepted.

        Native process execution, output capture and timeout
        handling are delegated to Invoke-ABNativeProcess.

    .PARAMETER Server
        A validated inventory server object containing Host,
        Port, AdminUser and KeyPath properties.

    .PARAMETER Action
        The approved remote action to execute.

    .PARAMETER KnownHostsPath
        Absolute path to the trusted SSH known_hosts file.

    .PARAMETER TimeoutSeconds
        Maximum execution time for the local SSH process.

    .PARAMETER ConnectTimeoutSeconds
        Maximum time allowed for SSH connection establishment.
        This value is limited by the overall process timeout.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Invoke-ABOpenSsh -Server $server `
            -Action TestConnection `
            -KnownHostsPath $runtimePaths.KnownHostsPath

        Tests administrative SSH connectivity.

    .EXAMPLE
        Invoke-ABOpenSsh -Server $server `
            -Action GetPlatform `
            -KnownHostsPath $runtimePaths.KnownHostsPath

        Retrieves operating system identification information.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter(Mandatory)]
        [ValidateSet('TestConnection', 'GetPlatform')]
        [string]$Action,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$KnownHostsPath,

        [Parameter()]
        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds = 10

    )

    #region Validate server information

    $requiredProperties = @(
        'Host'
        'Port'
        'AdminUser'
        'KeyPath'
    )

    foreach ($propertyName in $requiredProperties) {

        if ($null -eq $Server.PSObject.Properties[$propertyName]) {

            throw "Server is missing the required property '$propertyName'."

        }

    }

    if (
        $Server.Host -isnot [string] -or
        [string]::IsNullOrWhiteSpace($Server.Host)
    ) {

        throw 'Server must contain a valid host.'

    }

    $serverHost = $Server.Host

    # Restrict the destination to a hostname or IP address.
    # Do not accept SSH URIs, user prefixes or command options.

    if ($serverHost.Contains(':')) {

        [System.Net.IPAddress]$ipAddress = $null

        if (
            $serverHost -cnotmatch '\A[0-9A-Fa-f:.]+\z' -or
            -not (
                [System.Net.IPAddress]::TryParse(
                    $serverHost,
                    [ref]$ipAddress
                )
            ) -or
            $ipAddress.AddressFamily -ne
                [System.Net.Sockets.AddressFamily]::InterNetworkV6
        ) {

            throw 'Server contains an invalid IPv6 address.'

        }

    }
    else {

        if (
            $serverHost -cnotmatch
                '\A[A-Za-z0-9][A-Za-z0-9.-]{0,253}\z'
        ) {

            throw 'Server contains an invalid SSH destination.'

        }

    }

    if (
        $Server.Port -isnot [int] -or
        $Server.Port -lt 1 -or
        $Server.Port -gt 65535
    ) {

        throw 'Server port must be an integer between 1 and 65535.'

    }

    if (
        $Server.AdminUser -isnot [string] -or
        $Server.AdminUser -cnotmatch
            '\A[A-Za-z0-9][A-Za-z0-9_.-]*\z'
    ) {

        throw 'Server contains an invalid administrative user name.'

    }

    if (
        $Server.KeyPath -isnot [string] -or
        [string]::IsNullOrWhiteSpace($Server.KeyPath)
    ) {

        throw 'Server must contain an SSH identity file path.'

    }

    #endregion

    #region Validate local SSH files

    $sshFiles = @{
        IdentityFile       = $Server.KeyPath
        UserKnownHostsFile = $KnownHostsPath
    }

    foreach ($fileName in $sshFiles.Keys) {

        $filePath = $sshFiles[$fileName]

        if (
            -not [System.IO.Path]::IsPathFullyQualified($filePath)
        ) {

            throw "$fileName must use an absolute file system path."

        }

        if (-not [System.IO.File]::Exists($filePath)) {

            throw "$fileName does not exist or is not accessible."

        }

    }

    $identityPath = $Server.KeyPath
    $trustedHostsPath = $KnownHostsPath

    # Use forward slashes for OpenSSH configuration values
    # when running on Windows.

    if ($IsWindows) {

        $identityPath = $identityPath.Replace('\', '/')

        $trustedHostsPath = $trustedHostsPath.Replace('\', '/')

    }

    # OpenSSH supports token and environment variable expansion
    # in certain path options. Reject ambiguous path characters.

    $unsupportedPathPattern = '["\\%$\p{Cc}]'

    if ($identityPath -cmatch $unsupportedPathPattern) {

        throw 'IdentityFile contains unsupported SSH path characters.'

    }

    if ($trustedHostsPath -cmatch $unsupportedPathPattern) {

        throw 'UserKnownHostsFile contains unsupported SSH path characters.'

    }

    #endregion

    #region Select approved remote action

    $remoteCommand = switch ($Action) {

        'TestConnection' {

            'true'

        }

        'GetPlatform' {

            'cat /etc/os-release'

        }

    }

    #endregion

    #region Locate OpenSSH client

    $commandParams = @{
        Name        = 'ssh'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshCommand = Get-Command @commandParams |
        Select-Object -First 1

    #endregion

    #region Construct SSH arguments

    $effectiveConnectTimeout = [Math]::Min(
        $ConnectTimeoutSeconds,
        $TimeoutSeconds
    )

    # Each entry is passed as a separate native process argument.
    # Quoted configuration values preserve spaces in file paths.

    $sshArguments = @(

        '-F'
        'none'

        '-T'

        '-n'

        '-o'
        'BatchMode=yes'

        '-o'
        'StrictHostKeyChecking=yes'

        '-o'
        ('UserKnownHostsFile="{0}"' -f $trustedHostsPath)

        '-o'
        'GlobalKnownHostsFile=none'

        '-o'
        'VerifyHostKeyDNS=no'

        '-o'
        'UpdateHostKeys=no'

        '-o'
        'PubkeyAuthentication=yes'

        '-o'
        'PreferredAuthentications=publickey'

        '-o'
        'PasswordAuthentication=no'

        '-o'
        'KbdInteractiveAuthentication=no'

        '-o'
        'NumberOfPasswordPrompts=0'

        '-o'
        'IdentitiesOnly=yes'

        '-o'
        ('IdentityFile="{0}"' -f $identityPath)

        '-o'
        'AddKeysToAgent=no'

        '-o'
        'ForwardAgent=no'

        '-o'
        'ForwardX11=no'

        '-o'
        'ClearAllForwardings=yes'

        '-o'
        'ControlMaster=no'

        '-o'
        'ControlPath=none'

        '-o'
        'ConnectionAttempts=1'

        '-o'
        "ConnectTimeout=$effectiveConnectTimeout"

        '-l'
        $Server.AdminUser

        '-p'
        ([string]$Server.Port)

        '--'

        $serverHost

        $remoteCommand

    )

    #endregion

    #region Execute SSH process

    $processParams = @{
        FilePath       = $sshCommand.Source
        ArgumentList   = $sshArguments
        TimeoutSeconds = $TimeoutSeconds
    }

    $processResult = Invoke-ABNativeProcess @processParams

    #endregion

    #region Return structured transport result

    return [pscustomobject][ordered]@{

        Transport      = 'OpenSsh'
        Host           = $serverHost
        Port           = $Server.Port
        Action         = $Action
        Success        = $processResult.Success
        ExitCode       = $processResult.ExitCode
        StandardOutput = $processResult.StandardOutput
        StandardError  = $processResult.StandardError
        TimedOut       = $processResult.TimedOut
        DurationMs     = $processResult.DurationMs

    }

    #endregion

}