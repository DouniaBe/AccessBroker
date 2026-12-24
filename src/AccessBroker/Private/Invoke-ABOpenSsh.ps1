function Invoke-ABOpenSsh {

    <#
    .SYNOPSIS
        Executes an approved remote action through OpenSSH.

    .DESCRIPTION
        Uses validated inventory information to establish a
        non-interactive connection to a remote Linux server.

        Supports administrative connectivity checks, operating
        system identification, controlled file transfers and
        restricted sudo capability checks.

        Host verification is restricted to the supplied trusted
        known_hosts file. Unknown or changed host keys are rejected.

        Remote actions are selected from an explicit allowlist.
        Arbitrary remote shell commands are not accepted.

        File transfers are restricted to temporary deployment
        filenames within the remote administrative user's
        home directory.

        Only regular UTF-8 text files of up to one MiB are
        accepted for transfer. Recognizable private key
        material is rejected.

        The caller must supply trusted local deployment files
        and generate a unique remote staging filename for each
        transfer. Concurrent local file modifications are not
        supported.

        Sudo capability checks use fixed remote commands.
        Cached sudo authentication must not influence the checks.

        Native process execution, output capture and timeout
        handling are delegated to Invoke-ABNativeProcess.

    .PARAMETER Server
        A validated inventory server object containing Host,
        Port, AdminUser and KeyPath properties.

    .PARAMETER Action
        The approved remote action to execute.

    .PARAMETER KnownHostsPath
        Absolute path to the trusted SSH known_hosts file.

    .PARAMETER LocalPath
        Absolute path to a local deployment file.
        Required only for CopyFile.

    .PARAMETER RemotePath
        Temporary deployment filename relative to the remote
        administrative user's home directory.
        Required only for CopyFile.

    .PARAMETER TimeoutSeconds
        Maximum execution time for the local OpenSSH process.

    .PARAMETER ConnectTimeoutSeconds
        Maximum time allowed for connection establishment.
        Limited by the overall process timeout.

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

    .EXAMPLE
        $transferParams = @{
            Server         = $server
            Action         = 'CopyFile'
            KnownHostsPath = $runtimePaths.KnownHostsPath
            LocalPath      = '/tmp/ca_key.pub'
            RemotePath     = 'accessbroker-stage-{0}.pub' -f (
                [guid]::NewGuid().ToString('N')
            )
        }

        Invoke-ABOpenSsh @transferParams

        Copies a public deployment file to a temporary
        filename in the remote administrative user's home
        directory.

    .EXAMPLE
        $sudoParams = @{
            Server         = $server
            Action         = 'ValidateSudo'
            KnownHostsPath = $runtimePaths.KnownHostsPath
        }

        Invoke-ABOpenSsh @sudoParams

        Executes the approved SSH configuration validation
        helper without interactive sudo authentication.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter(Mandatory)]
        [ValidateSet(
            'TestConnection',
            'GetPlatform',
            'CopyFile',
            'GetSudoPolicy',
            'ValidateSudo',
            'ProbeSudoDenied',
            'ProbeSudoInvalidArguments'
        )]
        [string]$Action,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$KnownHostsPath,

        [Parameter()]
        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds = 10,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$LocalPath,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RemotePath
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

    # Normalize Windows path separators for SSH configuration.

    if ($IsWindows) {

        $identityPath = $identityPath.Replace('\', '/')

        $trustedHostsPath = $trustedHostsPath.Replace('\', '/')
    }

    # Reject characters that could affect SSH configuration
    # parsing or trigger token and environment expansion.

    $unsupportedPathPattern = '["\\%$\p{Cc}]'

    if ($identityPath -cmatch $unsupportedPathPattern) {

        throw 'IdentityFile contains unsupported SSH path characters.'
    }

    if ($trustedHostsPath -cmatch $unsupportedPathPattern) {

        throw 'UserKnownHostsFile contains unsupported SSH path characters.'
    }

    #endregion

    #region Validate action-specific parameters

    $isFileTransfer = $Action -eq 'CopyFile'

    $transferSource = $null

    if (-not $isFileTransfer) {

        if (
            $PSBoundParameters.ContainsKey('LocalPath') -or
            $PSBoundParameters.ContainsKey('RemotePath')
        ) {
            throw 'LocalPath and RemotePath are only supported by CopyFile.'
        }
    }
    else {

        if (
            [string]::IsNullOrWhiteSpace($LocalPath) -or
            [string]::IsNullOrWhiteSpace($RemotePath)
        ) {
            throw 'CopyFile requires both LocalPath and RemotePath.'
        }

        # Only permit unique temporary deployment filenames.
        # Absolute paths, directory traversal, shell characters
        # and arbitrary remote destinations are not accepted.

        $remotePathPattern = (
            '\Aaccessbroker-stage-[a-f0-9]{32}\.' +
            '(?:pub|conf|principals|txt)\z'
        )

        if ($RemotePath -cnotmatch $remotePathPattern) {

            throw 'RemotePath must be a valid temporary deployment filename.'
        }

        if (
            -not [System.IO.Path]::IsPathFullyQualified($LocalPath)
        ) {
            throw 'LocalPath must use an absolute file system path.'
        }

        if ($LocalPath -cmatch '\p{Cc}') {

            throw 'LocalPath contains unsupported control characters.'
        }

        $itemParams = @{
            LiteralPath = $LocalPath
            Force       = $true
            ErrorAction = 'Stop'
        }

        $localFile = Get-Item @itemParams

        if ($localFile -isnot [System.IO.FileInfo]) {

            throw 'LocalPath must refer to a regular file.'
        }

        if (
            $null -ne $localFile.LinkTarget -or
            (
                $localFile.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
            )
        ) {
            throw 'LocalPath must not refer to a symbolic link.'
        }

        $transferSource = $localFile.FullName

        # On Unix, explicitly reject special files such as
        # named pipes before attempting to read their content.

        if ($IsLinux -or $IsMacOS) {

            $testCommandParams = @{
                Name        = 'test'
                CommandType = 'Application'
                ErrorAction = 'Stop'
            }

            $testCommand = Get-Command @testCommandParams |
                Select-Object -First 1

            $fileCheckParams = @{
                FilePath       = $testCommand.Source
                ArgumentList   = @('-f', $transferSource)
                TimeoutSeconds = [Math]::Min(5, $TimeoutSeconds)
            }

            $fileCheckResult = Invoke-ABNativeProcess @fileCheckParams

            if (
                -not $fileCheckResult.Success -or
                $fileCheckResult.ExitCode -ne 0
            ) {
                throw 'LocalPath must refer to a regular file.'
            }
        }

        $maximumFileSize = 1MB

        if ($localFile.Length -gt $maximumFileSize) {

            throw 'The deployment file exceeds the supported size limit.'
        }

        # The administrative SSH identity must never be
        # selected as a deployment file.

        $sourceComparison = if ($IsWindows -or $IsMacOS) {

            [System.StringComparison]::OrdinalIgnoreCase

        }
        else {

            [System.StringComparison]::Ordinal
        }

        if (
            [string]::Equals(
                $transferSource,
                [System.IO.Path]::GetFullPath($Server.KeyPath),
                $sourceComparison
            )
        ) {
            throw 'The administrative SSH identity must not be transferred.'
        }

        # Deployment material consists of public keys,
        # configuration fragments and principal lists.
        # Reject binary files and recognizable private keys.

        try {

            $fileBytes = [System.IO.File]::ReadAllBytes(
                $transferSource
            )

            if ($fileBytes.Length -gt $maximumFileSize) {

                throw 'Deployment file exceeds the supported size limit.'
            }

            $utf8Encoding = [System.Text.UTF8Encoding]::new(
                $false,
                $true
            )

            $fileContent = $utf8Encoding.GetString($fileBytes)

        }
        catch {

            throw 'The deployment file must be a readable UTF-8 text file.'
        }

        if (
            $fileContent -cmatch
                '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]'
        ) {
            throw 'Binary deployment files are not supported.'
        }

        if (
            $fileContent -match
                '-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----' -or
            $fileContent -match
                '(?m)^PuTTY-User-Key-File-'
        ) {
            throw 'Private key material must not be transferred.'
        }
    }

    #endregion

    #region Select OpenSSH application

    $applicationName = if ($isFileTransfer) {

        'scp'

    }
    else {

        'ssh'
    }

    $commandParams = @{
        Name        = $applicationName
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshCommand = Get-Command @commandParams |
        Select-Object -First 1

    #endregion

    #region Construct common security arguments

    $effectiveConnectTimeout = [Math]::Min(
        $ConnectTimeoutSeconds,
        $TimeoutSeconds
    )

    # Ignore user and system SSH configuration files.
    # Only the explicitly selected connection options are used.

    $baseArguments = @(
        '-F'
        'none'
    )

    if ($isFileTransfer) {

        # SCP batch mode prevents interactive prompts.
        # The default SFTP transfer protocol is retained.

        $baseArguments += '-B'

    }
    else {

        # Disable terminal allocation and SSH standard input.

        $baseArguments += @(
            '-T'
            '-n'
        )
    }

    # The same security options apply to SSH and SCP.
    # Each entry is passed as a separate native argument.

    $securityArguments = @(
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
    )

    #endregion

    #region Construct action-specific arguments

    if ($isFileTransfer) {

        # IPv6 SCP destination addresses must be bracketed
        # to distinguish the address from the remote path.

        $destinationHost = if ($serverHost.Contains(':')) {

            '[{0}]' -f $serverHost

        }
        else {

            $serverHost
        }

        $remoteDestination = '{0}@{1}:{2}' -f (
            $Server.AdminUser,
            $destinationHost,
            $RemotePath
        )

        # SCP uses uppercase -P for the SSH port.
        # The absolute source path prevents interpretation
        # of the source as another remote destination.

        $actionArguments = @(
            '-P'
            ([string]$Server.Port)

            '--'

            $transferSource
            $remoteDestination
        )

    }
    else {

        # Only predefined commands may be executed.
        #
        # Sudo commands use absolute executable paths,
        # non-interactive mode and ignored cached credentials.
        #
        # The C locale makes sudo diagnostics more consistent
        # across supported Linux distributions.

        $remoteCommand = switch ($Action) {

            'TestConnection' {

                'true'
            }

            'GetPlatform' {

                'cat /etc/os-release'
            }

            'GetSudoPolicy' {

                'LC_ALL=C /usr/bin/sudo -n -k -l'
            }

            'ValidateSudo' {

                'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy validate'
            }

            'ProbeSudoDenied' {

                # The identity command does not modify
                # the remote system if unexpectedly permitted.

                'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/bin/id'
            }

            'ProbeSudoInvalidArguments' {

                # Extra arguments must not be accepted by
                # the restricted deployment authorization.

                'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy validate extra'
            }
        }

        $actionArguments = @(
            '-l'
            $Server.AdminUser

            '-p'
            ([string]$Server.Port)

            '--'

            $serverHost
            $remoteCommand
        )
    }

    $sshArguments = @(
        $baseArguments
        $securityArguments
        $actionArguments
    )

    #endregion

    #region Execute OpenSSH process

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