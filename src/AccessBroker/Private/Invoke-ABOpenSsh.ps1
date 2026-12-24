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

    .PARAMETER CertificatePath
        Path to the ED25519 validation certificate.
        For TestCertificateLogin, the supplied server object
        identifies the validation account and its private key.
        The exact certificate must be loaded in the local SSH agent.
    .PARAMETER ControlPath
        Path to the dedicated administrative recovery socket.
        When supplied, normal remote actions must reuse the
        existing connection without opening a new connection.
    .PARAMETER DeploymentId
        Unique deployment identifier containing 32 lowercase
        hexadecimal characters. Required for deployment actions.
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
            'ProbeSudoInvalidArguments',
            'PrepareDeployment',
            'ApplyDeployment',
            'RollbackDeployment',
            'CompleteDeployment',
            'StartRecoveryConnection',
            'CheckRecoveryConnection',
            'CloseRecoveryConnection',
            'TestCertificateLogin',
            'RemoveDeploymentFiles'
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
        [string]$RemotePath,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$DeploymentId,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$ControlPath,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$CertificatePath
    )

    $recoveryActions = @(
        'StartRecoveryConnection'
        'CheckRecoveryConnection'
        'CloseRecoveryConnection'
    )

    if (
        $Action -in $recoveryActions -and
        -not $PSBoundParameters.ContainsKey('ControlPath')
    ) {
        throw 'ControlPath is required for recovery actions.'
    }

    if (
        $PSBoundParameters.ContainsKey('ControlPath') -and
        $ControlPath -cnotmatch '\A/tmp/ab-[a-f0-9]{32}/control\z'
    ) {
        throw 'ControlPath must refer to a dedicated recovery socket.'
    }

    if ($Action -eq 'TestCertificateLogin') {

        if (
            [string]::IsNullOrWhiteSpace($CertificatePath) -or
            -not [System.IO.Path]::IsPathFullyQualified($CertificatePath) -or
            $CertificatePath -cmatch '["\\%$\p{Cc}]'
        ) {
            throw 'CertificatePath must refer to an absolute, supported certificate path.'
        }

        if ($PSBoundParameters.ContainsKey('ControlPath')) {
            throw 'ControlPath is not allowed for certificate authentication.'
        }
    }
    elseif ($PSBoundParameters.ContainsKey('CertificatePath')) {
        throw 'CertificatePath is only supported by TestCertificateLogin.'
    }

    # Validate the identifier before any deployment operation.
    if ($Action -in @(
        'PrepareDeployment'
        'ApplyDeployment'
        'RollbackDeployment'
        'CompleteDeployment'
        'RemoveDeploymentFiles'
    )) {
        if ($DeploymentId -cnotmatch '\A[a-f0-9]{32}\z') {
            throw 'DeploymentId must contain 32 lowercase hexadecimal characters.'
        }
    }
    elseif ($PSBoundParameters.ContainsKey('DeploymentId')) {
        throw 'DeploymentId is only supported by deployment actions.'
    }

    #region Validate server information

    Assert-ABTransportServer -Server $Server -ErrorAction Stop
    $serverHost = $Server.Host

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
        $pathParams = @{
            LocalPath   = $LocalPath
            RemotePath  = $RemotePath
            ErrorAction = 'Stop'
        }

        Assert-ABTransportFilePath @pathParams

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

    $connectionOptions = @(
        '-o'
        'ControlMaster=no'
        '-o'
        'ControlPath=none'
    )

    if ($PSBoundParameters.ContainsKey('ControlPath')) {

        if (-not ($IsLinux -or $IsMacOS)) {
            throw 'Recovery connections require Linux or macOS.'
        }

        $directoryPath = Split-Path $ControlPath -Parent

        $directoryInfo = Get-Item `
            -LiteralPath $directoryPath `
            -Force `
            -ErrorAction Stop

        if (
            $directoryInfo -isnot [System.IO.DirectoryInfo] -or
            $null -ne $directoryInfo.LinkTarget -or
            [int][System.IO.File]::GetUnixFileMode($directoryPath) -ne 448
        ) {
            throw 'Recovery directory must be a regular directory with 0700 permissions.'
        }

        $socketInfo = [System.IO.FileInfo]::new($ControlPath)

        if ($null -ne $socketInfo.LinkTarget) {
            throw 'Recovery socket must not be a symbolic link.'
        }

        $connectionOptions = @(
            '-o'
            'ControlMaster=no'
            '-o'
            "ControlPath=$ControlPath"
        )

        if ($Action -eq 'StartRecoveryConnection') {

            if (Test-Path -LiteralPath $ControlPath) {
                throw 'Recovery socket already exists.'
            }

            $connectionOptions[1] = 'ControlMaster=yes'

            $connectionOptions += @(
                '-o'
                'ControlPersist=no'
                '-o'
                'ServerAliveInterval=15'
                '-o'
                'ServerAliveCountMax=3'
            )
        }
        elseif ($Action -notin $recoveryActions) {

            # Refuse a fresh network connection if the socket
            # is unavailable.
            $connectionOptions += @(
                '-o'
                'ProxyCommand=/usr/bin/false'
            )
        }
    }

    $authenticationIdentityPath = $identityPath

    if ($Action -eq 'TestCertificateLogin') {

        # Select the exact certificate identity loaded in ssh-agent.
        $authenticationIdentityPath = $CertificatePath
    }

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
        ('IdentityFile="{0}"' -f $authenticationIdentityPath)

        '-o'
        'AddKeysToAgent=no'

        '-o'
        'ForwardAgent=no'

        '-o'
        'ForwardX11=no'

        '-o'
        'ClearAllForwardings=yes'

        $connectionOptions

        '-o'
        'ConnectionAttempts=1'

        '-o'
        "ConnectTimeout=$effectiveConnectTimeout"
    )

    #endregion

    if ($Action -eq 'TestCertificateLogin') {

        if (-not [System.IO.File]::Exists($CertificatePath)) {
            throw 'CertificatePath does not exist.'
        }

        $companionPath = "$CertificatePath-cert.pub"

        if (
            Get-Item -LiteralPath $companionPath `
                -Force `
                -ErrorAction SilentlyContinue
        ) {
            throw 'An unexpected companion certificate exists.'
        }

        $certificateLine = Get-Content `
            -LiteralPath $CertificatePath `
            -TotalCount 1 `
            -ErrorAction Stop

        if (
            $certificateLine -cnotmatch
                '\Assh-ed25519-cert-v01@openssh\.com[ \t]+'
        ) {
            throw 'An ED25519 SSH certificate is required.'
        }

        $securityArguments += @(
            '-o'
            'PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com'
            '-o'
            'HostbasedAuthentication=no'
        )
    }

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
    elseif ($Action -in $recoveryActions) {

        $actionArguments = @(
            '-l'
            $Server.AdminUser
            '-p'
            ([string]$Server.Port)
        )

        switch ($Action) {

            'StartRecoveryConnection' {
                $actionArguments += @('-N', '-f')
            }

            'CheckRecoveryConnection' {
                $actionArguments += @('-O', 'check')
            }

            'CloseRecoveryConnection' {
                $actionArguments += @('-O', 'exit')
            }
        }

        $actionArguments += @(
            '--'
            $serverHost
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

            'TestCertificateLogin' {
                'true'
            }
            'RemoveDeploymentFiles' {
                "/usr/bin/rm -f -- accessbroker-stage-${DeploymentId}.pub accessbroker-stage-${DeploymentId}.principals"
            }
            'PrepareDeployment' {
                "LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy prepare $DeploymentId"
            }
            'ApplyDeployment' {
                "LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy apply $DeploymentId"
            }
            'RollbackDeployment' {
                "LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy rollback $DeploymentId"
            }
            'CompleteDeployment' {
                "LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy complete $DeploymentId"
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