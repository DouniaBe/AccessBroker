function Invoke-ABFakeTransport {

    <#
    .SYNOPSIS
        Simulates an approved remote transport action.

    .DESCRIPTION
        Provides deterministic transport responses without
        starting native processes or connecting to remote servers.

        Supports connectivity checks, platform identification,
        deployment file transfers and restricted sudo checks.

        Supports successful execution and predefined failure
        scenarios to test orchestration, error handling and
        large-scale deployment workflows.

        Returns the same result structure as Invoke-ABOpenSsh.

        Simulated platform information, permission listings and
        execution durations are test data and do not represent
        actual remote systems.

        Simulated file transfers validate the supplied path
        parameters but do not read, create or transfer files.

        Under the default sudo scenario, the approved validation
        command succeeds and forbidden sudo probes are refused.

    .PARAMETER Server
        A validated inventory server object containing Host,
        Port, AdminUser and KeyPath properties.

    .PARAMETER Action
        The approved remote action to simulate.

    .PARAMETER Scenario
        The predefined transport behavior to simulate.

        SudoPolicyTooBroad and DeploymentSudoPolicy are
        supported only by GetSudoPolicy.

        SudoProbeAllowed is supported only by the two sudo
        rejection probes.

    .PARAMETER DelayMilliseconds
        Optional actual delay per simulated transport action.
        Defaults to zero. Used for parallel deployment measurements.
        Reported transport durations remain simulated test data.

    .PARAMETER Platform
        The simulated Linux distribution used by the transport.

    .PARAMETER TimeoutSeconds
        The overall execution timeout represented by the
        simulated timeout scenario.

    .PARAMETER ConnectTimeoutSeconds
        The configured connection timeout. Accepted for
        compatibility with the real transport interface.

    .PARAMETER LocalPath
        Absolute simulated source file path.
        Required only for CopyFile.

    .PARAMETER RemotePath
        Simulated temporary deployment filename relative
        to the administrative user's home directory.
        Required only for CopyFile.

    .PARAMETER CertificatePath
        Path to the ED25519 validation certificate.
        For TestCertificateLogin, the supplied server object
        identifies the validation account and its private key.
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
        Invoke-ABFakeTransport -Server $server `
            -Action TestConnection

        Simulates successful SSH connectivity.

    .EXAMPLE
        Invoke-ABFakeTransport -Server $server `
            -Action GetPlatform `
            -Platform AlmaLinux

        Returns simulated AlmaLinux identification information.

    .EXAMPLE
        Invoke-ABFakeTransport -Server $server `
            -Action TestConnection `
            -Scenario AuthenticationFailure

        Simulates rejected SSH authentication.

    .EXAMPLE
        Invoke-ABFakeTransport -Server $server `
            -Action TestConnection `
            -Scenario Timeout `
            -TimeoutSeconds 10

        Simulates a process timeout without waiting ten seconds.

    .EXAMPLE
        $transferParams = @{
            Server     = $server
            Action     = 'CopyFile'
            LocalPath  = '/tmp/ca_key.pub'
            RemotePath = 'accessbroker-stage-{0}.pub' -f (
                [guid]::NewGuid().ToString('N')
            )
        }

        Invoke-ABFakeTransport @transferParams

        Simulates a successful file transfer.

    .EXAMPLE
        Invoke-ABFakeTransport -Server $server `
            -Action GetSudoPolicy `
            -Scenario SudoPolicyTooBroad

        Simulates a successful policy query that reveals
        unrestricted passwordless sudo permissions.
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

        [Parameter()]
        [ValidateSet(
            'Success',
            'ConnectionFailure',
            'AuthenticationFailure',
            'HostKeyFailure',
            'ChangedHostKey',
            'RemoteCommandFailure',
            'Timeout',
            'SudoPolicyTooBroad',
            'DeploymentSudoPolicy',
            'SudoProbeAllowed'
        )]
        [string]$Scenario = 'Success',

        [Parameter()]
        [ValidateSet('Ubuntu', 'AlmaLinux')]
        [string]$Platform = 'Ubuntu',

        [Parameter()]
        [ValidateRange(0, 1000)]
        [int]$DelayMilliseconds = 0,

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

    #region Validate action-specific parameters

    $isFileTransfer = $Action -eq 'CopyFile'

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

        # No local file existence or content checks are
        # performed in simulation mode.
    }

    #endregion

    #region Validate scenario compatibility

    if (
        $Scenario -in @('SudoPolicyTooBroad', 'DeploymentSudoPolicy') -and
        $Action -ne 'GetSudoPolicy'
    ) {
        throw "$Scenario is only supported by GetSudoPolicy."
    }

    if (
        $Scenario -eq 'SudoProbeAllowed' -and
        $Action -notin @(
            'ProbeSudoDenied'
            'ProbeSudoInvalidArguments'
        )
    ) {
        throw 'SudoProbeAllowed is only supported by sudo rejection probes.'
    }

    #endregion

    #region Initialize transport result

    $effectiveConnectTimeout = [Math]::Min(
        $ConnectTimeoutSeconds,
        $TimeoutSeconds
    )

    $result = [ordered]@{
        Transport      = 'Fake'
        Host           = $serverHost
        Port           = $Server.Port
        Action         = $Action
        Success        = $false
        ExitCode       = $null
        StandardOutput = ''
        StandardError  = ''
        TimedOut       = $false
        DurationMs     = 0
    }

    #endregion

    # Optional actual delay for measuring parallel execution.
    if ($DelayMilliseconds -gt 0) {
        Start-Sleep -Milliseconds $DelayMilliseconds
    }

    #region Simulate transport scenario

    switch ($Scenario) {
        { $_ -in @('Success', 'DeploymentSudoPolicy') } {
            $result.Success = $true
            $result.ExitCode = 0
            $result.DurationMs = 25

            switch ($Action) {
                'TestConnection' {
                    $result.StandardOutput = ''
                }

                'GetPlatform' {
                    switch ($Platform) {
                        'Ubuntu' {
                            $result.StandardOutput = @'
NAME="Ubuntu"
ID=ubuntu
ID_LIKE=debian
VERSION_ID="24.04"
'@
                        }

                        'AlmaLinux' {
                            $result.StandardOutput = @'
NAME="AlmaLinux"
ID=almalinux
ID_LIKE="rhel centos fedora"
VERSION_ID="9"
'@
                        }
                    }
                }

                'CopyFile' {
                    $result.StandardOutput = ''
                }

                'GetSudoPolicy' {
                    # Model password-based administrative
                    # access separately from the restricted
                    # passwordless deployment permission.

                    $passwordRule = if ($Platform -eq 'Ubuntu') {
                        '    (ALL : ALL) ALL'
                    }
                    else {
                        '    (ALL) ALL'
                    }

                    $result.StandardOutput = @(
                        (
                            'User {0} may run the following commands on {1}:' -f
                            $Server.AdminUser,
                            $serverHost
                        )
                        $passwordRule
                        '    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate'
                    ) -join "`n"
                }

                'ValidateSudo' {
                    $result.StandardOutput = (
                        'SSH configuration is valid.'
                    )
                }

                'StartRecoveryConnection' {
                    $result.StandardOutput = 'AB_RECOVERY_STARTED'
                }
                'CheckRecoveryConnection' {
                    $result.StandardOutput = 'AB_RECOVERY_READY'
                }
                'CloseRecoveryConnection' {
                    $result.StandardOutput = 'AB_RECOVERY_CLOSED'
                }
                'TestCertificateLogin' {
                    $result.StandardOutput = ''
                }
                'RemoveDeploymentFiles' {
                    $result.StandardOutput = ''
                }
                'PrepareDeployment' {
                    $result.StandardOutput = 'AB_PREPARED'
                }
                'ApplyDeployment' {
                    $result.StandardOutput = (
                        @(
                            'AB_CONFIGURATION_VALIDATED'
                            'AB_RELOAD_SUCCEEDED'
                        ) -join "`n"
                    )
                }
                'RollbackDeployment' {
                    $result.StandardOutput = 'AB_ROLLBACK_SUCCEEDED'
                }
                'CompleteDeployment' {
                    $result.StandardOutput = 'AB_COMPLETED'
                }
                'ProbeSudoDenied' {
                    # Under a correctly restricted policy,
                    # this command must fail.

                    $result.Success = $false
                    $result.ExitCode = 1

                    $result.StandardError = (
                        'sudo: a password is required'
                    )
                }

                'ProbeSudoInvalidArguments' {
                    $result.Success = $false
                    $result.ExitCode = 1

                    $result.StandardError = (
                        'sudo: a password is required'
                    )
                }
            }
        }

        'ConnectionFailure' {
            $result.ExitCode = 255

            $result.StandardError = (
                'ssh: connect to host {0} port {1}: Connection refused' -f
                $serverHost,
                $Server.Port
            )

            $result.DurationMs = 50
        }

        'AuthenticationFailure' {
            $result.ExitCode = 255

            $result.StandardError = (
                '{0}@{1}: Permission denied (publickey).' -f
                $Server.AdminUser,
                $serverHost
            )

            $result.DurationMs = 75
        }

        'HostKeyFailure' {
            $result.ExitCode = 255
            $result.StandardError = 'Host key verification failed.'
            $result.DurationMs = 50
        }

        'ChangedHostKey' {
            $result.ExitCode = 255

            $result.StandardError = (
                'REMOTE HOST IDENTIFICATION HAS CHANGED!'
            )

            $result.DurationMs = 50
        }

        'RemoteCommandFailure' {
            $result.ExitCode = 1

            if ($isFileTransfer) {
                $result.StandardError = 'SCP file transfer failed.'
            }
            else {
                $result.StandardError = 'Remote command execution failed.'
            }

            $result.DurationMs = 100
        }

        'Timeout' {
            $result.TimedOut = $true
            $result.ExitCode = $null

            if ($isFileTransfer) {
                $result.StandardError = 'SCP process execution timed out.'
            }
            else {
                $result.StandardError = 'SSH process execution timed out.'
            }

            $result.DurationMs = $TimeoutSeconds * 1000
        }

        'SudoPolicyTooBroad' {
            # The policy query itself succeeds, but the
            # returned permissions are unsafe.

            $result.Success = $true
            $result.ExitCode = 0
            $result.DurationMs = 25

            $result.StandardOutput = @(
                (
                    'User {0} may run the following commands on {1}:' -f
                    $Server.AdminUser,
                    $serverHost
                )
                '    (root) NOPASSWD: ALL'
                '    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate'
            ) -join "`n"
        }

        'SudoProbeAllowed' {
            # Simulate a forbidden command being
            # unexpectedly permitted.

            $result.Success = $true
            $result.ExitCode = 0
            $result.DurationMs = 25

            if ($Action -eq 'ProbeSudoDenied') {
                $result.StandardOutput = (
                    'uid=0(root) gid=0(root)'
                )
            }
            else {
                $result.StandardOutput = (
                    'SSH configuration is valid.'
                )
            }
        }
    }

    if ($Scenario -eq 'DeploymentSudoPolicy') {
        $result.StandardOutput += (
            "`n" +
            '    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy ^(prepare|apply|rollback|complete) [a-f0-9]{32}$'
        )
    }

    # A connection timeout is represented by the overall timeout
    # scenario when the configured connection and process
    # timeout limits are equal. No actual waiting is performed.

    if (
        $Scenario -eq 'Timeout' -and
        $effectiveConnectTimeout -eq $TimeoutSeconds
    ) {
        if ($isFileTransfer) {
            $result.StandardError = (
                'SSH connection or SCP process execution timed out.'
            )
        }
        else {
            $result.StandardError = (
                'SSH connection or process execution timed out.'
            )
        }
    }

    #endregion

    #region Return structured result

    return [pscustomobject]$result

    #endregion
}