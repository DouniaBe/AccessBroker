function Invoke-ABTransport {

    <#
    .SYNOPSIS
        Executes an approved action through the selected transport.

    .DESCRIPTION
        Provides a common interface for real OpenSSH communication
        and simulated server communication.

        Supports administrative connectivity checks, operating
        system identification, deployment file transfers and
        restricted sudo capability checks.

        Delegates execution to the selected transport implementation
        and returns its structured result without modification.

        The transport must be explicitly selected. A failed real
        transport operation never falls back to simulated execution.

        Transport-specific and action-specific parameters are
        validated before delegating the requested action.

    .PARAMETER Server
        A validated inventory server object.

    .PARAMETER Action
        The approved remote action to execute.

    .PARAMETER Transport
        The transport implementation to use.

        OpenSsh performs real SSH communication and file transfers.
        Fake returns simulated transport responses.

    .PARAMETER KnownHostsPath
        Absolute path to the trusted SSH known_hosts file.

        Required for OpenSsh transport and not accepted
        for Fake transport.

    .PARAMETER Scenario
        The simulated behavior used by Fake transport.

        This parameter cannot be supplied for OpenSsh transport.

    .PARAMETER DelayMilliseconds
        Optional actual delay per simulated transport action.
        Only supported by Fake transport.

    .PARAMETER Platform
        The simulated Linux distribution used by Fake transport.

        This parameter cannot be supplied for OpenSsh transport.

    .PARAMETER TimeoutSeconds
        Overall execution timeout in seconds.

    .PARAMETER ConnectTimeoutSeconds
        SSH connection establishment timeout in seconds.

    .PARAMETER LocalPath
        Absolute path to a local deployment file.
        Required only for CopyFile.

    .PARAMETER RemotePath
        Temporary deployment filename relative to the remote
        administrative user's home directory.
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
        $transportParams = @{
            Server         = $server
            Action         = 'TestConnection'
            Transport      = 'OpenSsh'
            KnownHostsPath = $runtimePaths.KnownHostsPath
        }

        Invoke-ABTransport @transportParams

        Executes a real SSH connection test.

    .EXAMPLE
        $transportParams = @{
            Server    = $server
            Action    = 'GetPlatform'
            Transport = 'Fake'
            Platform  = 'AlmaLinux'
        }

        Invoke-ABTransport @transportParams

        Retrieves simulated AlmaLinux identification information.

    .EXAMPLE
        $transportParams = @{
            Server    = $server
            Action    = 'TestConnection'
            Transport = 'Fake'
            Scenario  = 'AuthenticationFailure'
        }

        Invoke-ABTransport @transportParams

        Simulates an SSH authentication failure.

    .EXAMPLE
        $transportParams = @{
            Server         = $server
            Action         = 'CopyFile'
            Transport      = 'OpenSsh'
            KnownHostsPath = $runtimePaths.KnownHostsPath
            LocalPath      = '/tmp/ca_key.pub'
            RemotePath     = 'accessbroker-stage-{0}.pub' -f (
                [guid]::NewGuid().ToString('N')
            )
        }

        Invoke-ABTransport @transportParams

        Performs a real deployment file transfer.

    .EXAMPLE
        $transportParams = @{
            Server     = $server
            Action     = 'CopyFile'
            Transport  = 'Fake'
            LocalPath  = '/tmp/ca_key.pub'
            RemotePath = 'accessbroker-stage-{0}.pub' -f (
                [guid]::NewGuid().ToString('N')
            )
            Scenario   = 'RemoteCommandFailure'
        }

        Invoke-ABTransport @transportParams

        Simulates a failed file transfer.

    .EXAMPLE
        $transportParams = @{
            Server         = $server
            Action         = 'ValidateSudo'
            Transport      = 'OpenSsh'
            KnownHostsPath = $runtimePaths.KnownHostsPath
        }

        Invoke-ABTransport @transportParams

        Executes the approved remote sudo validation.

    .EXAMPLE
        $transportParams = @{
            Server    = $server
            Action    = 'GetSudoPolicy'
            Transport = 'Fake'
            Scenario  = 'SudoPolicyTooBroad'
        }

        Invoke-ABTransport @transportParams

        Simulates a broad passwordless sudo policy.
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
        [ValidateSet('OpenSsh', 'Fake')]
        [string]$Transport,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$KnownHostsPath,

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

    #region Prepare common transport parameters

    $transportParams = @{

        Server                = $Server
        Action                = $Action
        TimeoutSeconds        = $TimeoutSeconds
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
    }

    #endregion

    #region Validate action-specific parameters

    if ($PSBoundParameters.ContainsKey('CertificatePath')) {
        $transportParams.CertificatePath = $CertificatePath
    }

    if ($PSBoundParameters.ContainsKey('ControlPath')) {
        $transportParams.ControlPath = $ControlPath
    }

    if ($PSBoundParameters.ContainsKey('DeploymentId')) {
        $transportParams.DeploymentId = $DeploymentId
    }

    if ($Action -eq 'CopyFile') {

        if (
            [string]::IsNullOrWhiteSpace($LocalPath) -or
            [string]::IsNullOrWhiteSpace($RemotePath)
        ) {
            throw 'CopyFile requires both LocalPath and RemotePath.'
        }

        # Forward deployment paths only for file transfers.
        # Detailed path validation belongs to the selected
        # transport implementation.

        $transportParams.LocalPath = $LocalPath

        $transportParams.RemotePath = $RemotePath

    }
    else {

        if (
            $PSBoundParameters.ContainsKey('LocalPath') -or
            $PSBoundParameters.ContainsKey('RemotePath')
        ) {
            throw 'LocalPath and RemotePath are only supported by CopyFile.'
        }
    }

    #endregion

    #region Select transport implementation

    switch ($Transport) {

        'OpenSsh' {

            # Prevent simulation options from being used
            # during real remote operations.

            if ($PSBoundParameters.ContainsKey('Scenario')) {

                throw 'Scenario is only supported by Fake transport.'
            }

            if ($PSBoundParameters.ContainsKey('Platform')) {

                throw 'Platform is only supported by Fake transport.'
            }

            if ($PSBoundParameters.ContainsKey('DelayMilliseconds')) {
                throw 'DelayMilliseconds is only supported by Fake transport.'
            }

            # Real SSH communication requires an explicit
            # trusted hosts file.

            if (
                [string]::IsNullOrWhiteSpace($KnownHostsPath)
            ) {
                throw 'KnownHostsPath is required for OpenSsh transport.'
            }

            $transportParams.KnownHostsPath = $KnownHostsPath

            return Invoke-ABOpenSsh @transportParams
        }

        'Fake' {

            # Simulated execution must remain independent
            # of real SSH host verification files.

            if ($PSBoundParameters.ContainsKey('KnownHostsPath')) {

                throw 'KnownHostsPath is only supported by OpenSsh transport.'
            }

            $transportParams.Scenario = $Scenario

            $transportParams.Platform = $Platform

            if ($PSBoundParameters.ContainsKey('DelayMilliseconds')) {
                $transportParams.DelayMilliseconds = $DelayMilliseconds
            }

            return Invoke-ABFakeTransport @transportParams
        }

        default {

            throw 'Unsupported transport implementation.'
        }
    }

    #endregion
}