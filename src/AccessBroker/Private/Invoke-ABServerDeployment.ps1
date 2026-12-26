function Invoke-ABServerDeployment {

    <#
    .SYNOPSIS
        Executes a secure deployment on one server.

    .DESCRIPTION
        Validates the target, establishes a recovery connection,
        transfers deployment files, prepares a backup and applies
        the SSH configuration.

        Verifies certificate authentication and an independent
        administrative connection before completing the deployment.

        Attempts rollback when deployment cannot be completed.
        Returns a structured result without exposing SSH diagnostics.

    .PARAMETER CertificateValidToUtc
        Expiration time of the validation certificate.
        When supplied for real deployments, expired certificates
        are rejected before contacting the target server.

    .PARAMETER SimulatedDelayMilliseconds
        Optional actual delay per simulated deployment transport action.

    .PARAMETER SimulateApplyFailure
        Forces the simulated apply action to fail for rollback testing.

    .NOTES
        Policy validation and certificate issuance must be completed
        by the caller before invoking this function.
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter(Mandatory)]
        [ValidateSet('OpenSsh', 'Fake')]
        [string]$Transport,

        [Parameter()]
        [string]$KnownHostsPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CAPublicKeyPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PrincipalsPath,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[a-z_][a-z0-9_-]{0,31}\z')]
        [string]$ValidationUser,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ValidationKeyPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CertificatePath,

        [Parameter()]
        [datetimeoffset]$CertificateValidToUtc,

        [Parameter()]
        [ValidateSet('Ubuntu', 'AlmaLinux')]
        [string]$SimulatedPlatform = 'Ubuntu',

        [ValidateRange(0, 1000)]
        [int]$SimulatedDelayMilliseconds = 0,

        [switch]$SimulateApplyFailure,

        [Parameter()]
        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds = 10
    )

    #region Initialize deployment result

    $deploymentId = [guid]::NewGuid().ToString('N')

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $result = [ordered]@{
        OperationId               = $deploymentId
        Host                      = $Server.Host
        Port                      = $Server.Port
        Group                     = $Server.Group
        TransportMode             = if ($Transport -eq 'Fake') {
            'Simulated'
        } else {
            'Real'
        }
        Status                    = 'Failed'
        Stage                     = 'InputValidation'
        BackupCreated             = $null
        ConfigurationValidated    = $null
        ReloadSucceeded           = $null
        CertificateLoginSucceeded = $null
        AdminConnectionVerified   = $null
        RollbackStatus            = 'NotRequired'
        CleanupSucceeded          = $null
        RecoveryConnectionClosed  = $null
        RecoveryControlPath       = $null
        ErrorMessage              = $null
        StartedAtUtc              = [datetime]::UtcNow.ToString('o')
        FinishedAtUtc             = $null
        DurationMs                = 0
    }

    $controlDirectory = "/tmp/ab-$deploymentId"
    $controlPath = "$controlDirectory/control"

    $directoryCreated = $false
    $recoveryAttempted = $false
    $stagingAttempted = $false
    $prepareAttempted = $false
    $deploymentCompleted = $false

    #endregion

    #region Response validation

    function Assert-ABDeploymentResponse {

        param (
            [pscustomobject]$Response,
            [string[]]$RequiredMarkers = @()
        )

        if (
            $null -eq $Response -or
            $Response.Success -ne $true -or
            $Response.TimedOut -eq $true
        ) {
            throw 'Deployment operation failed.'
        }

        $lines = @(
            [string]$Response.StandardOutput -split '\r?\n'
        )

        foreach ($marker in $RequiredMarkers) {

            if ($lines -cnotcontains $marker) {
                throw 'Expected deployment confirmation was not received.'
            }
        }
    }

    #endregion

    #region Confirmation

    if (-not $PSCmdlet.ShouldProcess(
        "$($Server.Host):$($Server.Port)",
        'Deploy SSH certificate authentication'
    )) {

        $result.Status = 'Skipped'
        $result.Stage = 'Confirmation'
        $stopwatch.Stop()
        $result.FinishedAtUtc = [datetime]::UtcNow.ToString('o')
        $result.DurationMs = $stopwatch.ElapsedMilliseconds

        return [pscustomobject]$result
    }

    #endregion

    #region Certificate validity

    # A queued worker must not contact a server using an expired
    # validation certificate.

    if (
        $Transport -eq 'OpenSsh' -and
        $PSBoundParameters.ContainsKey('CertificateValidToUtc') -and
        $CertificateValidToUtc -le [datetimeoffset]::UtcNow
    ) {

        $result.Status = 'Failed'
        $result.Stage = 'CertificateValidity'
        $result.ErrorMessage = 'Validation certificate expired before deployment started.'

        $stopwatch.Stop()
        $result.FinishedAtUtc = [datetime]::UtcNow.ToString('o')
        $result.DurationMs = $stopwatch.ElapsedMilliseconds

        return [pscustomobject]$result
    }

    #endregion

    #region Transport configuration

    $transportParams = @{
        Server                = $Server
        Transport             = $Transport
        TimeoutSeconds        = $TimeoutSeconds
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
        ErrorAction           = 'Stop'
    }

    $preflightParams = $transportParams.Clone()

    $recoveryParams = $null

    #endregion

    try {

        #region Validate deployment inputs
        if (
            $Transport -eq 'OpenSsh' -and (
                $PSBoundParameters.ContainsKey('SimulatedDelayMilliseconds') -or
                $PSBoundParameters.ContainsKey('SimulateApplyFailure')
            )
        ) {
            throw 'Simulation options are not supported by OpenSsh.'
        }

        if (
            $ValidationUser -eq 'root' -or
            $ValidationUser -eq $Server.AdminUser
        ) {
            throw 'A separate non-privileged validation account is required.'
        }

        if ($Transport -eq 'OpenSsh') {

            if (-not ($IsLinux -or $IsMacOS)) {
                throw 'Real deployment requires Linux or macOS.'
            }

            if ([string]::IsNullOrWhiteSpace($KnownHostsPath)) {
                throw 'KnownHostsPath is required.'
            }

            $transportParams.KnownHostsPath = $KnownHostsPath
            $preflightParams.KnownHostsPath = $KnownHostsPath

        } else {

            if ($PSBoundParameters.ContainsKey('KnownHostsPath')) {
                throw 'KnownHostsPath is not supported in simulation.'
            }

            $transportParams.Platform = $SimulatedPlatform

            if ($SimulatedDelayMilliseconds -gt 0) {
                $transportParams.DelayMilliseconds = $SimulatedDelayMilliseconds
            }
            $preflightParams.SimulatedPlatform = $SimulatedPlatform
        }

        foreach ($path in @(
            $CAPublicKeyPath
            $PrincipalsPath
            $ValidationKeyPath
            $CertificatePath
        )) {

            if (-not [System.IO.Path]::IsPathFullyQualified($path)) {
                throw 'Deployment file paths must be absolute.'
            }

            if (
                $Transport -eq 'OpenSsh' -and
                -not [System.IO.File]::Exists($path)
            ) {
                throw 'A required deployment file is missing.'
            }
        }

        #endregion

        #region Server preflight

        $result.Stage = 'PlatformValidation'

        $platform = Get-ABServerPlatform @preflightParams

        if (-not $platform.Success) {
            throw 'Server platform validation failed.'
        }

        $result.Stage = 'SudoValidation'

        $sudo = Test-ABSudoAccess @preflightParams -Deployment

        if (-not $sudo.Success) {
            throw 'Deployment sudo validation failed.'
        }

        #endregion

        #region Establish recovery connection

        $result.Stage = 'RecoveryConnection'

        if ($Transport -eq 'OpenSsh') {

            if (Test-Path -LiteralPath $controlDirectory) {
                throw 'Recovery directory already exists.'
            }

            $null = [System.IO.Directory]::CreateDirectory(
                $controlDirectory,
                [System.IO.UnixFileMode]448
            )

            $directoryCreated = $true
        }

        $recoveryParams = $transportParams.Clone()
        $recoveryParams.ControlPath = $controlPath

        $recoveryAttempted = $true

        $response = Invoke-ABTransport @recoveryParams `
            -Action StartRecoveryConnection

        Assert-ABDeploymentResponse -Response $response

        $response = Invoke-ABTransport @recoveryParams `
            -Action CheckRecoveryConnection

        Assert-ABDeploymentResponse -Response $response

        $response = Invoke-ABTransport @recoveryParams `
            -Action ValidateSudo

        Assert-ABDeploymentResponse -Response $response

        #endregion

        #region Transfer deployment files

        $result.Stage = 'FileTransfer'
        $stagingAttempted = $true

        $deploymentFiles = @(
            @{
                LocalPath = $CAPublicKeyPath
                RemotePath = "accessbroker-stage-$deploymentId.pub"
            }
            @{
                LocalPath = $PrincipalsPath
                RemotePath = "accessbroker-stage-$deploymentId.principals"
            }
        )

        foreach ($file in $deploymentFiles) {

            $response = Invoke-ABTransport @recoveryParams `
                -Action CopyFile @file

            Assert-ABDeploymentResponse -Response $response
        }

        #endregion

        #region Prepare backup

        $result.Stage = 'PrepareDeployment'
        $result.BackupCreated = $false

        $prepareAttempted = $true

        $response = Invoke-ABTransport @recoveryParams `
            -Action PrepareDeployment `
            -DeploymentId $deploymentId

        Assert-ABDeploymentResponse `
            -Response $response `
            -RequiredMarkers 'AB_PREPARED'

        $result.BackupCreated = $true

        #endregion

        #region Apply and validate configuration

        $result.Stage = 'ApplyDeployment'
        $result.ConfigurationValidated = $false

        $applyParams = $recoveryParams.Clone()

        if ($Transport -eq 'Fake' -and $SimulateApplyFailure) {
            $applyParams.Scenario = 'RemoteCommandFailure'
        }

        $response = Invoke-ABTransport @applyParams `
            -Action ApplyDeployment `
            -DeploymentId $deploymentId

        $lines = @(
            [string]$response.StandardOutput -split '\r?\n'
        )

        $result.ConfigurationValidated = (
            $lines -ccontains 'AB_CONFIGURATION_VALIDATED'
        )

        if ($result.ConfigurationValidated) {

            $result.ReloadSucceeded = (
                $lines -ccontains 'AB_RELOAD_SUCCEEDED'
            )
        }

        Assert-ABDeploymentResponse `
            -Response $response `
            -RequiredMarkers @(
                'AB_CONFIGURATION_VALIDATED'
                'AB_RELOAD_SUCCEEDED'
            )

        #endregion

        #region Verify independent certificate authentication

        $result.Stage = 'CertificateLogin'
        $result.CertificateLoginSucceeded = $false

        $validationServer = [pscustomobject]@{
            Host      = $Server.Host
            Port      = $Server.Port
            AdminUser = $ValidationUser
            KeyPath   = $ValidationKeyPath
            Group     = $Server.Group
        }

        $validationParams = $transportParams.Clone()
        $validationParams.Server = $validationServer

        $response = Invoke-ABTransport @validationParams `
            -Action TestCertificateLogin `
            -CertificatePath $CertificatePath

        Assert-ABDeploymentResponse -Response $response

        $result.CertificateLoginSucceeded = $true

        #endregion

        #region Verify independent administrative access

        $result.Stage = 'AdminConnection'
        $result.AdminConnectionVerified = $false

        $response = Invoke-ABTransport @transportParams `
            -Action TestConnection

        Assert-ABDeploymentResponse -Response $response

        $result.AdminConnectionVerified = $true

        #endregion

        #region Complete deployment

        $result.Stage = 'CompleteDeployment'

        $response = Invoke-ABTransport @recoveryParams `
            -Action CompleteDeployment `
            -DeploymentId $deploymentId

        Assert-ABDeploymentResponse `
            -Response $response `
            -RequiredMarkers 'AB_COMPLETED'

        $deploymentCompleted = $true

        $result.Status = 'Succeeded'
        $result.Stage = 'Complete'

        #endregion

    } catch {

        $result.ErrorMessage = (
            'Deployment failed during stage: {0}.' -f
            $result.Stage
        )

        #region Rollback

        if ($prepareAttempted -and -not $deploymentCompleted) {

            $result.RollbackStatus = 'Failed'
            $result.Status = 'RollbackFailed'

            try {

                $response = Invoke-ABTransport @recoveryParams `
                    -Action RollbackDeployment `
                    -DeploymentId $deploymentId

                Assert-ABDeploymentResponse -Response $response

                $rollbackLines = @(
                    [string]$response.StandardOutput -split '\r?\n'
                )

                $noActiveTransaction = (
                    $rollbackLines -ccontains 'AB_NO_ACTIVE_TRANSACTION'
                )

                if ($noActiveTransaction) {

                    if (
                        $result.Stage -ne 'PrepareDeployment' -or
                        $result.BackupCreated -or
                        $rollbackLines -ccontains 'AB_ROLLBACK_SUCCEEDED'
                    ) {
                        throw 'Unexpected recovery confirmation.'
                    }

                } else {

                    Assert-ABDeploymentResponse `
                        -Response $response `
                        -RequiredMarkers 'AB_ROLLBACK_SUCCEEDED'
                }

                $response = Invoke-ABTransport @transportParams `
                    -Action TestConnection

                Assert-ABDeploymentResponse -Response $response

                if ($noActiveTransaction) {

                    $result.RollbackStatus = 'NotRequired'
                    $result.Status = 'Failed'

                } else {

                    $result.RollbackStatus = 'Succeeded'
                    $result.Status = 'RolledBack'
                }

            } catch {

                # Preserve the recovery connection for manual recovery.

                if ($Transport -eq 'OpenSsh') {
                    $result.RecoveryControlPath = $controlPath
                }

                $result.ErrorMessage += (
                    ' Rollback could not be verified.'
                )
            }
        }

        #endregion

    } finally {

        #region Remove temporary deployment files

        if (
            $stagingAttempted -and
            $result.Status -ne 'RollbackFailed'
        ) {

            $result.CleanupSucceeded = $false

            try {

                $response = Invoke-ABTransport @recoveryParams `
                    -Action RemoveDeploymentFiles `
                    -DeploymentId $deploymentId

                Assert-ABDeploymentResponse -Response $response

                $result.CleanupSucceeded = $true

            } catch {

                $result.CleanupSucceeded = $false
            }
        }

        #endregion

        #region Close recovery connection

        if (
            $recoveryAttempted -and
            $result.Status -ne 'RollbackFailed'
        ) {

            $result.RecoveryConnectionClosed = $false

            try {

                $response = Invoke-ABTransport @recoveryParams `
                    -Action CloseRecoveryConnection

                Assert-ABDeploymentResponse -Response $response

                $result.RecoveryConnectionClosed = $true

            } catch {

                if ($Transport -eq 'OpenSsh') {
                    $result.RecoveryControlPath = $controlPath
                }
            }
        }

        if (
            $directoryCreated -and
            $result.Status -ne 'RollbackFailed' -and
            $result.RecoveryConnectionClosed
        ) {

            try {

                [System.IO.Directory]::Delete($controlDirectory)

            } catch {

                $result.CleanupSucceeded = $false
            }
        }

        #endregion

        $stopwatch.Stop()

        $result.FinishedAtUtc = [datetime]::UtcNow.ToString('o')
        $result.DurationMs = $stopwatch.ElapsedMilliseconds
    }

    return [pscustomobject]$result
}