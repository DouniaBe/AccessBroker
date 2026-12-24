function Test-ABSudoAccess {

    <#
    .SYNOPSIS
        Validates non-interactive sudo access for AccessBroker.

    .DESCRIPTION
        Checks the supported AccessBroker sudo policy and
        verifies its expected behaviour through the transport
        abstraction.

        Requires the exact passwordless deployment validation
        command and rejects unexpected passwordless permissions.

        Executes positive and negative probes sequentially.
        Stops when a required security check fails.

        This function does not modify remote sudo policies or
        SSH configuration files.

        The policy checks support the expected AccessBroker
        sudo listing format. They are not a general sudoers
        parser or a complete audit of administrator privileges.

    .PARAMETER Server
        Inventory object describing the target server.

    .PARAMETER Transport
        Transport adapter used for the validation.

    .PARAMETER KnownHostsPath
        Path to the trusted SSH known_hosts file.

    .PARAMETER Deployment
        Requires the restricted deployment policy in addition
        to the existing validation permission.
    .PARAMETER PolicyScenario
        Simulated result of the sudo policy request.

    .PARAMETER ValidationScenario
        Simulated result of the permitted sudo command.

    .PARAMETER DeniedProbeScenario
        Simulated result of the unrelated sudo command.

    .PARAMETER InvalidArgumentsScenario
        Simulated result of the invalid argument probe.

    .PARAMETER SimulatedPlatform
        Linux platform represented by the fake transport.

    .PARAMETER TimeoutSeconds
        Maximum execution time per transport operation.

    .PARAMETER ConnectTimeoutSeconds
        Maximum SSH connection establishment time.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Test-ABSudoAccess -Server $server -Transport OpenSsh `
            -KnownHostsPath $knownHostsPath

    .EXAMPLE
        Test-ABSudoAccess -Server $server -Transport Fake
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter(Mandatory)]
        [ValidateSet('OpenSsh', 'Fake')]
        [string]$Transport,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$KnownHostsPath,

        [Parameter()]
        [switch]$Deployment,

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
            'DeploymentSudoPolicy'
        )]
        [string]$PolicyScenario = 'Success',

        [Parameter()]
        [ValidateSet(
            'Success',
            'ConnectionFailure',
            'AuthenticationFailure',
            'HostKeyFailure',
            'ChangedHostKey',
            'RemoteCommandFailure',
            'Timeout'
        )]
        [string]$ValidationScenario = 'Success',

        [Parameter()]
        [ValidateSet(
            'Success',
            'ConnectionFailure',
            'AuthenticationFailure',
            'HostKeyFailure',
            'ChangedHostKey',
            'RemoteCommandFailure',
            'Timeout',
            'SudoProbeAllowed'
        )]
        [string]$DeniedProbeScenario = 'Success',

        [Parameter()]
        [ValidateSet(
            'Success',
            'ConnectionFailure',
            'AuthenticationFailure',
            'HostKeyFailure',
            'ChangedHostKey',
            'RemoteCommandFailure',
            'Timeout',
            'SudoProbeAllowed'
        )]
        [string]$InvalidArgumentsScenario = 'Success',

        [Parameter()]
        [ValidateSet('Ubuntu', 'AlmaLinux')]
        [string]$SimulatedPlatform = 'Ubuntu',

        [Parameter()]
        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds = 10

    )

    #region Validate input

    if (
        $Server.Host -isnot [string] -or
        [string]::IsNullOrWhiteSpace($Server.Host)
    ) {
        throw 'Server must contain a valid host.'
    }

    if (
        $Server.Port -isnot [int] -or
        $Server.Port -lt 1 -or
        $Server.Port -gt 65535
    ) {
        throw 'Server must contain a valid SSH port.'
    }

    if (
        $Server.AdminUser -isnot [string] -or
        $Server.AdminUser -cnotmatch '\A[A-Za-z_][A-Za-z0-9_.-]*\z'
    ) {
        throw 'Server must contain a valid administrator account.'
    }

    $simulationParameters = @(
        'PolicyScenario'
        'ValidationScenario'
        'DeniedProbeScenario'
        'InvalidArgumentsScenario'
        'SimulatedPlatform'
    )

    if ($Transport -eq 'OpenSsh') {

        if ([string]::IsNullOrWhiteSpace($KnownHostsPath)) {
            throw 'KnownHostsPath is required for OpenSSH transport.'
        }

        foreach ($parameterName in $simulationParameters) {

            if ($PSBoundParameters.ContainsKey($parameterName)) {
                throw 'Simulation parameters require fake transport.'
            }

        }

    } elseif ($PSBoundParameters.ContainsKey('KnownHostsPath')) {

        throw 'KnownHostsPath is not supported by fake transport.'

    }

    #endregion

    if (
        $Deployment -and
        $Transport -eq 'Fake' -and
        -not $PSBoundParameters.ContainsKey('PolicyScenario')
    ) {
        $PolicyScenario = 'DeploymentSudoPolicy'
    }

    #region Initialize validation result

    $result = [ordered]@{
        Host                       = $Server.Host
        Port                       = $Server.Port
        Transport                  = $Transport
        PolicyVerified             = $false
        ValidationSucceeded        = $false
        ForbiddenCommandRejected   = $false
        InvalidArgumentsRejected   = $false
        PolicyExitCode             = $null
        ValidationExitCode         = $null
        DeniedProbeExitCode        = $null
        InvalidArgumentsExitCode   = $null
        PostQuantumWarningDetected = $false
        Success                    = $false
        TimedOut                   = $false
        Stage                      = 'GetSudoPolicy'
        ErrorCategory              = $null
        ErrorMessage               = $null
    }

    $operations = @(

        @{
            Action           = 'GetSudoPolicy'
            Scenario         = $PolicyScenario
            ExitCodeProperty = 'PolicyExitCode'
        }

        @{
            Action           = 'ValidateSudo'
            Scenario         = $ValidationScenario
            ExitCodeProperty = 'ValidationExitCode'
        }

        @{
            Action           = 'ProbeSudoDenied'
            Scenario         = $DeniedProbeScenario
            ExitCodeProperty = 'DeniedProbeExitCode'
        }

        @{
            Action           = 'ProbeSudoInvalidArguments'
            Scenario         = $InvalidArgumentsScenario
            ExitCodeProperty = 'InvalidArgumentsExitCode'
        }

    )

    $transportParams = @{
        Server                = $Server
        Transport             = $Transport
        TimeoutSeconds        = $TimeoutSeconds
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
        ErrorAction           = 'Stop'
    }

    if ($Transport -eq 'OpenSsh') {

        $transportParams.KnownHostsPath = $KnownHostsPath

    } else {

        $transportParams.Platform = $SimulatedPlatform

    }

    # Recognize the OpenSSH warning observed on supported
    # servers without treating it as proof of sudo failure.

    $postQuantumWarningLines = @(
        '** WARNING: connection is not using a post-quantum key exchange algorithm.'
        '** This session may be vulnerable to "store now, decrypt later" attacks.'
        '** The server may need to be upgraded. See https://openssh.com/pq.html'
    )

    $requiredProperties = @(
        'Transport'
        'Host'
        'Port'
        'Action'
        'Success'
        'ExitCode'
        'StandardOutput'
        'StandardError'
        'TimedOut'
        'DurationMs'
    )

    #endregion

    #region Execute sudo security checks

    foreach ($operation in $operations) {

        $action = $operation.Action

        $result.Stage = $action

        $transportParams.Action = $action

        if ($Transport -eq 'Fake') {

            $transportParams.Scenario = $operation.Scenario

        }

        try {

            $responses = @(
                Invoke-ABTransport @transportParams
            )

        } catch {

            $result.ErrorCategory = 'TransportException'
            $result.ErrorMessage = 'The sudo transport operation raised an exception.'

            return [pscustomobject]$result

        }

        #region Validate transport response

        if (
            $responses.Count -ne 1 -or
            $responses[0] -isnot [pscustomobject]
        ) {

            $result.ErrorCategory = 'InvalidTransportResponse'
            $result.ErrorMessage = 'Expected one structured transport result.'

            return [pscustomobject]$result

        }

        $response = $responses[0]

        $propertyNames = @(
            $response.PSObject.Properties.Name
        )

        foreach ($propertyName in $requiredProperties) {

            if ($propertyNames -cnotcontains $propertyName) {

                $result.ErrorCategory = 'InvalidTransportResponse'
                $result.ErrorMessage = 'A required transport property is missing.'

                return [pscustomobject]$result

            }

        }

        if (
            $response.Host -isnot [string] -or
            $response.Host -cne $Server.Host -or
            $response.Port -isnot [int] -or
            $response.Port -ne $Server.Port -or
            $response.Transport -isnot [string] -or
            $response.Transport -cne $Transport -or
            $response.Action -isnot [string] -or
            $response.Action -cne $action -or
            $response.Success -isnot [bool] -or
            $response.TimedOut -isnot [bool] -or
            $response.StandardOutput -isnot [string] -or
            $response.StandardError -isnot [string] -or
            (
                $response.DurationMs -isnot [int] -and
                $response.DurationMs -isnot [long]
            ) -or
            $response.DurationMs -lt 0
        ) {

            $result.ErrorCategory = 'InvalidTransportResponse'
            $result.ErrorMessage = 'The transport returned invalid result properties.'

            return [pscustomobject]$result

        }

        if ($response.TimedOut) {

            if (
                $response.Success -or
                $null -ne $response.ExitCode
            ) {

                $result.ErrorCategory = 'InvalidTransportResponse'
                $result.ErrorMessage = 'The transport returned an inconsistent timeout result.'

                return [pscustomobject]$result

            }

            $result.TimedOut = $true
            $result.ErrorCategory = 'Timeout'
            $result.ErrorMessage = 'The sudo operation exceeded its execution timeout.'

            return [pscustomobject]$result

        }

        if (
            $response.ExitCode -isnot [int] -or
            $response.Success -ne ($response.ExitCode -eq 0)
        ) {

            $result.ErrorCategory = 'InvalidTransportResponse'
            $result.ErrorMessage = 'The transport returned inconsistent execution status.'

            return [pscustomobject]$result

        }

        $result[$operation.ExitCodeProperty] = $response.ExitCode

        # Reject oversized or malformed textual responses.

        $invalidTextPattern = '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]|\r(?!\n)'

        if (
            $response.StandardOutput.Length -gt 65536 -or
            $response.StandardError.Length -gt 65536 -or
            $response.StandardOutput -match $invalidTextPattern -or
            $response.StandardError -match $invalidTextPattern
        ) {

            $result.ErrorCategory = 'InvalidTransportResponse'
            $result.ErrorMessage = 'The transport returned unsupported textual data.'

            return [pscustomobject]$result

        }

        #endregion

        #region Process diagnostic output

        $diagnosticLines = @(
            $response.StandardError -split '\r?\n' |
                ForEach-Object {
                    $_.Trim()
                } |
                Where-Object {
                    -not [string]::IsNullOrWhiteSpace($_)
                }
        )

        $remainingDiagnostics = @(
            for (
                $lineIndex = 0
                $lineIndex -lt $diagnosticLines.Count
                $lineIndex++
            ) {

                if (
                    ($lineIndex + 2) -lt $diagnosticLines.Count -and
                    $diagnosticLines[$lineIndex] -ceq $postQuantumWarningLines[0] -and
                    $diagnosticLines[$lineIndex + 1] -ceq $postQuantumWarningLines[1] -and
                    $diagnosticLines[$lineIndex + 2] -ceq $postQuantumWarningLines[2]
                ) {

                    $result.PostQuantumWarningDetected = $true

                    $lineIndex += 2

                    continue

                }

                $diagnosticLines[$lineIndex]

            }
        )

        # A failed positive operation is never accepted.

        if (
            $action -in @('GetSudoPolicy', 'ValidateSudo') -and
            -not $response.Success
        ) {

            $result.ErrorCategory = 'TransportFailure'
            $result.ErrorMessage = 'A required sudo operation failed.'

            return [pscustomobject]$result

        }

        #endregion

        #region Evaluate sudo policy

        if ($action -eq 'GetSudoPolicy') {

            if ($remainingDiagnostics.Count -ne 0) {

                $result.ErrorCategory = 'UnexpectedDiagnostic'
                $result.ErrorMessage = 'The sudo policy request returned unexpected diagnostics.'

                return [pscustomobject]$result

            }

            $policyLines = @(
                $response.StandardOutput -split '\r?\n' |
                    Where-Object {
                        -not [string]::IsNullOrWhiteSpace($_)
                    }
            )

            $escapedAdminUser = [regex]::Escape(
                $Server.AdminUser
            )

            $policyHeadingPattern = (
                '\AUser {0} may run the following commands on .+:\z' -f
                $escapedAdminUser
            )

            $defaultsHeadingPattern = (
                '\AMatching Defaults entries for {0} on .+:\z' -f
                $escapedAdminUser
            )

            $headingIndexes = @(
                for (
                    $lineIndex = 0
                    $lineIndex -lt $policyLines.Count
                    $lineIndex++
                ) {

                    if (
                        $policyLines[$lineIndex].Trim() -cmatch
                        $policyHeadingPattern
                    ) {

                        $lineIndex

                    }

                }
            )

            if ($headingIndexes.Count -ne 1) {

                $result.ErrorCategory = 'InvalidSudoPolicy'
                $result.ErrorMessage = 'The sudo policy listing format is unsupported.'

                return [pscustomobject]$result

            }

            $headingIndex = $headingIndexes[0]

            # Permit the expected optional defaults section,
            # while rejecting known authentication exemptions.

            if ($headingIndex -gt 0) {

                if (
                    $policyLines[0].Trim() -cnotmatch
                    $defaultsHeadingPattern
                ) {

                    $result.ErrorCategory = 'InvalidSudoPolicy'
                    $result.ErrorMessage = 'The sudo defaults section is unsupported.'

                    return [pscustomobject]$result

                }

                for (
                    $lineIndex = 1
                    $lineIndex -lt $headingIndex
                    $lineIndex++
                ) {

                    if ($policyLines[$lineIndex] -notmatch '\A[ \t]+') {

                        $result.ErrorCategory = 'InvalidSudoPolicy'
                        $result.ErrorMessage = 'Unexpected content in the sudo defaults section.'

                        return [pscustomobject]$result

                    }

                    if (
                        $policyLines[$lineIndex] -match
                        '(?:^|[^A-Za-z0-9_])(?:![ \t]*authenticate|exempt_group)(?:[^A-Za-z0-9_]|$)'
                    ) {

                        $result.ErrorCategory = 'UnsafeSudoPolicy'
                        $result.ErrorMessage = 'An authentication exemption was detected.'

                        return [pscustomobject]$result

                    }

                }

            }

            $requiredRulePattern = '\A\(root\)[ \t]+NOPASSWD:[ \t]+/usr/local/sbin/accessbroker-deploy[ \t]+validate\z'

            $passwordRulePattern = '\A\(ALL(?:[ \t]*:[ \t]*ALL)?\)[ \t]+(?:PASSWD:[ \t]+)?ALL\z'

            $deploymentRule = '(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy ^(prepare|apply|rollback|complete) [a-f0-9]{32}$'

            $expectedDeploymentRuleCount = [int]$Deployment.IsPresent
            $deploymentRuleCount = 0
            $requiredRuleCount = 0
            $passwordRuleCount = 0

            for (
                $lineIndex = $headingIndex + 1
                $lineIndex -lt $policyLines.Count
                $lineIndex++
            ) {

                $policyEntry = $policyLines[$lineIndex].Trim()

                if ($policyEntry -cmatch $requiredRulePattern) {

                    $requiredRuleCount++

                    continue

                }

                if ($Deployment -and $policyEntry -ceq $deploymentRule) {
                    $deploymentRuleCount++
                    continue
                }

                if ($policyEntry -cmatch $passwordRulePattern) {

                    $passwordRuleCount++

                    continue

                }

                # Do not accept unknown commands, wildcards,
                # additional passwordless rules or ambiguous
                # sudo policy entries.

                $result.ErrorCategory = 'UnsafeSudoPolicy'
                $result.ErrorMessage = 'An unsupported sudo permission was detected.'

                return [pscustomobject]$result

            }

            if (
                $requiredRuleCount -ne 1 -or
                $deploymentRuleCount -ne $expectedDeploymentRuleCount -or
                $passwordRuleCount -gt 1
            ) {

                $result.ErrorCategory = 'InvalidSudoPolicy'
                $result.ErrorMessage = 'The required sudo permission is missing or ambiguous.'

                return [pscustomobject]$result

            }

            $result.PolicyVerified = $true

            continue

        }

        #endregion

        #region Evaluate permitted validation command

        if ($action -eq 'ValidateSudo') {

            if (
                $response.StandardOutput.Trim() -cne
                'SSH configuration is valid.' -or
                $remainingDiagnostics.Count -ne 0
            ) {

                $result.ErrorCategory = 'ValidationFailed'
                $result.ErrorMessage = 'The permitted sudo command returned an unexpected response.'

                return [pscustomobject]$result

            }

            $result.ValidationSucceeded = $true

            continue

        }

        #endregion

        #region Evaluate negative sudo probes

        if ($response.Success) {

            $result.ErrorCategory = 'UnexpectedSudoPermission'
            $result.ErrorMessage = 'A sudo operation that should require authentication succeeded.'

            return [pscustomobject]$result

        }

        # A connection or authentication failure must not
        # be interpreted as a successful negative probe.

        if (
            $response.ExitCode -ne 1 -or
            -not [string]::IsNullOrWhiteSpace(
                $response.StandardOutput
            ) -or
            $remainingDiagnostics.Count -ne 1 -or
            $remainingDiagnostics[0] -cne
            'sudo: a password is required'
        ) {

            $result.ErrorCategory = 'SudoRefusalNotVerified'
            $result.ErrorMessage = 'The expected non-interactive sudo refusal could not be verified.'

            return [pscustomobject]$result

        }

        if ($action -eq 'ProbeSudoDenied') {

            $result.ForbiddenCommandRejected = $true

        } elseif ($action -eq 'ProbeSudoInvalidArguments') {

            $result.InvalidArgumentsRejected = $true

        }

        #endregion

    }

    #endregion

    #region Return successful validation

    $result.Success = $true
    $result.Stage = 'Complete'

    return [pscustomobject]$result

    #endregion

}