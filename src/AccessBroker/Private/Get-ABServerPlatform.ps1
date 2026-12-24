function Get-ABServerPlatform {

    <#
    .SYNOPSIS
        Checks SSH connectivity and identifies a server platform.

    .DESCRIPTION
        Uses the common AccessBroker transport interface to
        test server connectivity and retrieve operating system
        identification information.

        Reads ID and VERSION_ID from os-release data without
        executing its content as shell or PowerShell code.

        Recognizes Ubuntu and AlmaLinux and checks whether
        the detected version is within the intended MVP scope.

        A failed connection prevents further remote operations.
        A real transport failure never falls back to simulation.

        The function does not modify remote configuration,
        transfer files, issue certificates or perform sudo actions.

    .PARAMETER Server
        A validated inventory server object.

    .PARAMETER Transport
        The explicitly selected OpenSsh or Fake transport.

    .PARAMETER KnownHostsPath
        Path to the trusted hosts file for OpenSsh transport.

    .PARAMETER ConnectionScenario
        Simulated behavior for the connection test.

    .PARAMETER PlatformScenario
        Simulated behavior for operating system detection.

    .PARAMETER SimulatedPlatform
        Linux distribution returned by the fake transport.

    .PARAMETER TimeoutSeconds
        Overall process timeout for each transport operation.

    .PARAMETER ConnectTimeoutSeconds
        SSH connection establishment timeout.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        $platformParams = @{
            Server         = $server
            Transport      = 'OpenSsh'
            KnownHostsPath = $runtimePaths.KnownHostsPath
        }

        Get-ABServerPlatform @platformParams

    .EXAMPLE
        $platformParams = @{
            Server            = $server
            Transport         = 'Fake'
            SimulatedPlatform = 'AlmaLinux'
        }

        Get-ABServerPlatform @platformParams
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
        [ValidateSet(
            'Success',
            'ConnectionFailure',
            'AuthenticationFailure',
            'HostKeyFailure',
            'ChangedHostKey',
            'RemoteCommandFailure',
            'Timeout'
        )]
        [string]$ConnectionScenario = 'Success',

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
        [string]$PlatformScenario = 'Success',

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

    #region Validate server information

    $requiredProperties = @(
        'Host'
        'Port'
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

    if (
        $Server.Port -isnot [int] -or
        $Server.Port -lt 1 -or
        $Server.Port -gt 65535
    ) {

        throw 'Server port must be an integer between 1 and 65535.'

    }

    # Additional destination and authentication validation
    # remains the responsibility of the selected adapter.

    #endregion

    #region Validate transport-specific parameters

    $transportParams = @{

        Server                = $Server
        TimeoutSeconds        = $TimeoutSeconds
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
        ErrorAction           = 'Stop'

    }

    switch ($Transport) {

        'OpenSsh' {

            $selectedTransport = 'OpenSsh'

            if (
                $PSBoundParameters.ContainsKey('ConnectionScenario') -or
                $PSBoundParameters.ContainsKey('PlatformScenario') -or
                $PSBoundParameters.ContainsKey('SimulatedPlatform')
            ) {

                throw 'Simulation parameters are only supported by Fake transport.'

            }

            if (
                [string]::IsNullOrWhiteSpace($KnownHostsPath)
            ) {

                throw 'KnownHostsPath is required for OpenSsh transport.'

            }

            $transportParams.KnownHostsPath =
                $KnownHostsPath

        }

        'Fake' {

            $selectedTransport = 'Fake'

            if (
                $PSBoundParameters.ContainsKey('KnownHostsPath')
            ) {

                throw 'KnownHostsPath is only supported by OpenSsh transport.'

            }

            $transportParams.Platform =
                $SimulatedPlatform

        }

        default {

            throw 'Unsupported transport implementation.'

        }

    }

    $transportParams.Transport =
        $selectedTransport

    #endregion

    #region Initialize structured result

    $result = [ordered]@{

        Host                = $Server.Host
        Port                = $Server.Port
        Transport           = $selectedTransport

        ConnectionSucceeded = $false
        PlatformIdentified  = $false
        PlatformSupported   = $false

        Platform            = $null
        PlatformId          = $null
        VersionId           = $null

        ConnectionExitCode  = $null
        PlatformExitCode    = $null

        ConnectionDurationMs = $null
        PlatformDurationMs   = $null

        Success             = $false
        TimedOut            = $false
        Stage               = 'TestConnection'
        ErrorCategory       = $null
        ErrorMessage        = $null

    }

    #endregion

    #region Execute transport checks

    $platformContent = $null

    $actions = @(
        'TestConnection'
        'GetPlatform'
    )

    foreach ($action in $actions) {

        $result.Stage = $action

        $transportParams.Action = $action

        if ($selectedTransport -eq 'Fake') {

            $transportParams.Scenario = if (
                $action -eq 'TestConnection'
            ) {

                $ConnectionScenario

            }
            else {

                $PlatformScenario

            }

        }

        try {

            $response = Invoke-ABTransport @transportParams

        }
        catch {

            # Keep raw native diagnostics out of the platform
            # result. The failed stage identifies the operation.

            $result.ErrorCategory = 'TransportException'

            $result.ErrorMessage =
                "Transport execution failed during $action."

            return [pscustomobject]$result

        }

        # Validate the response before relying on its status.

        $requiredResultProperties = @(
            'Host'
            'Port'
            'Transport'
            'Action'
            'Success'
            'TimedOut'
            'ExitCode'
            'StandardOutput'
            'DurationMs'
        )

        $invalidResponse = (
            $response -isnot [pscustomobject]
        )

        if (-not $invalidResponse) {

            foreach ($propertyName in $requiredResultProperties) {

                if (
                    $null -eq
                        $response.PSObject.Properties[$propertyName]
                ) {

                    $invalidResponse = $true

                    break

                }

            }

        }

        if (-not $invalidResponse) {

            $invalidResponse = (

                $response.Host -cne $Server.Host -or

                $response.Port -isnot [int] -or

                $response.Port -ne $Server.Port -or

                $response.Transport -cne $selectedTransport -or

                $response.Action -cne $action -or

                $response.Success -isnot [bool] -or

                $response.TimedOut -isnot [bool] -or

                (
                    -not $response.TimedOut -and
                    $response.ExitCode -isnot [int]
                )

            )

        }

        if ($invalidResponse) {

            $result.ErrorCategory =
                'InvalidTransportResponse'

            $result.ErrorMessage =
                "The transport returned an invalid response during $action."

            return [pscustomobject]$result

        }

        if (
            (
                $response.DurationMs -isnot [int] -and
                $response.DurationMs -isnot [long]
            ) -or
            $response.DurationMs -lt 0
        ) {

            $result.ErrorCategory =
                'InvalidTransportResponse'

            $result.ErrorMessage =
                'The transport returned an invalid execution duration.'

            return [pscustomobject]$result

        }

        if (
            $null -ne $response.ExitCode -and
            $response.ExitCode -isnot [int]
        ) {

            $result.ErrorCategory =
                'InvalidTransportResponse'

            $result.ErrorMessage =
                'The transport returned an invalid exit code.'

            return [pscustomobject]$result

        }

        if ($action -eq 'TestConnection') {

            $result.ConnectionExitCode =
                $response.ExitCode

            $result.ConnectionDurationMs =
                $response.DurationMs

        }
        else {

            $result.PlatformExitCode =
                $response.ExitCode

            $result.PlatformDurationMs =
                $response.DurationMs

        }

        # A timeout must never be treated as success.

        if ($response.TimedOut) {

            $result.TimedOut = $true

            $result.ErrorCategory = 'Timeout'

            $result.ErrorMessage =
                "Transport execution timed out during $action."

            return [pscustomobject]$result

        }

        if (
            -not $response.Success -or
            $response.ExitCode -ne 0
        ) {

            $result.ErrorCategory = 'TransportFailure'

            $result.ErrorMessage =
                "Transport execution was unsuccessful during $action."

            return [pscustomobject]$result

        }

        if ($action -eq 'TestConnection') {

            $result.ConnectionSucceeded = $true

        }
        else {

            $platformContent = $response.StandardOutput

        }

    }

    #endregion

    #region Validate os-release content

    $result.Stage = 'ValidatePlatform'

    if (
        $platformContent -isnot [string] -or
        [string]::IsNullOrWhiteSpace($platformContent) -or
        $platformContent.Length -gt 65536
    ) {

        $result.ErrorCategory = 'InvalidPlatformData'

        $result.ErrorMessage =
            'The server returned missing, invalid or oversized operating system information.'

        return [pscustomobject]$result

    }

    # Allow normal line endings and tabs, but reject other
    # control characters and standalone carriage returns.

    if (
        $platformContent -cmatch
            '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]|\r(?!\n)'
    ) {

        $result.ErrorCategory = 'InvalidPlatformData'

        $result.ErrorMessage =
            'Operating system information contains invalid control characters.'

        return [pscustomobject]$result

    }

    # Use an ordinal dictionary so field names remain
    # case-sensitive.

    $platformFields =
        [System.Collections.Generic.Dictionary[string,string]]::new(
            [System.StringComparer]::Ordinal
        )

    try {

        foreach ($line in ($platformContent -split '\r?\n')) {

            if (
                [string]::IsNullOrWhiteSpace($line) -or
                $line.TrimStart().StartsWith('#')
            ) {

                continue

            }

            $assignmentMatch = [regex]::Match(
                $line,
                '\A(?<Name>[A-Za-z_][A-Za-z0-9_]*)=(?<Value>[^\r\n]*)\z'
            )

            if (-not $assignmentMatch.Success) {

                throw 'Invalid operating system field assignment.'

            }

            $fieldName =
                $assignmentMatch.Groups['Name'].Value

            # Only these two fields are required for
            # platform identification.

            if ($fieldName -cnotin @('ID', 'VERSION_ID')) {

                continue

            }

            if ($platformFields.ContainsKey($fieldName)) {

                throw 'Duplicate operating system identification field.'

            }

            $fieldValue =
                $assignmentMatch.Groups['Value'].Value

            # Accept simple single-quoted, double-quoted and
            # unquoted identification tokens.
            # Do not evaluate shell substitutions.

            if (
                $fieldValue.Length -ge 2 -and
                (
                    (
                        $fieldValue.StartsWith('"') -and
                        $fieldValue.EndsWith('"')
                    ) -or
                    (
                        $fieldValue.StartsWith("'") -and
                        $fieldValue.EndsWith("'")
                    )
                )
            ) {

                $fieldValue = $fieldValue.Substring(
                    1,
                    $fieldValue.Length - 2
                )

            }

            $fieldPattern = if ($fieldName -ceq 'ID') {

                '\A[a-z0-9][a-z0-9._-]{0,127}\z'

            }
            else {

                '\A[A-Za-z0-9][A-Za-z0-9._~^+-]{0,127}\z'

            }

            if ($fieldValue -cnotmatch $fieldPattern) {

                throw 'Invalid operating system identification value.'

            }

            $platformFields.Add(
                $fieldName,
                $fieldValue
            )

        }

        if (
            -not $platformFields.ContainsKey('ID') -or
            -not $platformFields.ContainsKey('VERSION_ID')
        ) {

            throw 'Required operating system identification fields are missing.'

        }

    }
    catch {

        $result.ErrorCategory = 'InvalidPlatformData'

        $result.ErrorMessage =
            'The server returned malformed or incomplete operating system information.'

        return [pscustomobject]$result

    }

    #endregion

    #region Identify Linux distribution

    $result.PlatformId =
        $platformFields['ID']

    $result.VersionId =
        $platformFields['VERSION_ID']

    $result.PlatformIdentified = $true

    switch -CaseSensitive ($result.PlatformId) {

        'ubuntu' {

            $result.Platform = 'Ubuntu'

            # Restrict automatic preparation to the intended
            # Ubuntu release family for this MVP.

            $result.PlatformSupported = (
                $result.VersionId -ceq '24.04'
            )

        }

        'almalinux' {

            $result.Platform = 'AlmaLinux'

            # Accept AlmaLinux 9 and its numeric minor releases.

            $result.PlatformSupported = (
                $result.VersionId -cmatch
                    '\A9(?:\.[0-9]+)*\z'
            )

        }

        default {

            $result.Platform = 'Unknown'

            $result.ErrorCategory = 'UnsupportedPlatform'

            $result.ErrorMessage =
                'The detected Linux distribution is outside the supported MVP scope.'

            return [pscustomobject]$result

        }

    }

    if (-not $result.PlatformSupported) {

        $result.ErrorCategory = 'UnsupportedVersion'

        $result.ErrorMessage =
            'The detected Linux version is outside the intended MVP scope.'

        return [pscustomobject]$result

    }

    #endregion

    #region Return successful platform identification

    $result.Success = $true

    $result.Stage = 'Complete'

    return [pscustomobject]$result

    #endregion

}