function Invoke-ABFakeTransport {

    <#
    .SYNOPSIS
        Simulates an approved remote transport action.

    .DESCRIPTION
        Provides deterministic transport responses without
        starting native processes or connecting to remote servers.

        Supports successful execution and predefined failure
        scenarios to test orchestration, error handling and
        large-scale deployment workflows.

        Returns the same result structure as Invoke-ABOpenSsh.

        Simulated platform information and execution durations
        are test data and do not represent actual remote systems.

    .PARAMETER Server
        A validated inventory server object containing Host,
        Port, AdminUser and KeyPath properties.

    .PARAMETER Action
        The approved remote action to simulate.

    .PARAMETER Scenario
        The predefined transport behavior to simulate.

    .PARAMETER Platform
        The simulated Linux distribution returned by GetPlatform.

    .PARAMETER TimeoutSeconds
        The overall execution timeout represented by the
        simulated timeout scenario.

    .PARAMETER ConnectTimeoutSeconds
        The configured connection timeout. Accepted for
        compatibility with the real transport interface.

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
        [string]$Scenario = 'Success',

        [Parameter()]
        [ValidateSet('Ubuntu', 'AlmaLinux')]
        [string]$Platform = 'Ubuntu',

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

    # Apply the same destination restrictions as the real
    # transport without performing network operations.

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

    # The fake transport never opens or validates the contents
    # of SSH identity files. Actual authentication is tested
    # through the real transport.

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

    #region Simulate transport scenario

    switch ($Scenario) {

        'Success' {

            $result.Success = $true

            $result.ExitCode = 0

            $result.DurationMs = 25

            switch ($Action) {

                'TestConnection' {

                    # The remote true command produces no output.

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

            $result.StandardError = 'Remote command execution failed.'

            $result.DurationMs = 100

        }

        'Timeout' {

            $result.TimedOut = $true

            $result.ExitCode = $null

            $result.StandardError = 'SSH process execution timed out.'

            $result.DurationMs = $TimeoutSeconds * 1000

        }

    }

    # A connection timeout is represented by the overall timeout
    # scenario when the configured connection and process
    # timeout limits are equal. No actual waiting is performed.

    if (
        $Scenario -eq 'Timeout' -and
        $effectiveConnectTimeout -eq $TimeoutSeconds
    ) {

        $result.StandardError = (
            'SSH connection or process execution timed out.'
        )

    }

    #endregion

    #region Return structured result

    return [pscustomobject]$result

    #endregion

}