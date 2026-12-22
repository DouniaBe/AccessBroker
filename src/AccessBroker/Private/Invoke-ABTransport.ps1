function Invoke-ABTransport {

    <#
    .SYNOPSIS
        Executes an approved action through the selected transport.

    .DESCRIPTION
        Provides a common interface for real OpenSSH communication
        and simulated server communication.

        Delegates execution to the selected transport implementation
        and returns its structured result without modification.

        The transport must be explicitly selected. A failed real
        transport operation never falls back to simulated execution.

        Transport-specific parameters are validated before
        delegating the requested action.

    .PARAMETER Server
        A validated inventory server object.

    .PARAMETER Action
        The approved remote action to execute.

    .PARAMETER Transport
        The transport implementation to use.

        OpenSsh performs real SSH communication.
        Fake returns simulated transport responses.

    .PARAMETER KnownHostsPath
        Absolute path to the trusted SSH known_hosts file.

        Required for OpenSsh transport and not accepted
        for Fake transport.

    .PARAMETER Scenario
        The simulated behavior used by Fake transport.

        This parameter cannot be supplied for OpenSsh transport.

    .PARAMETER Platform
        The simulated Linux distribution used by Fake transport.

        This parameter cannot be supplied for OpenSsh transport.

    .PARAMETER TimeoutSeconds
        Overall execution timeout in seconds.

    .PARAMETER ConnectTimeoutSeconds
        SSH connection establishment timeout in seconds.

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

    #region Prepare common transport parameters

    $transportParams = @{
        Server                = $Server
        Action                = $Action
        TimeoutSeconds        = $TimeoutSeconds
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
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

            return Invoke-ABFakeTransport @transportParams

        }

        default {

            throw 'Unsupported transport implementation.'

        }

    }

    #endregion

}