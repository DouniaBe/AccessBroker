function Assert-ABTransportServer {
    <#
    .SYNOPSIS
        Validates server information for SSH operations.

    .DESCRIPTION
        Checks required properties, the SSH destination and port.

        By default, also validates the administrative user name
        and SSH identity path.

        Endpoint-only validation is available for operations
        that do not require authentication, such as host key
        retrieval.

        Does not access files or the network.

        Throws on invalid input and produces no output on success.

    .PARAMETER Server
        Inventory server object.

    .PARAMETER EndpointOnly
        Validates only the Host and Port properties.
    #>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter()]
        [switch]$EndpointOnly
    )

    $requiredProperties = @('Host', 'Port')

    if (-not $EndpointOnly) {
        $requiredProperties += @('AdminUser', 'KeyPath')
    }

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

    if ($EndpointOnly) {
        return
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
}