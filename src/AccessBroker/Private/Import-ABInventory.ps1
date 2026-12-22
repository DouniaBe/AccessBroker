function Import-ABInventory {
    <#
    .SYNOPSIS
        Imports and validates an AccessBroker server inventory.

    .DESCRIPTION
        Reads a CSV inventory containing SSH connection information
        and validates each server against the supported inventory
        format and AccessBroker policy.

        Validation includes required columns, host identifiers,
        SSH ports, administrative users, local key paths,
        server groups and duplicate endpoints.

        Relative key paths are resolved against the directory
        containing the inventory file.

        The function does not establish SSH connections or
        modify local or remote configuration.

        The complete inventory must be valid before any
        server objects are returned.

    .PARAMETER InventoryPath
        Path to the CSV file containing the server inventory.

    .PARAMETER PolicyPath
        Path to the AccessBroker PSD1 policy file.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Import-ABInventory -InventoryPath './config/Inventory.csv' `
            -PolicyPath './config/Policy.psd1'
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$InventoryPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath
    )

    #region Resolve inventory path

    $pathParams = @{
        LiteralPath = $InventoryPath
        ErrorAction = 'Stop'
    }

    $resolvedInventory = Resolve-Path @pathParams

    if (
        $resolvedInventory.Provider.Name -ne 'FileSystem' -or
        -not [System.IO.File]::Exists(
            $resolvedInventory.ProviderPath
        )
    ) {
        throw 'The inventory path must reference a local file.'
    }

    $inventoryDirectory = [System.IO.Path]::GetDirectoryName(
        $resolvedInventory.ProviderPath
    )

    #endregion

    #region Import policy

    $policyParams = @{
        PolicyPath  = $PolicyPath
        ErrorAction = 'Stop'
    }

    $policy = Import-ABPolicy @policyParams

    #endregion

    #region Initialize validation

    $requiredColumns = @(
        'Host'
        'Port'
        'AdminUser'
        'KeyPath'
        'Group'
    )

    $identifierPattern = '\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z'

    $dnsLabelPattern = '\A[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z'

    $ipv4Pattern = '\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\z'

    $servers = [System.Collections.Generic.List[psobject]]::new()

    $endpoints = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::Ordinal
    )

    $encoding = [System.Text.UTF8Encoding]::new(
        $false,
        $true
    )

    $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new(
        $resolvedInventory.ProviderPath,
        $encoding,
        $true
    )

    #endregion

    try {

        #region Configure CSV parser

        $parser.TextFieldType = (
            [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
        )

        $parser.SetDelimiters(',')
        $parser.HasFieldsEnclosedInQuotes = $true
        $parser.TrimWhiteSpace = $false

        #endregion

        #region Validate CSV header

        if ($parser.EndOfData) {
            throw 'The inventory file is empty.'
        }

        $headers = @($parser.ReadFields())

        if ($headers.Count -ne $requiredColumns.Count) {
            throw 'The inventory must contain exactly five columns.'
        }

        foreach ($column in $requiredColumns) {
            if ($headers -cnotcontains $column) {
                throw "The inventory is missing required column '$column'."
            }
        }

        $columnIndexes = @{}

        for ($index = 0; $index -lt $headers.Count; $index++) {
            $columnIndexes[$headers[$index]] = $index
        }

        #endregion

        #region Validate server records

        $recordNumber = 0

        while (-not $parser.EndOfData) {

            $recordNumber++

            $fields = @($parser.ReadFields())

            if ($fields.Count -ne $requiredColumns.Count) {
                throw "Inventory record $recordNumber has an invalid number of fields."
            }

            foreach ($column in $requiredColumns) {

                $field = $fields[$columnIndexes[$column]]

                if (
                    [string]::IsNullOrWhiteSpace($field) -or
                    $field -match '\p{Cc}' -or
                    $field -cne $field.Trim()
                ) {
                    throw "Inventory record $recordNumber has an invalid '$column' field."
                }
            }

            $hostName = $fields[$columnIndexes['Host']]
            $portText = $fields[$columnIndexes['Port']]
            $adminUser = $fields[$columnIndexes['AdminUser']]
            $keyPath = $fields[$columnIndexes['KeyPath']]
            $group = $fields[$columnIndexes['Group']]

            #region Validate host

            [System.Net.IPAddress]$parsedAddress = $null

            if ($hostName.Contains(':')) {

                if (
                    $hostName -cnotmatch '\A[0-9A-Fa-f:.]+\z' -or
                    -not [System.Net.IPAddress]::TryParse(
                        $hostName,
                        [ref]$parsedAddress
                    ) -or
                    $parsedAddress.AddressFamily -ne
                        [System.Net.Sockets.AddressFamily]::InterNetworkV6
                ) {
                    throw "Inventory record $recordNumber contains an invalid IPv6 address."
                }

                $normalizedHost = $parsedAddress.ToString()
            }
            elseif ($hostName -cmatch '\A[0-9.]+\z') {

                if (
                    $hostName -cnotmatch $ipv4Pattern -or
                    -not [System.Net.IPAddress]::TryParse(
                        $hostName,
                        [ref]$parsedAddress
                    ) -or
                    $parsedAddress.AddressFamily -ne
                        [System.Net.Sockets.AddressFamily]::InterNetwork
                ) {
                    throw "Inventory record $recordNumber contains an invalid IPv4 address."
                }

                $normalizedHost = $parsedAddress.ToString()
            }
            else {

                $dnsName = $hostName

                if ($dnsName.EndsWith('.')) {
                    $dnsName = $dnsName.Substring(
                        0,
                        $dnsName.Length - 1
                    )
                }

                if (
                    $dnsName.Length -eq 0 -or
                    $dnsName.Length -gt 253
                ) {
                    throw "Inventory record $recordNumber contains an invalid host name."
                }

                foreach ($label in ($dnsName -split '\.')) {
                    if ($label -cnotmatch $dnsLabelPattern) {
                        throw "Inventory record $recordNumber contains an invalid host name."
                    }
                }

                $normalizedHost = $hostName.ToLowerInvariant()
            }

            #endregion

            #region Validate SSH port

            [int]$port = 0

            if (
                $portText -cnotmatch '\A[0-9]+\z' -or
                -not [int]::TryParse($portText, [ref]$port) -or
                $port -lt 1 -or
                $port -gt 65535
            ) {
                throw "Inventory record $recordNumber must contain an SSH port between 1 and 65535."
            }

            #endregion

            #region Validate administrative user

            if ($adminUser -cnotmatch $identifierPattern) {
                throw "Inventory record $recordNumber contains an invalid administrative user."
            }

            #endregion

            #region Validate server group

            if (
                $group -cnotmatch $identifierPattern -or
                $policy.ServerGroups.Keys -cnotcontains $group
            ) {
                throw "Inventory record $recordNumber references an unknown or invalid server group."
            }

            #endregion

            #region Resolve local SSH key path

            if ($keyPath.StartsWith('~/')) {

                $keyPath = Join-Path -Path $HOME `
                    -ChildPath $keyPath.Substring(2)
            }
            elseif ($keyPath.StartsWith('~')) {
                throw "Inventory record $recordNumber contains an unsupported home directory path."
            }

            try {
                $resolvedKeyPath = [System.IO.Path]::GetFullPath(
                    $keyPath,
                    $inventoryDirectory
                )
            }
            catch {
                throw "Inventory record $recordNumber contains an invalid SSH key path."
            }

            if (-not [System.IO.File]::Exists($resolvedKeyPath)) {
                throw "Inventory record $recordNumber references an SSH key file that does not exist."
            }

            #endregion

            #region Prevent duplicate endpoints

            $endpointHost = $normalizedHost.TrimEnd([char]'.')

            if (
                $null -ne $parsedAddress -and
                $parsedAddress.IsIPv4MappedToIPv6
            ) {
                $endpointHost = $parsedAddress.MapToIPv4().ToString()
            }

            $endpoint = '{0}|{1}' -f $endpointHost, $port

            if (-not $endpoints.Add($endpoint)) {
                throw "Inventory record $recordNumber contains a duplicate server endpoint."
            }

            #endregion

            #region Store validated server

            $server = [pscustomobject][ordered]@{
                Host      = $normalizedHost
                Port      = $port
                AdminUser = $adminUser
                KeyPath   = $resolvedKeyPath
                Group     = $group
            }

            $servers.Add($server)

            #endregion
        }

        #endregion

        if ($servers.Count -eq 0) {
            throw 'The inventory must contain at least one server.'
        }
    }
    catch [Microsoft.VisualBasic.FileIO.MalformedLineException] {
        throw 'The inventory contains malformed CSV data.'
    }
    finally {
        $parser.Dispose()
    }

    #region Return validated inventory

    return $servers.ToArray()

    #endregion
}