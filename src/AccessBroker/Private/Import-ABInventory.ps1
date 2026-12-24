function Import-ABInventory {
    <#
    .SYNOPSIS
        Imports and validates an AccessBroker server inventory.

    .DESCRIPTION
        Validates CSV server records against the AccessBroker policy.

        By default, the complete inventory must be valid before
        server objects are returned.

        Detailed validation returns valid and invalid records
        separately. Invalid CSV structure, invalid policy files
        and duplicate server endpoints prevent deployment.

        Simulated transport does not require existing SSH keys.

        This function does not establish SSH connections or
        modify local or remote configuration.

    .PARAMETER InventoryPath
        Path to the CSV inventory file.

    .PARAMETER PolicyPath
        Path to the AccessBroker PSD1 policy file.

    .PARAMETER TransportMode
        Selects real or simulated transport validation.

    .PARAMETER Detailed
        Returns valid and invalid inventory records separately.

    .EXAMPLE
        Import-ABInventory -InventoryPath './Inventory.csv' `
            -PolicyPath './Policy.psd1'

    .EXAMPLE
        Import-ABInventory -InventoryPath './Inventory.csv' `
            -PolicyPath './Policy.psd1' `
            -TransportMode Simulated -Detailed
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$InventoryPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath,

        [Parameter()]
        [ValidateSet('Real', 'Simulated')]
        [string]$TransportMode = 'Real',

        [Parameter()]
        [switch]$Detailed
    )

    #region Resolve inventory and policy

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

    $invalidTargets = [System.Collections.Generic.List[psobject]]::new()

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

        #region Validate CSV header

        $parser.TextFieldType = (
            [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
        )

        $parser.SetDelimiters(',')
        $parser.HasFieldsEnclosedInQuotes = $true
        $parser.TrimWhiteSpace = $false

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

            try {

                if ($fields.Count -ne $requiredColumns.Count) {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber has an invalid number of fields."
                    )
                }

                # Validate endpoint fields before other fields,
                # so duplicates cannot bypass validation.

                foreach ($column in @('Host', 'Port')) {

                    $field = $fields[$columnIndexes[$column]]

                    if (
                        [string]::IsNullOrWhiteSpace($field) -or
                        $field -match '\p{Cc}' -or
                        $field -cne $field.Trim()
                    ) {
                        throw [System.FormatException]::new(
                            "Inventory record $recordNumber has an invalid '$column' field."
                        )
                    }
                }

                $hostName = $fields[$columnIndexes['Host']]
                $portText = $fields[$columnIndexes['Port']]

                # Validate and normalize the hostname or IP address.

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
                        throw [System.FormatException]::new(
                            "Inventory record $recordNumber contains an invalid IPv6 address."
                        )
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
                        throw [System.FormatException]::new(
                            "Inventory record $recordNumber contains an invalid IPv4 address."
                        )
                    }

                    $normalizedHost = $parsedAddress.ToString()
                }
                else {

                    $dnsName = $hostName.TrimEnd([char]'.')

                    if (
                        $dnsName.Length -eq 0 -or
                        $dnsName.Length -gt 253 -or
                        $hostName.EndsWith('..')
                    ) {
                        throw [System.FormatException]::new(
                            "Inventory record $recordNumber contains an invalid host name."
                        )
                    }

                    foreach ($label in ($dnsName -split '\.')) {
                        if ($label -cnotmatch $dnsLabelPattern) {
                            throw [System.FormatException]::new(
                                "Inventory record $recordNumber contains an invalid host name."
                            )
                        }
                    }

                    $normalizedHost = $hostName.ToLowerInvariant()
                }

                # Validate SSH port.

                [int]$port = 0

                if (
                    $portText -cnotmatch '\A[0-9]+\z' -or
                    -not [int]::TryParse($portText, [ref]$port) -or
                    $port -lt 1 -or
                    $port -gt 65535
                ) {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber must contain an SSH port between 1 and 65535."
                    )
                }

                # Reject duplicate endpoints for the entire inventory.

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

                # Validate remaining required fields.

                foreach ($column in @('AdminUser', 'KeyPath', 'Group')) {

                    $field = $fields[$columnIndexes[$column]]

                    if (
                        [string]::IsNullOrWhiteSpace($field) -or
                        $field -match '\p{Cc}' -or
                        $field -cne $field.Trim()
                    ) {
                        throw [System.FormatException]::new(
                            "Inventory record $recordNumber has an invalid '$column' field."
                        )
                    }
                }

                $adminUser = $fields[$columnIndexes['AdminUser']]
                $keyPath = $fields[$columnIndexes['KeyPath']]
                $group = $fields[$columnIndexes['Group']]

                if ($adminUser -cnotmatch $identifierPattern) {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber contains an invalid administrative user."
                    )
                }

                if (
                    $group -cnotmatch $identifierPattern -or
                    $policy.ServerGroups.Keys -cnotcontains $group
                ) {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber references an unknown or invalid server group."
                    )
                }

                # Resolve local SSH key path.

                if ($keyPath.StartsWith('~/')) {

                    $keyPath = Join-Path -Path $HOME `
                        -ChildPath $keyPath.Substring(2)
                }
                elseif ($keyPath.StartsWith('~')) {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber contains an unsupported home directory path."
                    )
                }

                try {
                    $resolvedKeyPath = [System.IO.Path]::GetFullPath(
                        $keyPath,
                        $inventoryDirectory
                    )
                }
                catch {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber contains an invalid SSH key path."
                    )
                }

                if (
                    $TransportMode -eq 'Real' -and
                    -not [System.IO.File]::Exists($resolvedKeyPath)
                ) {
                    throw [System.FormatException]::new(
                        "Inventory record $recordNumber references an SSH key file that does not exist."
                    )
                }

                $servers.Add(
                    [pscustomobject][ordered]@{
                        Host      = $normalizedHost
                        Port      = $port
                        AdminUser = $adminUser
                        KeyPath   = $resolvedKeyPath
                        Group     = $group
                    }
                )
            }
            catch [System.FormatException] {

                if (-not $Detailed) {
                    throw
                }

                $invalidTargets.Add(
                    [pscustomobject][ordered]@{
                        RecordNumber = $recordNumber
                        ErrorMessage = $_.Exception.Message
                    }
                )
            }
        }

        if ($recordNumber -eq 0) {
            throw 'The inventory must contain at least one server.'
        }

        #endregion
    }
    catch [Microsoft.VisualBasic.FileIO.MalformedLineException] {
        throw 'The inventory contains malformed CSV data.'
    }
    finally {
        $parser.Dispose()
    }

    if ($Detailed) {

        return [pscustomobject][ordered]@{
            ValidTargets   = $servers.ToArray()
            InvalidTargets = $invalidTargets.ToArray()
        }
    }

    return $servers.ToArray()
}