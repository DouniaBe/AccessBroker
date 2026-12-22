
function ConvertFrom-ABRegistryJson {
    <#
    .SYNOPSIS
        Converts and validates certificate registry JSON.

    .DESCRIPTION
        Validates the registry schema, serial allocation state
        and certificate metadata.

        Preserves integer precision and original timestamp strings.

        Performs no filesystem operations so that the same
        validation can be reused during registry import and saving.

    .PARAMETER JsonContent
        The JSON content of the certificate registry.

    .OUTPUTS
        System.Collections.IDictionary

    .EXAMPLE
        ConvertFrom-ABRegistryJson -JsonContent $jsonContent
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$JsonContent
    )

    #region Parse JSON

    if ([string]::IsNullOrWhiteSpace($JsonContent)) {
        throw 'The certificate registry is empty.'
    }

    # Strict parsing preserves the original JSON value types.
    $jsonOptions = [System.Text.Json.JsonDocumentOptions]::new()

    $jsonOptions.AllowTrailingCommas = $false

    $jsonOptions.CommentHandling = (
        [System.Text.Json.JsonCommentHandling]::Disallow
    )

    $jsonOptions.MaxDepth = 32

    try {

        $document = [System.Text.Json.JsonDocument]::Parse(
            $JsonContent,
            $jsonOptions
        )

    } catch {

        throw 'The certificate registry contains invalid JSON.'
    }

    #endregion

    try {

        #region Validate registry schema

        $root = $document.RootElement

        if (
            $root.ValueKind -ne
            [System.Text.Json.JsonValueKind]::Object
        ) {
            throw 'The certificate registry must contain a JSON object.'
        }

        $requiredProperties = @(
            'SchemaVersion'
            'NextSerial'
            'Certificates'
        )

        $rootProperties = (
            [System.Collections.Generic.Dictionary[
                string,
                System.Text.Json.JsonElement
            ]]::new([System.StringComparer]::Ordinal)
        )

        foreach ($property in $root.EnumerateObject()) {

            if ($rootProperties.ContainsKey($property.Name)) {
                throw 'The certificate registry contains duplicate properties.'
            }

            if ($property.Name -cnotin $requiredProperties) {
                throw 'The certificate registry contains an unsupported property.'
            }

            $rootProperties.Add(
                $property.Name,
                $property.Value
            )
        }

        foreach ($propertyName in $requiredProperties) {

            if (-not $rootProperties.ContainsKey($propertyName)) {
                throw "Missing registry property: $propertyName."
            }
        }

        $schemaElement = $rootProperties['SchemaVersion']

        $schemaVersion = 0

        if (
            $schemaElement.ValueKind -ne
                [System.Text.Json.JsonValueKind]::Number -or
            -not $schemaElement.TryGetInt32(
                [ref]$schemaVersion
            ) -or
            $schemaVersion -ne 1
        ) {
            throw 'Unsupported certificate registry schema version.'
        }

        $nextSerialElement = $rootProperties['NextSerial']

        $nextSerial = [long]0

        if (
            $nextSerialElement.ValueKind -ne
                [System.Text.Json.JsonValueKind]::Number -or
            -not $nextSerialElement.TryGetInt64(
                [ref]$nextSerial
            ) -or
            $nextSerial -lt 1
        ) {
            throw 'The registry NextSerial must be a positive integer.'
        }

        $certificatesElement = $rootProperties['Certificates']

        if (
            $certificatesElement.ValueKind -ne
            [System.Text.Json.JsonValueKind]::Array
        ) {
            throw 'The registry Certificates property must be an array.'
        }

        #endregion

        #region Prepare certificate validation

        $requiredCertificateProperties = @(
            'Serial'
            'UserName'
            'PublicKeyFingerprint'
            'Principal'
            'Group'
            'ValidFromUtc'
            'ValidToUtc'
            'IssuedAtUtc'
            'CertificatePath'
        )

        $identifierProperties = @(
            'UserName'
            'Principal'
            'Group'
        )

        $timestampProperties = @(
            'ValidFromUtc'
            'ValidToUtc'
            'IssuedAtUtc'
        )

        $identifierPattern = (
            '\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z'
        )

        $fingerprintPattern = (
            '\ASHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\z'
        )

        $certificatePathPattern = (
            '\Acertificates/[a-zA-Z0-9][a-zA-Z0-9_.-]*-cert\.pub\z'
        )

        $timestampFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"

        $timestampStyles = (
            [System.Globalization.DateTimeStyles]::AssumeUniversal -bor
            [System.Globalization.DateTimeStyles]::AdjustToUniversal
        )

        $culture = (
            [System.Globalization.CultureInfo]::InvariantCulture
        )

        # HashSet detects duplicate serials without repeated searches.
        $serialNumbers = (
            [System.Collections.Generic.HashSet[long]]::new()
        )

        # List avoids repeatedly rebuilding an array during conversion.
        $certificates = (
            [System.Collections.Generic.List[object]]::new()
        )

        #endregion

        #region Validate certificate records

        foreach (
            $certificateElement in
            $certificatesElement.EnumerateArray()
        ) {

            if (
                $certificateElement.ValueKind -ne
                [System.Text.Json.JsonValueKind]::Object
            ) {
                throw 'Each certificate record must be a JSON object.'
            }

            $certificateProperties = (
                [System.Collections.Generic.Dictionary[
                    string,
                    System.Text.Json.JsonElement
                ]]::new([System.StringComparer]::Ordinal)
            )

            foreach (
                $property in
                $certificateElement.EnumerateObject()
            ) {

                if (
                    $certificateProperties.ContainsKey(
                        $property.Name
                    )
                ) {
                    throw 'A certificate record contains duplicate properties.'
                }

                if (
                    $property.Name -cnotin
                    $requiredCertificateProperties
                ) {
                    throw 'A certificate record contains an unsupported property.'
                }

                $certificateProperties.Add(
                    $property.Name,
                    $property.Value
                )
            }

            foreach (
                $propertyName in
                $requiredCertificateProperties
            ) {

                if (
                    -not $certificateProperties.ContainsKey(
                        $propertyName
                    )
                ) {
                    throw "Missing certificate property: $propertyName."
                }
            }

            # Validate serial allocation consistency.
            $serialElement = $certificateProperties['Serial']

            $serial = [long]0

            if (
                $serialElement.ValueKind -ne
                    [System.Text.Json.JsonValueKind]::Number -or
                -not $serialElement.TryGetInt64(
                    [ref]$serial
                ) -or
                $serial -lt 1
            ) {
                throw 'Certificate serials must be positive integers.'
            }

            if (-not $serialNumbers.Add($serial)) {
                throw 'The certificate registry contains duplicate serials.'
            }

            if ($serial -ge $nextSerial) {
                throw 'NextSerial must exceed every registered certificate serial.'
            }

            # Copy validated values into a PowerShell dictionary.
            $certificate = [ordered]@{
                Serial = $serial
            }

            foreach (
                $propertyName in
                $requiredCertificateProperties
            ) {

                if ($propertyName -ceq 'Serial') {
                    continue
                }

                $valueElement = (
                    $certificateProperties[$propertyName]
                )

                if (
                    $valueElement.ValueKind -ne
                    [System.Text.Json.JsonValueKind]::String
                ) {
                    throw "Certificate property must be a string: $propertyName."
                }

                $certificate[$propertyName] = (
                    $valueElement.GetString()
                )
            }

            # Historical records are independent of the current policy.
            foreach ($propertyName in $identifierProperties) {

                if (
                    $certificate[$propertyName] -cnotmatch
                    $identifierPattern
                ) {
                    throw "Invalid certificate identifier: $propertyName."
                }
            }

            if (
                $certificate.PublicKeyFingerprint -cnotmatch
                $fingerprintPattern
            ) {
                throw 'Invalid certificate public key fingerprint.'
            }

            # Validate original timestamp strings without normalization.
            $parsedTimestamps = @{}

            foreach ($propertyName in $timestampProperties) {

                $parsedTimestamp = [datetimeoffset]::MinValue

                $isValidTimestamp = (
                    [datetimeoffset]::TryParseExact(
                        $certificate[$propertyName],
                        $timestampFormat,
                        $culture,
                        $timestampStyles,
                        [ref]$parsedTimestamp
                    )
                )

                if (-not $isValidTimestamp) {
                    throw "Invalid UTC timestamp: $propertyName."
                }

                $parsedTimestamps[$propertyName] = (
                    $parsedTimestamp
                )
            }

            if (
                $parsedTimestamps.ValidToUtc -le
                $parsedTimestamps.ValidFromUtc
            ) {
                throw 'The certificate validity end must follow its start.'
            }

            # Restrict paths to the managed certificate directory.
            if (
                $certificate.CertificatePath -cnotmatch
                $certificatePathPattern
            ) {
                throw 'Invalid relative certificate path.'
            }

            $certificates.Add($certificate)
        }

        #endregion

        #region Build validated registry result

        $registry = [ordered]@{
            SchemaVersion = $schemaVersion
            NextSerial    = $nextSerial
            Certificates  = $certificates.ToArray()
        }

        #endregion

    } finally {

        # Release parser resources even when validation fails.
        $document.Dispose()
    }

    return $registry
}
