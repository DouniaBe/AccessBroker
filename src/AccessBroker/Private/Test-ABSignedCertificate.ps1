
function Test-ABSignedCertificate {

    <#
    .SYNOPSIS
        Validates the metadata of a signed SSH user certificate.

    .DESCRIPTION
        Inspects an OpenSSH certificate and compares its metadata
        with the expected signing result.

        Throws an error when the certificate cannot be inspected
        or its metadata does not match the authorized request.

    .PARAMETER SigningResult
        Expected metadata returned by Invoke-ABCertificateSigning.

    .OUTPUTS
        System.Boolean
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$SigningResult

    )

    #region Validate certificate file

    $fileParams = @{
        LiteralPath = $SigningResult.CertificatePath
        Force       = $true
        ErrorAction = 'Stop'
    }

    $certificate = Get-Item @fileParams

    if (
        $certificate -isnot [System.IO.FileInfo] -or
        $null -ne $certificate.LinkTarget -or
        (
            $certificate.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        )
    ) {
        throw 'The signed certificate must be a regular file.'
    }

    if (
        $certificate.Length -eq 0 -or
        $certificate.Length -gt 65536
    ) {
        throw 'The signed certificate has an invalid file size.'
    }

    #endregion

    #region Inspect certificate with OpenSSH

    $commandParams = @{
        Name        = 'ssh-keygen'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshKeygen = Get-Command @commandParams |
        Select-Object -First 1

    $sshArguments = @(
        '-L'
        '-f'
        $certificate.FullName
    )

    $PSNativeCommandUseErrorActionPreference = $false

    $nativeOutput = & $sshKeygen.Source @sshArguments 2>&1

    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {

        throw "SSH certificate inspection failed (exit code $exitCode)."
    }

    $lines = @(
        foreach ($line in $nativeOutput) {

            [string]$line
        }
    )

    #endregion

    #region Extract required certificate fields

    $fieldNames = @(
        'Type'
        'Public key'
        'Signing CA'
        'Key ID'
        'Serial'
        'Valid'
    )

    $fields = @{}

    foreach ($fieldName in $fieldNames) {

        $pattern = (
            '^\s{8}' +
            [regex]::Escape($fieldName) +
            ':\s*(.+)$'
        )

        $fieldValues = @(
            foreach ($line in $lines) {

                $fieldMatch = [regex]::Match(
                    $line,
                    $pattern
                )

                if ($fieldMatch.Success) {

                    $fieldMatch.Groups[1].Value.Trim()
                }
            }
        )

        if ($fieldValues.Count -ne 1) {

            throw "Missing or ambiguous certificate field: $fieldName."
        }

        $fields[$fieldName] = $fieldValues[0]
    }

    #endregion

    #region Validate certificate type

    if (
        $fields['Type'] -cnotmatch
        '\A\S+-cert-v01@openssh\.com user certificate\z'
    ) {
        throw 'The signed certificate must be an SSH user certificate.'
    }

    #endregion

    #region Validate public key and CA fingerprints

    $fingerprintPattern = (
        'SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]'
    )

    $publicKeyPattern = (
        '\A\S+[ \t]+(' +
        $fingerprintPattern +
        ')\z'
    )

    $publicKeyMatch = [regex]::Match(
        $fields['Public key'],
        $publicKeyPattern
    )

    if (
        -not $publicKeyMatch.Success -or
        $publicKeyMatch.Groups[1].Value -cne
        $SigningResult.PublicKeyFingerprint
    ) {
        throw 'The signed certificate public key fingerprint does not match.'
    }

    $caPattern = (
        '\A\S+[ \t]+(' +
        $fingerprintPattern +
        ')(?:[ \t]+\(using [^)]+\))?\z'
    )

    $caMatch = [regex]::Match(
        $fields['Signing CA'],
        $caPattern
    )

    if (
        -not $caMatch.Success -or
        $caMatch.Groups[1].Value -cne
        $SigningResult.CAFingerprint
    ) {
        throw 'The signed certificate CA fingerprint does not match.'
    }

    #endregion

    #region Validate certificate identity and serial

    $expectedKeyId = '"' + $SigningResult.KeyId + '"'

    if ($fields['Key ID'] -cne $expectedKeyId) {

        throw 'The signed certificate Key ID does not match.'
    }

    $culture = [System.Globalization.CultureInfo]::InvariantCulture

    $serial = [long]0

    $serialParsed = [long]::TryParse(
        $fields['Serial'],
        [System.Globalization.NumberStyles]::None,
        $culture,
        [ref]$serial
    )

    if (
        -not $serialParsed -or
        $serial -le 0 -or
        $serial -ne $SigningResult.Serial
    ) {
        throw 'The signed certificate serial does not match.'
    }

    #endregion

    #region Validate the exact principal

    $principalHeaders = @(
        for ($index = 0; $index -lt $lines.Count; $index++) {

            if (
                $lines[$index] -cmatch
                '^\s{8}Principals:\s*$'
            ) {
                $index
            }
        }
    )

    if ($principalHeaders.Count -ne 1) {

        throw 'The signed certificate principal section is invalid.'
    }

    $principals = @(
        for (
            $index = $principalHeaders[0] + 1
            $index -lt $lines.Count
            $index++
        ) {

            $principalMatch = [regex]::Match(
                $lines[$index],
                '^\s{16}(\S+)\s*$'
            )

            if (-not $principalMatch.Success) {

                break
            }

            $principalMatch.Groups[1].Value
        }
    )

    if (
        $principals.Count -ne 1 -or
        $principals[0] -cne $SigningResult.Principal
    ) {
        throw 'The signed certificate principal does not match.'
    }

    #endregion

    #region Validate the exact validity interval

    $validityPattern = (
        '\Afrom ' +
        '(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})' +
        ' to ' +
        '(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})' +
        '\z'
    )

    $validityMatch = [regex]::Match(
        $fields['Valid'],
        $validityPattern
    )

    if (-not $validityMatch.Success) {

        throw 'The signed certificate validity interval is invalid.'
    }

    # OpenSSH displays certificate timestamps in local time.
    # Convert the expected UTC timestamps to the same representation.
    $dateFormat = "yyyy-MM-dd'T'HH:mm:ss"

    $expectedValidFrom = (
        [datetime]$SigningResult.ValidFromUtc
    ).ToLocalTime().ToString(
        $dateFormat,
        $culture
    )

    $expectedValidTo = (
        [datetime]$SigningResult.ValidToUtc
    ).ToLocalTime().ToString(
        $dateFormat,
        $culture
    )

    if (
        $validityMatch.Groups[1].Value -cne
        $expectedValidFrom -or
        $validityMatch.Groups[2].Value -cne
        $expectedValidTo
    ) {
        throw 'The signed certificate validity interval does not match.'
    }

    #endregion

    return $true
}
