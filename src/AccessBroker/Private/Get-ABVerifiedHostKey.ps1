function Get-ABVerifiedHostKey {

    <#
    .SYNOPSIS
        Retrieves and verifies an SSH server host key.

    .DESCRIPTION
        Retrieves a supported SSH host key using ssh-keyscan
        and verifies its SHA256 fingerprint against an
        independently trusted fingerprint.

        The received public key is validated using the existing
        Get-ABPublicKeyFingerprint helper.

        Unknown, malformed, ambiguous or mismatching host keys
        are rejected.

        This function does not modify the known_hosts file,
        authenticate to the remote server or change remote
        server configuration.

        Temporary public key files are removed after validation.

    .PARAMETER Server
        A validated inventory server object containing Host
        and Port properties.

    .PARAMETER ExpectedFingerprint
        An independently verified OpenSSH SHA256 host key
        fingerprint.

        This fingerprint must originate from a trusted source,
        such as the server console or an authorized administrator.

    .PARAMETER KeyType
        The host key algorithm requested from ssh-keyscan.

        Defaults to ed25519. RSA and ECDSA host keys are also
        supported when explicitly requested.

    .PARAMETER TimeoutSeconds
        The maximum execution time for the ssh-keyscan process.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Get-ABVerifiedHostKey -Server $server `
            -ExpectedFingerprint $trustedFingerprint

        Retrieves and verifies the server's Ed25519 host key.

    .EXAMPLE
        $verificationParams = @{
            Server              = $server
            ExpectedFingerprint = $trustedFingerprint
            KeyType             = 'rsa'
            TimeoutSeconds      = 20
        }

        Get-ABVerifiedHostKey @verificationParams

        Retrieves and verifies the server's RSA host key.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ExpectedFingerprint,

        [Parameter()]
        [ValidateSet('ed25519', 'rsa', 'ecdsa')]
        [string]$KeyType = 'ed25519',

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$TimeoutSeconds = 15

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

    $serverHost = $Server.Host

    # Apply the same destination restrictions as the
    # OpenSSH transport adapter.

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

    $serverPort = $Server.Port

    #endregion

    #region Validate expected fingerprint

    # Require the canonical OpenSSH SHA256 fingerprint format.
    # Fingerprints are case-sensitive and use unpadded Base64.

    $fingerprintPattern =
        '\ASHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\z'

    if ($ExpectedFingerprint -cnotmatch $fingerprintPattern) {

        throw 'ExpectedFingerprint must be a valid OpenSSH SHA256 fingerprint.'

    }

    #endregion

    #region Prepare host key verification

    $requestedKeyType = $KeyType.ToLowerInvariant()

    # OpenSSH uses a different host identifier for
    # non-standard SSH ports.

    $hostIdentifier = if ($serverPort -eq 22) {

        $serverHost

    }
    else {

        '[{0}]:{1}' -f $serverHost, $serverPort

    }

    # Restrict the received key to the requested algorithm.

    $keyTypePattern = switch ($requestedKeyType) {

        'ed25519' {

            '\Assh-ed25519\z'

        }

        'rsa' {

            '\Assh-rsa\z'

        }

        'ecdsa' {

            '\Aecdsa-sha2-nistp(?:256|384|521)\z'

        }

    }

    #endregion

    #region Locate ssh-keyscan

    $commandParams = @{
        Name        = 'ssh-keyscan'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshKeyscan = Get-Command @commandParams |
        Select-Object -First 1

    #endregion

    #region Retrieve server host key

    # ssh-keyscan only retrieves a candidate public host key.
    # Its output is not trusted until verification succeeds.

    $scanArguments = @(

        '-T'
        [string]$TimeoutSeconds

        '-p'
        [string]$serverPort

        '-t'
        $requestedKeyType

        '--'
        $serverHost

    )

    $processParams = @{
        FilePath       = $sshKeyscan.Source
        ArgumentList   = $scanArguments
        TimeoutSeconds = $TimeoutSeconds
    }

    $scanResult = Invoke-ABNativeProcess @processParams

    if ($scanResult.TimedOut) {

        throw 'SSH host key retrieval timed out.'

    }

    if (
        -not $scanResult.Success -or
        $scanResult.ExitCode -ne 0
    ) {

        throw 'OpenSSH could not retrieve the server host key.'

    }

    #endregion

    #region Validate host key response

    if (
        $scanResult.StandardOutput -isnot [string] -or
        [string]::IsNullOrWhiteSpace(
            $scanResult.StandardOutput
        )
    ) {

        throw 'OpenSSH returned no host key.'

    }

    if ($scanResult.StandardOutput.Length -gt 65536) {

        throw 'The host key response exceeds the supported size limit.'

    }

    # Ignore empty lines and OpenSSH informational comments.
    # Never include these comments in the resulting entry.

    $keyLines = @(

        $scanResult.StandardOutput -split '\r?\n' |

            Where-Object {

                -not [string]::IsNullOrWhiteSpace($_) -and
                -not $_.StartsWith('#')

            }

    )

    # Fail closed when multiple or missing key records
    # make the response ambiguous.

    if ($keyLines.Count -ne 1) {

        throw 'OpenSSH must return exactly one host key record.'

    }

    $hostKeyPattern =
        '\A(?<Host>[^ \t\r\n]+)[ \t]+(?<KeyType>ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+(?<KeyData>[A-Za-z0-9+/]+={0,2})\z'

    $keyMatch = [regex]::Match(
        $keyLines[0],
        $hostKeyPattern
    )

    if (-not $keyMatch.Success) {

        throw 'OpenSSH returned an invalid host key record.'

    }

    $returnedHost = $keyMatch.Groups['Host'].Value

    $returnedKeyType = $keyMatch.Groups['KeyType'].Value

    $returnedKeyData = $keyMatch.Groups['KeyData'].Value

    # Ensure the response belongs to the requested
    # destination and port.

    if (
        -not [string]::Equals(
            $returnedHost,
            $hostIdentifier,
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {

        throw 'The host key response does not match the requested destination.'

    }

    if ($returnedKeyType -cnotmatch $keyTypePattern) {

        throw 'The received host key does not match the requested algorithm.'

    }

    # Verify that the key data contains valid Base64.

    try {

        $decodedKey = [Convert]::FromBase64String(
            $returnedKeyData
        )

    }
    catch [System.FormatException] {

        throw 'The received host key contains invalid Base64 data.'

    }

    if ($decodedKey.Length -eq 0) {

        throw 'The received host key contains no key data.'

    }

    # Require canonical Base64 to avoid accepting
    # ambiguous encodings.

    if (
        [Convert]::ToBase64String($decodedKey) -cne
            $returnedKeyData
    ) {

        throw 'The received host key contains non-canonical Base64 data.'

    }

    #endregion

    #region Calculate received host key fingerprint

    # Reuse the existing public key validation helper instead
    # of implementing a second fingerprint calculation.

    $temporaryDirectory = $null

    $temporaryKeyPath = $null

    try {

        # Create an isolated temporary directory.
        # On Unix, CreateTempSubdirectory uses mode 0700.

        $temporaryDirectory =
            [System.IO.Directory]::CreateTempSubdirectory(
                'AccessBrokerHostKey-'
            )

        $temporaryKeyPath = Join-Path `
            -Path $temporaryDirectory.FullName `
            -ChildPath 'host.pub'

        $publicKeyContent = '{0} {1}' -f (
            $returnedKeyType,
            $returnedKeyData
        )

        $utf8Encoding = [System.Text.UTF8Encoding]::new(
            $false
        )

        [System.IO.File]::WriteAllText(
            $temporaryKeyPath,
            $publicKeyContent + "`n",
            $utf8Encoding
        )

        $fingerprintParams = @{
            PublicKeyPath = $temporaryKeyPath
        }

        $actualFingerprint =
            Get-ABPublicKeyFingerprint @fingerprintParams

    }
    finally {

        # Remove temporary files even when validation fails.

        if (
            $null -ne $temporaryKeyPath -and
            [System.IO.File]::Exists($temporaryKeyPath)
        ) {

            [System.IO.File]::Delete(
                $temporaryKeyPath
            )

        }

        if ($null -ne $temporaryDirectory) {

            $temporaryDirectory.Delete($false)

        }

    }

    #endregion

    #region Verify trusted fingerprint

    if (
        $actualFingerprint -isnot [string] -or
        $actualFingerprint -cnotmatch $fingerprintPattern
    ) {

        throw 'Host key validation returned an invalid SHA256 fingerprint.'

    }

    # Fingerprints must be compared using case-sensitive
    # ordinal comparison.

    if (
        -not [string]::Equals(
            $actualFingerprint,
            $ExpectedFingerprint,
            [System.StringComparison]::Ordinal
        )
    ) {

        throw 'The server host key fingerprint does not match the trusted fingerprint.'

    }

    #endregion

    #region Construct verified host key entry

    # Construct the known_hosts entry using the validated
    # destination instead of copying the raw scan response.

    $knownHostsEntry = '{0} {1} {2}' -f (
        $hostIdentifier,
        $returnedKeyType,
        $returnedKeyData
    )

    #endregion

    #region Return structured verification result

    return [pscustomobject][ordered]@{

        Host            = $serverHost
        Port            = $serverPort
        KeyType         = $returnedKeyType
        Fingerprint     = $actualFingerprint
        KnownHostsEntry = $knownHostsEntry
        Verified        = $true

    }

    #endregion

}