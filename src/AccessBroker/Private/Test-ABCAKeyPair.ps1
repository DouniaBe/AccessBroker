function Test-ABCAKeyPair {

    <#
    .SYNOPSIS
        Validates an encrypted Ed25519 CA key pair.

    .DESCRIPTION
        Validates the supplied CA key files and uses OpenSSH
        to derive the public key from the encrypted private key.

        The derived public key is compared with the supplied
        public key before the CA key pair can be published.

        OpenSSH requests the private key passphrase interactively.
        AccessBroker does not receive or store the passphrase.

        Returns False when two valid Ed25519 keys do not match.
        Throws a terminating error when validation cannot be
        completed or when a key violates the CA requirements.

    .PARAMETER PrivateKeyPath
        Path to the encrypted OpenSSH CA private key.

    .PARAMETER PublicKeyPath
        Path to the OpenSSH CA public key.

    .OUTPUTS
        System.Boolean

    .EXAMPLE
        Test-ABCAKeyPair -PrivateKeyPath './ca_key' `
            -PublicKeyPath './ca_key.pub'
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PrivateKeyPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath
    )

    #region Validate private key

    $encryptionParams = @{
        PrivateKeyPath = $PrivateKeyPath
        ErrorAction    = 'Stop'
    }

    # Reuse the existing encryption validation instead of
    # implementing a second private key format parser.
    if (-not (Test-ABPrivateKeyEncryption @encryptionParams)) {
        throw 'The CA private key must be protected by a passphrase.'
    }

    $privateItemParams = @{
        LiteralPath = $PrivateKeyPath
        ErrorAction = 'Stop'
    }

    $privateKeyFile = Get-Item @privateItemParams

    #endregion

    #region Validate public key

    $publicItemParams = @{
        LiteralPath = $PublicKeyPath
        ErrorAction = 'Stop'
    }

    $publicKeyFile = Get-Item @publicItemParams

    if ($publicKeyFile -isnot [System.IO.FileInfo]) {
        throw 'The CA public key path must refer to a filesystem file.'
    }

    # Do not validate a key through an unexpected symbolic link.
    if (
        $publicKeyFile.Attributes -band
        [System.IO.FileAttributes]::ReparsePoint
    ) {
        throw 'Symbolic links are not allowed for CA public keys.'
    }

    $fingerprintParams = @{
        PublicKeyPath = $publicKeyFile.FullName
        ErrorAction   = 'Stop'
    }

    # Reuse OpenSSH public key validation.
    $null = Get-ABPublicKeyFingerprint @fingerprintParams

    $contentParams = @{
        LiteralPath = $publicKeyFile.FullName
        Raw         = $true
        ErrorAction = 'Stop'
    }

    $storedPublicKey = Get-Content @contentParams

    # Restrict CA keys to the algorithm used by our generator.
    # Capture the algorithm and key data without the comment.
    $publicKeyPattern = '\A(ssh-ed25519)[ \t]+([A-Za-z0-9+/]+={0,2})(?:[ \t]+[^\r\n]*)?(?:\r?\n)?\z'

    $storedKeyMatch = [regex]::Match(
        $storedPublicKey,
        $publicKeyPattern
    )

    if (-not $storedKeyMatch.Success) {
        throw 'The CA public key must be a valid Ed25519 public key.'
    }

    #endregion

    #region Locate OpenSSH

    $commandParams = @{
        Name        = 'ssh-keygen'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshKeygen = Get-Command @commandParams |
        Select-Object -First 1

    #endregion

    #region Derive public key

    $sshArguments = @(
        '-y'
        '-f'
        $privateKeyFile.FullName
    )

    # Handle native exit codes explicitly.
    $PSNativeCommandUseErrorActionPreference = $false

    # Keep stderr available for the interactive passphrase prompt.
    # Only the derived public key is captured from stdout.
    $commandOutput = & $sshKeygen.Source @sshArguments

    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        throw "OpenSSH could not derive the CA public key (exit code $exitCode)."
    }

    $outputLines = @($commandOutput)

    if ($outputLines.Count -ne 1) {
        throw 'OpenSSH returned an unexpected public key response.'
    }

    $derivedKeyMatch = [regex]::Match(
        [string]$outputLines[0],
        $publicKeyPattern
    )

    if (-not $derivedKeyMatch.Success) {
        throw 'OpenSSH did not return a valid Ed25519 public key.'
    }

    #endregion

    #region Compare key material

    # Comments are not part of the cryptographic key material.
    # Base64 is case-sensitive, so use case-sensitive comparison.
    $keyTypeMatches = (
        $storedKeyMatch.Groups[1].Value -ceq
        $derivedKeyMatch.Groups[1].Value
    )

    $keyDataMatches = (
        $storedKeyMatch.Groups[2].Value -ceq
        $derivedKeyMatch.Groups[2].Value
    )

    return ($keyTypeMatches -and $keyDataMatches)

    #endregion
}