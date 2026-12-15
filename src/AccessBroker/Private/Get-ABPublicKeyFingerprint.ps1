function Get-ABPublicKeyFingerprint {
    <#
    .SYNOPSIS
        Calculates the SHA256 fingerprint of an SSH public key.

    .DESCRIPTION
        Validates that the supplied file contains a single
        OpenSSH public key and uses ssh-keygen to calculate
        its SHA256 fingerprint.

        Private keys, certificates, invalid key files and
        unsuccessful OpenSSH operations are rejected.

    .PARAMETER PublicKeyPath
        Path to the SSH public key file.

    .OUTPUTS
        System.String

    .EXAMPLE
        Get-ABPublicKeyFingerprint -PublicKeyPath './user.pub'
    #>

    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath
    )

    #region Validate public key file

    $itemParams = @{
        LiteralPath = $PublicKeyPath
        ErrorAction = 'Stop'
    }

    $keyFile = Get-Item @itemParams

    if ($keyFile -isnot [System.IO.FileInfo]) {
        throw 'The public key path must refer to a filesystem file.'
    }

    if ($keyFile.Length -eq 0) {
        throw 'The public key file is empty.'
    }

    # Reject unexpectedly large files before reading their content.
    if ($keyFile.Length -gt 65536) {
        throw 'The public key file exceeds the supported size limit.'
    }

    $contentParams = @{
        LiteralPath = $keyFile.FullName
        Raw         = $true
        ErrorAction = 'Stop'
    }

    $keyContent = Get-Content @contentParams

    # Accept a single OpenSSH public key, not private keys,
    # certificates or authorized_keys files with multiple entries.
    $keyPattern = '\A(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+[A-Za-z0-9+/]+={0,2}(?:[ \t]+[^\r\n]*)?(?:\r?\n)?\z'

    if ($keyContent -cnotmatch $keyPattern) {
        throw 'The file must contain a single supported OpenSSH public key.'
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

    #region Calculate fingerprint

    $sshArguments = @(
        '-l'
        '-E'
        'sha256'
        '-f'
        $keyFile.FullName
    )

    # Handle native command failures explicitly and avoid
    # exposing raw OpenSSH diagnostics to callers.
    $PSNativeCommandUseErrorActionPreference = $false

    $commandOutput = & $sshKeygen.Source @sshArguments 2>&1
    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        throw "OpenSSH could not calculate the public key fingerprint (exit code $exitCode)."
    }

    $outputLines = @($commandOutput)

    if ($outputLines.Count -ne 1) {
        throw 'OpenSSH returned an unexpected fingerprint response.'
    }

    # Extract only the fingerprint, excluding the key comment.
    $fingerprintPattern = '\A[0-9]+[ \t]+(SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048])(?:[ \t]|\z)'

    $fingerprintMatch = [regex]::Match(
        [string]$outputLines[0],
        $fingerprintPattern
    )

    if (-not $fingerprintMatch.Success) {
        throw 'OpenSSH returned an invalid SHA256 fingerprint.'
    }

    return $fingerprintMatch.Groups[1].Value

    #endregion
}