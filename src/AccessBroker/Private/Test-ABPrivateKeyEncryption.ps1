function Test-ABPrivateKeyEncryption {
    <#
    .SYNOPSIS
        Checks the encryption format of an OpenSSH private key.

    .DESCRIPTION
        Inspects the OpenSSH private key header to determine
        whether the key uses encryption and bcrypt key derivation.

        This function does not decrypt the private key,
        request a passphrase or verify the complete key contents.

    .PARAMETER PrivateKeyPath
        Path to the OpenSSH private key.

    .OUTPUTS
        System.Boolean

    .EXAMPLE
        Test-ABPrivateKeyEncryption -PrivateKeyPath './ca_key'
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PrivateKeyPath
    )

    #region Validate private key file

    $itemParams = @{
        LiteralPath = $PrivateKeyPath
        ErrorAction = 'Stop'
    }

    $keyFile = Get-Item @itemParams

    if ($keyFile -isnot [System.IO.FileInfo]) {
        throw 'The private key path must refer to a filesystem file.'
    }

    # Reject symbolic links to avoid inspecting an unintended file.
    if (
        $keyFile.Attributes -band
        [System.IO.FileAttributes]::ReparsePoint
    ) {
        throw 'Symbolic links are not allowed for private keys.'
    }

    if ($keyFile.Length -eq 0 -or $keyFile.Length -gt 65536) {
        throw 'The private key file has an invalid size.'
    }

    #endregion

    #region Read OpenSSH private key format

    $contentParams = @{
        LiteralPath = $keyFile.FullName
        Raw         = $true
        ErrorAction = 'Stop'
    }

    $keyContent = Get-Content @contentParams

    $keyPattern = '\A-----BEGIN OPENSSH PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END OPENSSH PRIVATE KEY-----\s*\z'

    $keyMatch = [regex]::Match(
        $keyContent,
        $keyPattern
    )

    if (-not $keyMatch.Success) {
        throw 'The file does not use the OpenSSH private key format.'
    }

    try {
        $keyBytes = [Convert]::FromBase64String(
            $keyMatch.Groups[1].Value
        )
    }
    catch {
        throw 'The OpenSSH private key encoding is invalid.'
    }

    #endregion

    #region Inspect encryption metadata

    try {
        $magic = [System.Text.Encoding]::ASCII.GetBytes(
            "openssh-key-v1`0"
        )

        if ($keyBytes.Length -lt $magic.Length) {
            throw 'The OpenSSH private key header is incomplete.'
        }

        for ($index = 0; $index -lt $magic.Length; $index++) {
            if ($keyBytes[$index] -ne $magic[$index]) {
                throw 'The OpenSSH private key header is invalid.'
            }
        }

        $offset = $magic.Length

        # OpenSSH stores header strings with a four-byte
        # unsigned length in network byte order.
        $headerValues = @(
            for ($field = 0; $field -lt 2; $field++) {
                if (($keyBytes.Length - $offset) -lt 4) {
                    throw 'The encryption header is incomplete.'
                }

                $length = (
                    ([long]$keyBytes[$offset] * 16777216) +
                    ([long]$keyBytes[$offset + 1] * 65536) +
                    ([long]$keyBytes[$offset + 2] * 256) +
                    [long]$keyBytes[$offset + 3]
                )

                $offset += 4

                if (
                    $length -le 0 -or
                    $length -gt 128 -or
                    $length -gt ($keyBytes.Length - $offset)
                ) {
                    throw 'The encryption header contains an invalid length.'
                }

                [System.Text.Encoding]::ASCII.GetString(
                    $keyBytes,
                    $offset,
                    [int]$length
                )

                $offset += [int]$length
            }
        )

        $cipherName = $headerValues[0]
        $kdfName = $headerValues[1]

        if (
            $cipherName -ceq 'none' -and
            $kdfName -ceq 'none'
        ) {
            return $false
        }

        # Accept the encryption format expected from our
        # OpenSSH CA key generation command.
        if (
            $cipherName -ceq 'aes256-ctr' -and
            $kdfName -ceq 'bcrypt'
        ) {
            return $true
        }

        throw 'The private key uses an unsupported encryption format.'
    }
    finally {
        # Reduce the lifetime of the decoded private key bytes.
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
    }

    #endregion
}