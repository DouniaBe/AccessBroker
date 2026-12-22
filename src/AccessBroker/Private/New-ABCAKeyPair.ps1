function New-ABCAKeyPair {

    <#
    .SYNOPSIS
        Generates a protected SSH Certificate Authority key pair.

    .DESCRIPTION
        Generates an Ed25519 CA key pair using OpenSSH.

        Interactive confirmation is required before generating keys.
        The administrator enters the passphrase directly into
        ssh-keygen. AccessBroker does not collect or store it.

        Keys are generated in a restricted temporary directory.
        File permissions, private key encryption and cryptographic
        key pair consistency are validated before publication.

        OpenSSH requests the passphrase again during public key
        derivation to verify that the generated keys match.

        Existing CA keys are never overwritten.

        This implementation requires macOS or Linux and a trusted
        runtime environment without concurrent modifications.

    .PARAMETER RuntimePath
        Root directory for AccessBroker runtime data.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        New-ABCAKeyPair -RuntimePath './runtime'
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        )
    )

    #region Platform and path preparation

    # Windows ACL protection is not implemented for CA keys.
    if (-not ($IsMacOS -or $IsLinux)) {
        throw 'CA generation requires macOS or Linux.'
    }

    $runtimeParams = @{
        RuntimePath = $RuntimePath
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    $directoryMode = [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::UserExecute

    $privateMode = [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite

    $publicMode = $privateMode -bor
        [System.IO.UnixFileMode]::GroupRead -bor
        [System.IO.UnixFileMode]::OtherRead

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

    #region Confirm operation

    # Confirm before creating runtime directories or key files.
    if (-not $PSCmdlet.ShouldProcess(
        $paths.CAPrivateKeyPath,
        'Generate SSH Certificate Authority key pair'
    )) {
        return
    }

    # Reject unsupported or declined interactive operations
    # before creating runtime directories or invoking OpenSSH.
    if (-not (Test-ABInteractiveSession)) {
        throw 'CA generation requires confirmed interactive passphrase entry.'
    }

    $paths = Initialize-ABRuntime @runtimeParams

    #endregion

    #region Protect existing CA files

    $destinationPaths = @(
        $paths.CAPrivateKeyPath
        $paths.CAPublicKeyPath
    )

    foreach ($destination in $destinationPaths) {
        $fileInfo = [System.IO.FileInfo]::new(
            $destination
        )

        # LinkTarget also detects dangling symbolic links.
        if ($null -ne $fileInfo.LinkTarget) {
            throw 'CA key paths must not be symbolic links.'
        }

        if (
            [System.IO.File]::Exists($destination) -or
            [System.IO.Directory]::Exists($destination)
        ) {
            throw 'A CA key path already exists. Overwriting is not allowed.'
        }
    }

    #endregion

    #region Prepare temporary storage

    $temporaryName = '.ca-generation-{0}' -f (
        [guid]::NewGuid()
    )

    $temporaryPath = Join-Path `
        -Path $paths.CAPath `
        -ChildPath $temporaryName

    $temporaryPrivateKey = Join-Path `
        -Path $temporaryPath `
        -ChildPath 'ca_key'

    $temporaryPublicKey = "$temporaryPrivateKey.pub"

    $temporaryCreated = $false
    $privatePublished = $false
    $publicPublished = $false
    $generationCompleted = $false

    #endregion

    try {
        #region Generate CA key pair

        # Create restricted storage before generating key material.
        $null = [System.IO.Directory]::CreateDirectory(
            $temporaryPath,
            $directoryMode
        )

        $temporaryCreated = $true

        if (
            [System.IO.File]::GetUnixFileMode(
                $temporaryPath
            ) -ne $directoryMode
        ) {
            throw 'Temporary CA directory must have permissions 0700.'
        }

        $sshArguments = @(
            '-t'
            'ed25519'
            '-Z'
            'aes256-ctr'
            '-a'
            '100'
            '-C'
            'AccessBroker SSH CA'
            '-f'
            $temporaryPrivateKey
        )

        # Let OpenSSH handle the interactive passphrase prompt.
        # Do not supply a passphrase through arguments or variables.
        $PSNativeCommandUseErrorActionPreference = $false

        & $sshKeygen.Source @sshArguments | Out-Host

        $exitCode = $LASTEXITCODE

        if ($exitCode -ne 0) {
            throw "CA key generation failed (exit code $exitCode)."
        }

        #endregion

        #region Validate generated files

        foreach ($keyPath in @(
            $temporaryPrivateKey
            $temporaryPublicKey
        )) {
            $itemParams = @{
                LiteralPath = $keyPath
                ErrorAction = 'Stop'
            }

            $keyFile = Get-Item @itemParams

            # Validate file types before changing their permissions.
            if (
                $keyFile -isnot [System.IO.FileInfo] -or
                $keyFile.Length -eq 0 -or
                ($keyFile.Attributes -band
                    [System.IO.FileAttributes]::ReparsePoint)
            ) {
                throw 'OpenSSH generated an invalid CA key file.'
            }
        }

        #endregion

        #region Enforce key permissions

        # OpenSSH may refuse to read a private key with
        # insecure permissions during public key derivation.
        [System.IO.File]::SetUnixFileMode(
            $temporaryPrivateKey,
            $privateMode
        )

        [System.IO.File]::SetUnixFileMode(
            $temporaryPublicKey,
            $publicMode
        )

        if (
            [System.IO.File]::GetUnixFileMode(
                $temporaryPrivateKey
            ) -ne $privateMode
        ) {
            throw 'CA private key must have permissions 0600.'
        }

        if (
            [System.IO.File]::GetUnixFileMode(
                $temporaryPublicKey
            ) -ne $publicMode
        ) {
            throw 'CA public key must have permissions 0644.'
        }

        #endregion

        #region Validate cryptographic key pair

        $validationParams = @{
            PrivateKeyPath = $temporaryPrivateKey
            PublicKeyPath  = $temporaryPublicKey
            ErrorAction    = 'Stop'
        }

        # Reuse the encryption and key pair validation helpers.
        # Never publish a CA whose keys do not match.
        if (-not (Test-ABCAKeyPair @validationParams)) {
            throw 'The generated CA private and public keys do not match.'
        }

        $fingerprintParams = @{
            PublicKeyPath = $temporaryPublicKey
            ErrorAction   = 'Stop'
        }

        # Return the fingerprint of the validated public key.
        $fingerprint = Get-ABPublicKeyFingerprint @fingerprintParams

        #endregion

        #region Publish validated keys

        # Disable overwriting at the filesystem operation itself.
        [System.IO.File]::Move(
            $temporaryPrivateKey,
            $paths.CAPrivateKeyPath,
            $false
        )

        $privatePublished = $true

        [System.IO.File]::Move(
            $temporaryPublicKey,
            $paths.CAPublicKeyPath,
            $false
        )

        $publicPublished = $true

        $result = [pscustomobject]@{
            PrivateKeyPath = $paths.CAPrivateKeyPath
            PublicKeyPath  = $paths.CAPublicKeyPath
            Fingerprint    = $fingerprint
            KeyType        = 'ed25519'
            IsEncrypted    = $true
        }

        $generationCompleted = $true

        #endregion
    }
    finally {
        #region Cleanup

        # Remove only destination files published by this operation.
        # Preserve any pre-existing CA files.
        if (-not $generationCompleted) {
            if ($publicPublished) {
                try {
                    [System.IO.File]::Delete(
                        $paths.CAPublicKeyPath
                    )
                }
                catch {
                    Write-Warning 'Could not clean up the generated CA public key.'
                }
            }

            if ($privatePublished) {
                try {
                    [System.IO.File]::Delete(
                        $paths.CAPrivateKeyPath
                    )
                }
                catch {
                    Write-Warning 'Could not clean up the generated CA private key.'
                }
            }
        }

        # Always attempt to remove temporary key material.
        if ($temporaryCreated) {
            try {
                [System.IO.Directory]::Delete(
                    $temporaryPath,
                    $true
                )
            }
            catch {
                Write-Warning 'Could not clean up the temporary CA directory.'
            }
        }

        #endregion
    }

    return $result
}