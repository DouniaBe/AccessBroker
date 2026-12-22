
function Invoke-ABCertificateSigning {

    <#
    .SYNOPSIS
        Signs a prepared SSH public key using the AccessBroker CA.

    .DESCRIPTION
        Uses an available CA identity in the SSH agent or requests
        interactive passphrase entry through OpenSSH.

        The caller is responsible for policy authorization, serial
        reservation, workspace cleanup, certificate validation,
        registration and final publication.

    .PARAMETER RuntimePath
        Path to the AccessBroker runtime.

    .PARAMETER PublicKeyPath
        Path to the protected public key snapshot.

    .PARAMETER UserName
        Identifier of the authorized requester.

    .PARAMETER Principal
        Authorized SSH certificate principal.

    .PARAMETER Serial
        Previously reserved certificate serial number.

    .PARAMETER ValidityMinutes
        Authorized certificate validity in minutes.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param (

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$UserName,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$Principal,

        [Parameter(Mandatory)]
        [ValidateRange(1, [long]::MaxValue)]
        [long]$Serial,

        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$ValidityMinutes

    )

    #region Resolve runtime and OpenSSH

    if (-not ($IsLinux -or $IsMacOS)) {

        throw 'Secure certificate signing requires Linux or macOS.'
    }

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    $commandParams = @{
        Name        = 'ssh-keygen'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshKeygen = Get-Command @commandParams |
        Select-Object -First 1

    #endregion

    #region Validate the protected signing snapshot

    $snapshotParams = @{
        LiteralPath = $PublicKeyPath
        Force       = $true
        ErrorAction = 'Stop'
    }

    $snapshot = Get-Item @snapshotParams

    if (
        $snapshot -isnot [System.IO.FileInfo] -or
        $null -ne $snapshot.LinkTarget -or
        (
            $snapshot.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        )
    ) {
        throw 'The signing snapshot must be a regular file.'
    }

    if ($snapshot.Name -cne 'request.pub') {

        throw 'The signing function requires a prepared public key snapshot.'
    }

    $workspace = $snapshot.Directory

    if (
        $null -ne $workspace.LinkTarget -or
        (
            $workspace.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        )
    ) {
        throw 'The signing workspace must not be a symbolic link.'
    }

    $directoryMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::UserExecute
    )

    $privateFileMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    if (
        [System.IO.File]::GetUnixFileMode(
            $workspace.FullName
        ) -ne $directoryMode
    ) {
        throw 'The signing workspace must have 0700 permissions.'
    }

    if (
        [System.IO.File]::GetUnixFileMode(
            $snapshot.FullName
        ) -ne $privateFileMode
    ) {
        throw 'The signing snapshot must have 0600 permissions.'
    }

    $snapshotFingerprintParams = @{
        PublicKeyPath = $snapshot.FullName
        ErrorAction   = 'Stop'
    }

    $publicKeyFingerprint = Get-ABPublicKeyFingerprint `
        @snapshotFingerprintParams

    $certificatePath = Join-Path `
        -Path $workspace.FullName `
        -ChildPath 'request-cert.pub'

    $certificateInfo = [System.IO.FileInfo]::new(
        $certificatePath
    )

    if (
        $null -ne $certificateInfo.LinkTarget -or
        [System.IO.File]::Exists($certificatePath) -or
        [System.IO.Directory]::Exists($certificatePath)
    ) {
        throw 'The signing certificate output already exists.'
    }

    #endregion

    #region Validate CA storage

    foreach ($directoryPath in @(
        $paths.RootPath
        $paths.CAPath
    )) {

        $directoryInfo = [System.IO.DirectoryInfo]::new(
            $directoryPath
        )

        if (
            -not $directoryInfo.Exists -or
            $null -ne $directoryInfo.LinkTarget -or
            (
                $directoryInfo.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
            )
        ) {
            throw 'The CA storage directory is invalid.'
        }

        if (
            [System.IO.File]::GetUnixFileMode(
                $directoryPath
            ) -ne $directoryMode
        ) {
            throw 'The CA storage directories must have 0700 permissions.'
        }
    }

    $caPublicParams = @{
        LiteralPath = $paths.CAPublicKeyPath
        Force       = $true
        ErrorAction = 'Stop'
    }

    $caPublicKey = Get-Item @caPublicParams

    if (
        $caPublicKey -isnot [System.IO.FileInfo] -or
        $null -ne $caPublicKey.LinkTarget -or
        (
            $caPublicKey.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        )
    ) {
        throw 'The CA public key must be a regular file.'
    }

    $caFingerprintParams = @{
        PublicKeyPath = $caPublicKey.FullName
        ErrorAction   = 'Stop'
    }

    $caFingerprint = Get-ABPublicKeyFingerprint `
        @caFingerprintParams

    #endregion

    #region Confirm operation

    if (
        -not $PSCmdlet.ShouldProcess(
            $certificatePath,
            "Sign SSH certificate with serial $Serial"
        )
    ) {
        return
    }

    #endregion

    #region Select signing method

    $agentParams = @{
        PublicKeyPath = $caPublicKey.FullName
        ErrorAction   = 'Stop'
    }

    $useAgent = Test-ABCAAgentIdentity @agentParams

    $sshArguments = @()

    if ($useAgent) {

        $signingMethod = 'Agent'

        $sshArguments += @(
            '-U'
            '-s'
            $caPublicKey.FullName
        )

    } else {

        $signingMethod = 'Interactive'

        $caPrivateParams = @{
            LiteralPath = $paths.CAPrivateKeyPath
            Force       = $true
            ErrorAction = 'Stop'
        }

        $caPrivateKey = Get-Item @caPrivateParams

        if (
            $caPrivateKey -isnot [System.IO.FileInfo] -or
            $null -ne $caPrivateKey.LinkTarget -or
            (
                $caPrivateKey.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
            )
        ) {
            throw 'The CA private key must be a regular file.'
        }

        if (
            [System.IO.File]::GetUnixFileMode(
                $caPrivateKey.FullName
            ) -ne $privateFileMode
        ) {
            throw 'The CA private key must have 0600 permissions.'
        }

        $encryptionParams = @{
            PrivateKeyPath = $caPrivateKey.FullName
            ErrorAction    = 'Stop'
        }

        if (
            -not (Test-ABPrivateKeyEncryption @encryptionParams)
        ) {
            throw 'The CA private key must be encrypted.'
        }

        if (-not (Test-ABInteractiveSession)) {

            throw 'Interactive CA signing requires an interactive session.'
        }

        $sshArguments += @(
            '-s'
            $caPrivateKey.FullName
        )
    }

    #endregion

    #region Construct certificate metadata

    $culture = [System.Globalization.CultureInfo]::InvariantCulture

    $currentTime = [datetime]::UtcNow

    # OpenSSH certificate validity has second-level precision.
    $validFrom = $currentTime.AddTicks(
        -($currentTime.Ticks % [timespan]::TicksPerSecond)
    )

    $validTo = $validFrom.AddMinutes($ValidityMinutes)

    $validityFormat = "yyyyMMddHHmmss'Z'"

    $validityArgument = (
        $validFrom.ToString($validityFormat, $culture) +
        ':' +
        $validTo.ToString($validityFormat, $culture)
    )

    $serialText = $Serial.ToString($culture)

    $keyId = "accessbroker-$UserName-$serialText"

    $sshArguments += @(
        '-I'
        $keyId
        '-n'
        $Principal
        '-V'
        $validityArgument
        '-z'
        $serialText
        $snapshot.FullName
    )

    #endregion

    #region Sign the protected public key

    $signingCompleted = $false

    try {

        $PSNativeCommandUseErrorActionPreference = $false

        # OpenSSH handles passphrase entry directly.
        & $sshKeygen.Source @sshArguments | Out-Host

        $exitCode = $LASTEXITCODE

        if ($exitCode -ne 0) {

            throw "SSH certificate signing failed (exit code $exitCode)."
        }

        $outputParams = @{
            LiteralPath = $certificatePath
            Force       = $true
            ErrorAction = 'Stop'
        }

        $certificate = Get-Item @outputParams

        if (
            $certificate -isnot [System.IO.FileInfo] -or
            $null -ne $certificate.LinkTarget -or
            (
                $certificate.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
            ) -or
            $certificate.Length -eq 0
        ) {
            throw 'OpenSSH did not produce a valid certificate file.'
        }

        [System.IO.File]::SetUnixFileMode(
            $certificate.FullName,
            $privateFileMode
        )

        if (
            [System.IO.File]::GetUnixFileMode(
                $certificate.FullName
            ) -ne $privateFileMode
        ) {
            throw 'The temporary certificate must have 0600 permissions.'
        }

        $result = [pscustomobject]@{
            CertificatePath      = $certificate.FullName
            Serial               = $Serial
            KeyId                = $keyId
            UserName             = $UserName
            Principal            = $Principal
            PublicKeyFingerprint = $publicKeyFingerprint
            CAFingerprint        = $caFingerprint
            ValidFromUtc         = $validFrom
            ValidToUtc           = $validTo
            SigningMethod        = $signingMethod
        }

        $signingCompleted = $true

    } finally {

        if (-not $signingCompleted) {

            try {

                [System.IO.File]::Delete($certificatePath)

            } catch {

                Write-Warning `
                    -Message 'The temporary certificate could not be removed.' `
                    -WarningAction Continue
            }
        }
    }

    return $result

    #endregion
}
