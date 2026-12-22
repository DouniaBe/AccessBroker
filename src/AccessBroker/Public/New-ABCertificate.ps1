
function New-ABCertificate {

    <#
    .SYNOPSIS
        Issues a temporary SSH user certificate.

    .DESCRIPTION
        Validates a certificate request against the configured
        AccessBroker policy before reserving a serial number
        or signing the public key.

        A protected snapshot ensures that policy validation
        and certificate signing use the same public key.

        The configured CA signs the request through the SSH
        agent when its identity is available. Otherwise,
        interactive OpenSSH passphrase entry is required.

        The signed certificate is inspected, published and
        registered before a successful result is returned.

        Failed signing attempts consume their reserved serial
        numbers. Reserved serial numbers are never reused.

        Existing certificate files are never overwritten.

        This command requires macOS or Linux.

    .PARAMETER UserName
        Requester identity defined in the AccessBroker policy.

    .PARAMETER PublicKeyPath
        Path to the requester's SSH public key.

    .PARAMETER Principal
        SSH certificate principal authorized by the policy.

    .PARAMETER Group
        Target server group defined in the policy.

    .PARAMETER ValidityMinutes
        Requested certificate validity in whole minutes.

    .PARAMETER RuntimePath
        Root directory containing the CA, certificate registry,
        policy, certificates and logs.

    .PARAMETER PolicyPath
        Optional path to an alternative PowerShell data file
        containing the certificate authorization policy.

        Defaults to the policy file in the selected runtime.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        New-ABCertificate -UserName alice `
            -PublicKeyPath './alice.pub' `
            -Principal team-a `
            -Group group-a `
            -ValidityMinutes 30

        Issues a certificate when the policy authorizes
        the requested identity, key, principal and duration.

    .EXAMPLE
        New-ABCertificate -UserName alice `
            -PublicKeyPath './alice.pub' `
            -Principal team-a `
            -Group group-a `
            -ValidityMinutes 30 `
            -WhatIf

        Displays the intended issuance without creating
        temporary files, reserving a serial or signing.
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$UserName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$Principal,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$Group,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [object]$ValidityMinutes,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath

    )

    #region Prepare operation

    if (-not ($IsLinux -or $IsMacOS)) {

        throw 'Certificate issuance requires macOS or Linux.'
    }

    # Reject fractional values instead of allowing PowerShell
    # to silently convert them to whole minutes.
    if (
        $ValidityMinutes -isnot [int] -or
        $ValidityMinutes -lt 1
    ) {

        throw 'ValidityMinutes must be a positive integer.'
    }

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    if (-not $PSBoundParameters.ContainsKey('PolicyPath')) {

        $PolicyPath = $paths.PolicyFilePath
    }

    # Confirm before creating files, reserving a serial,
    # signing a certificate or writing log events.
    $target = "$UserName / $Principal / $Group"

    if (-not $PSCmdlet.ShouldProcess(
        $target,
        "Issue SSH certificate for $ValidityMinutes minutes"
    )) {

        return
    }

    $operationId = [guid]::NewGuid().ToString()

    $workspacePath = Join-Path `
        $paths.CertificatesPath `
        ('.issuance-' + $operationId)

    $workspaceCreated = $false
    $certificatePublished = $false
    $registrationCompleted = $false

    $destinationPath = $null
    $serial = $null
    $result = $null

    $stage = 'RuntimeValidation'

    $directoryMode = [System.IO.UnixFileMode]448
    $certificateMode = [System.IO.UnixFileMode]384

    #endregion

    try {

        #region Validate existing runtime

        Assert-ABRegistryDirectorySecurity @runtimeParams

        # Do not silently initialize a missing or invalid
        # certificate registry during certificate issuance.
        $null = Import-ABCertificateRegistry @runtimeParams

        $certificateDirectory = [System.IO.DirectoryInfo]::new(
            $paths.CertificatesPath
        )

        if (
            $null -ne $certificateDirectory.LinkTarget -or
            -not $certificateDirectory.Exists -or
            (
                $certificateDirectory.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
            )
        ) {

            throw 'The certificate directory is missing or unsafe.'
        }

        if (
            [System.IO.File]::GetUnixFileMode(
                $paths.CertificatesPath
            ) -ne $directoryMode
        ) {

            throw 'The certificate directory must have 0700 permissions.'
        }

        #endregion

        #region Create protected public key snapshot

        $stage = 'PublicKeySnapshot'

        $workspaceInfo = [System.IO.DirectoryInfo]::new(
            $workspacePath
        )

        if (
            $null -ne $workspaceInfo.LinkTarget -or
            [System.IO.Directory]::Exists($workspacePath) -or
            [System.IO.File]::Exists($workspacePath)
        ) {

            throw 'The issuance workspace already exists.'
        }

        # Keep the workspace on the same filesystem as the
        # published certificates to support safe file moves.
        $null = [System.IO.Directory]::CreateDirectory(
            $workspacePath,
            $directoryMode
        )

        $workspaceCreated = $true

        if (
            [System.IO.File]::GetUnixFileMode(
                $workspacePath
            ) -ne $directoryMode
        ) {

            throw 'The issuance workspace must have 0700 permissions.'
        }

        $snapshotParams = @{
            PublicKeyPath = $PublicKeyPath
            WorkspacePath = $workspacePath
            Confirm       = $false
            ErrorAction   = 'Stop'
        }

        $snapshotPath = Copy-ABSigningPublicKey @snapshotParams

        #endregion

        #region Authorize certificate request

        $stage = 'PolicyAuthorization'

        # Authorize the protected snapshot rather than the
        # original file, which could change before signing.
        $authorizationParams = @{
            PolicyPath      = $PolicyPath
            UserName        = $UserName
            PublicKeyPath   = $snapshotPath
            Principal       = $Principal
            Group           = $Group
            ValidityMinutes = $ValidityMinutes
            ErrorAction     = 'Stop'
        }

        $authorization = Test-ABCertificateRequest `
            @authorizationParams

        if ($authorization.IsAuthorized -ne $true) {

            throw 'The certificate request is not authorized.'
        }

        #endregion

        #region Reserve unique serial number

        $stage = 'SerialReservation'

        # Reserve only after authorization succeeds.
        # Never roll back the counter after a signing failure.
        $reservationParams = @{
            RuntimePath = $RuntimePath
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        $serial = Request-ABCertificateSerial @reservationParams

        $serialText = $serial.ToString(
            [System.Globalization.CultureInfo]::InvariantCulture
        )

        $certificateFileName = (
            "$UserName-$serialText-cert.pub"
        )

        $relativeCertificatePath = (
            "certificates/$certificateFileName"
        )

        $destinationPath = Join-Path `
            $paths.CertificatesPath `
            $certificateFileName

        $destinationInfo = [System.IO.FileInfo]::new(
            $destinationPath
        )

        if (
            $null -ne $destinationInfo.LinkTarget -or
            [System.IO.File]::Exists($destinationPath) -or
            [System.IO.Directory]::Exists($destinationPath)
        ) {

            throw 'The destination certificate already exists.'
        }

        #endregion

        #region Sign and validate certificate

        $stage = 'CertificateSigning'

        $signingParams = @{
            RuntimePath     = $RuntimePath
            PublicKeyPath   = $snapshotPath
            UserName        = $UserName
            Principal       = $Principal
            Serial          = $serial
            ValidityMinutes = $ValidityMinutes
            Confirm         = $false
            ErrorAction     = 'Stop'
        }

        $signingResult = Invoke-ABCertificateSigning `
            @signingParams

        $issuedAtUtc = [datetime]::UtcNow

        $stage = 'CertificateValidation'

        $validationParams = @{
            SigningResult = $signingResult
            ErrorAction   = 'Stop'
        }

        if (-not (Test-ABSignedCertificate @validationParams)) {

            throw 'Signed certificate validation failed.'
        }

        # Ensure the signed key still matches the key
        # fingerprint authorized by the policy engine.
        if (
            $signingResult.PublicKeyFingerprint -cne
            $authorization.PublicKeyFingerprint
        ) {

            throw 'The signed public key does not match the authorized key.'
        }

        if ($signingResult.ValidToUtc -le [datetime]::UtcNow) {

            throw 'The signed certificate has already expired.'
        }

        #endregion

        #region Prepare registry record

        $culture = [System.Globalization.CultureInfo]::InvariantCulture

        $timestampFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"

        $record = [ordered]@{
            Serial               = [long]$serial
            UserName             = $UserName
            PublicKeyFingerprint = $signingResult.PublicKeyFingerprint
            Principal            = $Principal
            Group                = $Group

            ValidFromUtc = $signingResult.ValidFromUtc.ToString(
                $timestampFormat,
                $culture
            )

            ValidToUtc = $signingResult.ValidToUtc.ToString(
                $timestampFormat,
                $culture
            )

            IssuedAtUtc = $issuedAtUtc.ToString(
                $timestampFormat,
                $culture
            )

            CertificatePath = $relativeCertificatePath
        }

        # Prepare the result before committing persistent state.
        $result = [pscustomobject]@{
            OperationId          = $operationId
            Serial               = [long]$serial
            KeyId                = $signingResult.KeyId
            UserName             = $UserName
            Principal            = $Principal
            Group                = $Group
            PublicKeyFingerprint = $signingResult.PublicKeyFingerprint
            CAFingerprint        = $signingResult.CAFingerprint
            ValidFromUtc         = $signingResult.ValidFromUtc
            ValidToUtc           = $signingResult.ValidToUtc
            IssuedAtUtc          = $issuedAtUtc
            CertificatePath      = $destinationPath
            SigningMethod        = $signingResult.SigningMethod
        }

        #endregion

        #region Publish certificate

        $stage = 'CertificatePublication'

        if (
            [System.IO.File]::GetUnixFileMode(
                $signingResult.CertificatePath
            ) -ne $certificateMode
        ) {

            throw 'The signed certificate must have 0600 permissions.'
        }

        # Recheck the destination immediately before publication.
        if (
            $null -ne (
                [System.IO.FileInfo]::new($destinationPath)
            ).LinkTarget
        ) {

            throw 'The destination certificate must not be a symbolic link.'
        }

        # Never overwrite an existing certificate.
        [System.IO.File]::Move(
            $signingResult.CertificatePath,
            $destinationPath,
            $false
        )

        $certificatePublished = $true

        #endregion

        #region Register certificate

        $stage = 'CertificateRegistration'

        $registrationParams = @{
            CertificateRecord = $record
            RuntimePath       = $RuntimePath
            Confirm           = $false
            ErrorAction       = 'Stop'
        }

        Register-ABCertificate @registrationParams

        $registrationCompleted = $true

        #endregion

    } catch {

        #region Recover from issuance failure

        # Remove only a certificate published by this operation
        # when registration has not completed.
        if (
            $certificatePublished -and
            -not $registrationCompleted
        ) {

            try {

                [System.IO.File]::Delete($destinationPath)

            } catch {

                Write-Warning -Message (
                    'The unregistered certificate could not be removed.'
                ) -WarningAction Continue
            }
        }

        # Fixed messages avoid persisting raw native output,
        # key material, passphrases or arbitrary exception text.
        $failureLogParams = @{
            OperationId = $operationId
            Level       = 'Error'
            Component   = 'Certificate'
            EventType   = 'CertificateIssuanceFailed'
            Message     = "Certificate issuance failed during $stage."
            RuntimePath = $RuntimePath
            ErrorAction = 'Stop'
        }

        if ($null -ne $serial) {

            $failureLogParams.Serial = [ulong]$serial
        }

        try {

            $null = Write-ABLogEvent @failureLogParams

        } catch {

            Write-Warning -Message (
                'The certificate issuance failure could not be logged.'
            ) -WarningAction Continue
        }

        # Preserve the original issuance error.
        throw

        #endregion

    } finally {

        #region Clean temporary workspace

        if ($workspaceCreated) {

            try {

                $cleanupInfo = [System.IO.DirectoryInfo]::new(
                    $workspacePath
                )

                if ($null -ne $cleanupInfo.LinkTarget) {

                    throw 'The issuance workspace is a symbolic link.'
                }

                if ($cleanupInfo.Exists) {

                    $cleanupParams = @{
                        LiteralPath = $workspacePath
                        Recurse     = $true
                        Force       = $true
                        Confirm     = $false
                        ErrorAction = 'Stop'
                    }

                    Remove-Item @cleanupParams
                }

            } catch {

                Write-Warning -Message (
                    'The temporary issuance workspace could not be removed.'
                ) -WarningAction Continue
            }
        }

        #endregion
    }

    #region Log successful issuance

    $successLogParams = @{
        OperationId = $operationId
        Level       = 'Information'
        Component   = 'Certificate'
        EventType   = 'CertificateIssued'
        Message     = 'SSH certificate issued successfully.'
        Serial      = [ulong]$serial
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    try {

        $null = Write-ABLogEvent @successLogParams

    } catch {

        # A logging failure must not invalidate an already
        # published and registered certificate.
        Write-Warning -Message (
            'The certificate was issued, but the log event ' +
            'could not be persisted.'
        ) -WarningAction Continue
    }

    #endregion

    #region Return structured result

    return $result

    #endregion
}
