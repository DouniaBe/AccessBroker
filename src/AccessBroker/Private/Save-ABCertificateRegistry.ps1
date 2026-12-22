
function Save-ABCertificateRegistry {
    <#
    .SYNOPSIS
        Safely saves the certificate registry.

    .DESCRIPTION
        Validates and serializes certificate registry data before
        publishing it through a temporary file on the same filesystem.

        Existing certificate history and serial allocation state
        must not be removed or modified.

        Registry creation requires explicit authorization.

        The caller must serialize the complete read-modify-write
        transaction when concurrent operations are possible.

    .PARAMETER Registry
        The certificate registry dictionary to persist.

    .PARAMETER RuntimePath
        The AccessBroker runtime directory.

    .PARAMETER Create
        Explicitly permits creation of a new registry.
        Existing registries cannot be overwritten in creation mode.

    .OUTPUTS
        None.

    .EXAMPLE
        Save-ABCertificateRegistry -Registry $registry

    .EXAMPLE
        Save-ABCertificateRegistry -Registry $registry -Create
    #>

    [CmdletBinding(SupportsShouldProcess)]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [System.Collections.IDictionary]$Registry,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter()]
        [switch]$Create
    )

    #region Platform validation

    # Unix permissions are part of the current security model.
    if (-not ($IsLinux -or $IsMacOS)) {
        throw 'Secure registry storage requires Linux or macOS.'
    }

    #endregion

    #region Serialize and validate candidate registry

    $jsonParams = @{
        InputObject   = $Registry
        Depth         = 10
        ErrorAction   = 'Stop'
        WarningAction = 'Stop'
    }

    $jsonContent = ConvertTo-Json @jsonParams

    $validationParams = @{
        JsonContent = $jsonContent
        ErrorAction = 'Stop'
    }

    # Validate before performing any filesystem modifications.
    $validatedRegistry = ConvertFrom-ABRegistryJson @validationParams

    #endregion

    #region Resolve runtime paths

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams
    $registryPath = $paths.RegistryFilePath

    $fileMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    #endregion

    #region Validate parent directories

    # Saving must not silently initialize a missing runtime.
    Assert-ABRegistryDirectorySecurity @runtimeParams

    #endregion

    #region Validate existing registry state

    $registryInfo = [System.IO.FileInfo]::new(
        $registryPath
    )

    if ($null -ne $registryInfo.LinkTarget) {
        throw 'The certificate registry must not be a symbolic link.'
    }

    $registryExists = Test-Path -LiteralPath $registryPath

    if ($Create.IsPresent) {

        # Creation mode must never replace existing state.
        if ($registryExists) {
            throw 'The certificate registry already exists.'
        }

    } else {

        if (-not $registryExists) {
            throw 'The certificate registry does not exist.'
        }

        # Reject malformed or insecure existing registry files.
        $existingRegistry = Import-ABCertificateRegistry @runtimeParams

        if (
            $validatedRegistry.NextSerial -lt
            $existingRegistry.NextSerial
        ) {
            throw 'The registry NextSerial must not decrease.'
        }

        # Index candidate records to avoid repeated linear searches.
        $candidateRecords = (
            [System.Collections.Generic.Dictionary[
                long,
                System.Collections.IDictionary
            ]]::new()
        )

        foreach (
            $certificate in $validatedRegistry.Certificates
        ) {
            $candidateRecords.Add(
                [long]$certificate.Serial,
                $certificate
            )
        }

        # Existing certificate history must remain unchanged.
        foreach (
            $existingCertificate in
            $existingRegistry.Certificates
        ) {

            $serial = [long]$existingCertificate.Serial

            if (-not $candidateRecords.ContainsKey($serial)) {
                throw 'Existing certificate records must not be removed.'
            }

            $candidateCertificate = $candidateRecords[$serial]

            foreach (
                $propertyName in $existingCertificate.Keys
            ) {

                if (
                    $candidateCertificate[$propertyName] -cne
                    $existingCertificate[$propertyName]
                ) {
                    throw 'Existing certificate records must not be modified.'
                }
            }
        }
    }

    #endregion

    #region Confirm operation

    $operation = if ($Create.IsPresent) {
        'Create certificate registry'
    } else {
        'Replace certificate registry'
    }

    if (
        -not $PSCmdlet.ShouldProcess(
            $registryPath,
            $operation
        )
    ) {
        return
    }

    #endregion

    #region Prepare temporary registry file

    # A temporary file in the same directory enables atomic rename.
    $temporaryName = (
        '.certificates-' +
        [guid]::NewGuid().ToString('N') +
        '.tmp'
    )

    $temporaryPath = Join-Path `
        -Path $paths.RegistryPath `
        -ChildPath $temporaryName

    $temporaryCreated = $false
    $stream = $null

    $streamOptions = [System.IO.FileStreamOptions]::new()

    # CreateNew prevents accidental replacement of another file.
    $streamOptions.Mode = [System.IO.FileMode]::CreateNew
    $streamOptions.Access = [System.IO.FileAccess]::Write
    $streamOptions.Share = [System.IO.FileShare]::None

    # Restrict permissions from the moment the file is created.
    $streamOptions.UnixCreateMode = $fileMode

    $encoding = [System.Text.UTF8Encoding]::new(
        $false,
        $true
    )

    $jsonBytes = $encoding.GetBytes($jsonContent)

    #endregion

    try {

        #region Write temporary registry

        try {

            $stream = [System.IO.FileStream]::new(
                $temporaryPath,
                $streamOptions
            )

            $temporaryCreated = $true

            $actualMode = [System.IO.File]::GetUnixFileMode(
                $temporaryPath
            )

            if ($actualMode -ne $fileMode) {
                throw 'The temporary registry must have 0600 permissions.'
            }

            $stream.Write(
                $jsonBytes,
                0,
                $jsonBytes.Length
            )

            # Request that buffered data is flushed to storage.
            $stream.Flush($true)

        } finally {

            if ($null -ne $stream) {
                $stream.Dispose()
                $stream = $null
            }
        }

        #endregion

        #region Validate written registry

        $contentParams = @{
            LiteralPath = $temporaryPath
            Raw         = $true
            Encoding    = 'utf8'
            ErrorAction = 'Stop'
        }

        $writtenContent = Get-Content @contentParams

        if ($writtenContent -cne $jsonContent) {
            throw 'The temporary registry content does not match the candidate.'
        }

        $writtenValidationParams = @{
            JsonContent = $writtenContent
            ErrorAction = 'Stop'
        }

        $null = ConvertFrom-ABRegistryJson @writtenValidationParams

        #endregion

        #region Publish registry

        # Recheck the destination before publishing.
        $destinationInfo = [System.IO.FileInfo]::new(
            $registryPath
        )

        if ($null -ne $destinationInfo.LinkTarget) {
            throw 'The certificate registry must not be a symbolic link.'
        }

        if ($Create.IsPresent) {

            # Never overwrite an existing registry during creation.
            [System.IO.File]::Move(
                $temporaryPath,
                $registryPath,
                $false
            )

        } else {

            if (
                -not (
                    Test-Path -LiteralPath $registryPath -PathType Leaf
                )
            ) {
                throw 'The existing registry is no longer available.'
            }

            # Replace the destination without truncating it first.
            [System.IO.File]::Move(
                $temporaryPath,
                $registryPath,
                $true
            )
        }

        $temporaryCreated = $false

        #endregion

    } finally {

        #region Clean up temporary file

        # Only remove a temporary file created by this invocation.
        if ($temporaryCreated) {

            try {

                [System.IO.File]::Delete(
                    $temporaryPath
                )

            } catch {

                Write-Warning (
                    'The temporary registry file could not be removed.'
                ) -WarningAction Continue
            }
        }

        #endregion
    }
}
