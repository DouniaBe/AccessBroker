
function New-ABCertificateAuthority {
    <#
    .SYNOPSIS
        Creates a protected SSH Certificate Authority.

    .DESCRIPTION
        Generates an encrypted Ed25519 CA key pair using
        the internal AccessBroker CA generation function.

        Initializes an empty certificate registry with
        the first available serial number set to 1.

        Existing CA keys and certificate registries are
        never overwritten.

        The administrator enters the passphrase directly
        into OpenSSH. AccessBroker does not collect or
        store the passphrase.

        Interactive confirmation is required. OpenSSH
        requests the passphrase again during cryptographic
        key pair validation.

        This command requires macOS or Linux and an
        interactive session.

        If registry initialization fails after key generation,
        the generated CA keys are preserved and the command
        terminates without reporting successful initialization.

        Successful initialization is recorded in the
        AccessBroker log. If logging fails afterwards,
        the CA keys and registry are preserved.

    .PARAMETER RuntimePath
        Root directory for AccessBroker runtime data.

        Defaults to the .accessbroker directory in the
        current user's home directory.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        New-ABCertificateAuthority

        Creates a protected CA and certificate registry
        in the default runtime.

    .EXAMPLE
        New-ABCertificateAuthority -RuntimePath './runtime'

        Creates a protected CA and certificate registry
        in a custom runtime.

    .EXAMPLE
        New-ABCertificateAuthority -WhatIf

        Displays the intended operation without creating
        runtime directories, keys, registry or log entries.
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

    #region Prepare operation

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    # Confirm before invoking any function that can
    # create runtime directories or generate keys.
    if (-not $PSCmdlet.ShouldProcess(
        $paths.CAPrivateKeyPath,
        'Create SSH Certificate Authority'
    )) {
        return
    }

    $operationId = [guid]::NewGuid().ToString()

    #endregion

    #region Protect existing certificate registry

    $registryInfo = [System.IO.FileInfo]::new(
        $paths.RegistryFilePath
    )

    # Reject symbolic links, including dangling links,
    # before generating new CA key material.
    if ($null -ne $registryInfo.LinkTarget) {
        throw 'The certificate registry must not be a symbolic link.'
    }

    # Never associate a newly generated CA with an
    # existing certificate allocation history.
    if (
        [System.IO.File]::Exists($paths.RegistryFilePath) -or
        [System.IO.Directory]::Exists($paths.RegistryFilePath)
    ) {
        throw 'The certificate registry already exists.'
    }

    #endregion

    #region Generate Certificate Authority

    # The public command owns ShouldProcess confirmation.
    # The private helper still performs its independent
    # interactive passphrase confirmation and validation.
    $generationParams = @{
        RuntimePath = $RuntimePath
        Confirm     = $false
        ErrorAction = 'Stop'
    }

    $result = New-ABCAKeyPair @generationParams

    #endregion

    #region Initialize certificate registry

    $initializationParams = @{
        RuntimePath   = $RuntimePath
        InitialSerial = [long]1
        Confirm       = $false
        ErrorAction   = 'Stop'
    }

    try {

        # A newly generated CA has no issuance history.
        # The registry helper owns its exclusive lock.
        Initialize-ABCertificateRegistry @initializationParams

    } catch {

        # Preserve generated key material for controlled
        # recovery instead of deleting a valid CA.
        Write-Warning -Message (
            'CA keys were generated, but certificate registry ' +
            'initialization failed. The CA keys were preserved.'
        ) -WarningAction Continue

        # Do not report a fully initialized CA.
        throw
    }

    #endregion

    #region Record successful initialization

    # Use a fixed message to avoid exposing private key
    # material, passphrases or raw OpenSSH output.
    $logParams = @{
        OperationId = $operationId
        Level       = 'Information'
        Component   = 'Certificate'
        EventType   = 'CertificateAuthorityCreated'
        Message     = 'SSH Certificate Authority created successfully.'
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    try {

        # Suppress the log event object so the command
        # returns only the CA generation result.
        $null = Write-ABLogEvent @logParams

    } catch {

        # Logging failure must not destroy valid CA keys
        # or the successfully initialized registry.
        Write-Warning -Message (
            'The Certificate Authority was created, ' +
            'but the log event could not be persisted.'
        ) -WarningAction Continue
    }

    #endregion

    #region Return structured result

    return $result

    #endregion
}
