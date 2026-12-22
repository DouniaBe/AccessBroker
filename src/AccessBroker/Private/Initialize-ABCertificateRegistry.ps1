
function Initialize-ABCertificateRegistry {
    <#
    .SYNOPSIS
        Initializes a new certificate registry.

    .DESCRIPTION
        Creates an empty certificate registry with an explicitly
        supplied initial serial number.

        An exclusive registry lock protects the initialization
        against concurrent AccessBroker processes.

        Existing registries are never overwritten.

        The caller must determine a safe initial serial number
        based on the Certificate Authority issuance history.

    .PARAMETER RuntimePath
        The AccessBroker runtime directory.

    .PARAMETER InitialSerial
        The first serial number available for reservation.

        Use 1 only for a Certificate Authority that has never
        issued certificates.

    .PARAMETER TimeoutSeconds
        Maximum time to wait for the registry lock.

    .EXAMPLE
        Initialize-ABCertificateRegistry -InitialSerial 1

    .EXAMPLE
        Initialize-ABCertificateRegistry -InitialSerial 6
    #>

    [CmdletBinding(SupportsShouldProcess)]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [object]$InitialSerial,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds = 10
    )

    #region Validate initial serial

    # Reject implicit conversions and fractional serial numbers.
    if (
        $InitialSerial -isnot [int] -and
        $InitialSerial -isnot [long]
    ) {
        throw 'The initial serial must be an integer.'
    }

    $serial = [long]$InitialSerial

    # Leave room for incrementing NextSerial after reservation.
    if (
        $serial -lt 1 -or
        $serial -ge [long]::MaxValue
    ) {
        throw 'The initial serial is outside the supported range.'
    }

    #endregion

    #region Resolve and validate runtime

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    Assert-ABRegistryDirectorySecurity @runtimeParams

    #endregion

    #region Confirm operation

    if (
        -not $PSCmdlet.ShouldProcess(
            $paths.RegistryFilePath,
            "Initialize certificate registry with serial $serial"
        )
    ) {
        return
    }

    #endregion

    #region Acquire exclusive registry lock

    $lockParams = @{
        RuntimePath    = $RuntimePath
        TimeoutSeconds = $TimeoutSeconds
        Confirm        = $false
        ErrorAction    = 'Stop'
    }

    $lock = Enter-ABRegistryLock @lockParams

    #endregion

    #region Initialize registry

    try {

        # Save rejects existing registries, including invalid ones.
        $registry = [ordered]@{
            SchemaVersion = 1
            NextSerial    = $serial
            Certificates  = @()
        }

        $saveParams = @{
            Registry    = $registry
            RuntimePath = $RuntimePath
            Create      = $true
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        Save-ABCertificateRegistry @saveParams

    } finally {

        # Release exclusive access even when saving fails.
        $lock.Dispose()
    }

    #endregion
}
