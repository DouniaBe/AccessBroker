
function Request-ABCertificateSerial {
    <#
    .SYNOPSIS
        Requests and reserves a unique certificate serial number.

    .DESCRIPTION
        Acquires an exclusive registry lock, imports the current
        registry, increments NextSerial and persists the updated
        allocation state.

        The reserved serial is returned only after successful
        persistence.

        Reserved serial numbers must never be reused, even if
        subsequent certificate signing fails.

        An existing valid registry is required.

    .PARAMETER RuntimePath
        The AccessBroker runtime directory.

    .PARAMETER TimeoutSeconds
        Maximum time to wait for the exclusive registry lock.

    .OUTPUTS
        System.Int64

    .EXAMPLE
        Request-ABCertificateSerial

    .EXAMPLE
        Request-ABCertificateSerial -TimeoutSeconds 30
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([long])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds = 10
    )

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
            'Reserve certificate serial number'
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

    #region Reserve and persist serial

    try {

        # Read the allocation state only after acquiring the lock.
        $registry = Import-ABCertificateRegistry @runtimeParams

        $reservedSerial = [long]$registry.NextSerial

        # Prevent overflow before incrementing the allocation state.
        if ($reservedSerial -ge [long]::MaxValue) {
            throw 'The certificate serial number range is exhausted.'
        }

        $registry.NextSerial = [long](
            $reservedSerial + 1
        )

        $saveParams = @{
            Registry    = $registry
            RuntimePath = $RuntimePath
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        # Persist the reservation before allowing certificate signing.
        Save-ABCertificateRegistry @saveParams

    } finally {

        # Always release the lock, including after a storage failure.
        $lock.Dispose()
    }

    #endregion

    # Return the serial only after successful registry persistence.
    return $reservedSerial
}
