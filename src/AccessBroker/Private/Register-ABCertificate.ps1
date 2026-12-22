function Register-ABCertificate {

    [CmdletBinding(SupportsShouldProcess)]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [System.Collections.IDictionary]$CertificateRecord,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds = 10

    )

    # Reject implicit numeric conversions to preserve serial integrity.
    if (
        $CertificateRecord.Serial -isnot [int] -and
        $CertificateRecord.Serial -isnot [long]
    ) {

        throw 'The certificate serial must be an integer.'
    }

    $serial = [long]$CertificateRecord.Serial

    if ($serial -lt 1) {

        throw 'The certificate serial must be positive.'
    }

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    Assert-ABRegistryDirectorySecurity @runtimeParams

    if (-not $PSCmdlet.ShouldProcess(
        $paths.RegistryFilePath,
        "Register certificate with serial $serial"
    )) {

        return
    }

    $lockParams = @{
        RuntimePath    = $RuntimePath
        TimeoutSeconds = $TimeoutSeconds
        Confirm        = $false
        ErrorAction    = 'Stop'
    }

    # Hold the lock throughout the read-modify-write operation.
    $registryLock = Enter-ABRegistryLock @lockParams

    try {

        $registry = Import-ABCertificateRegistry @runtimeParams

        # A certificate cannot use a serial beyond the reservation
        # counter maintained by Request-ABCertificateSerial.
        if ($serial -ge $registry.NextSerial) {

            throw 'The certificate serial has not been reserved.'
        }

        foreach ($existingRecord in $registry.Certificates) {

            if ([long]$existingRecord.Serial -eq $serial) {

                throw "Certificate serial $serial already exists."
            }

            if (
                $existingRecord.CertificatePath -ceq
                $CertificateRecord.CertificatePath
            ) {

                throw 'The certificate path is already registered.'
            }
        }

        # Append the new record without modifying existing records
        # or advancing the serial reservation counter.
        $registry.Certificates = @(
            $registry.Certificates
        ) + @(
            $CertificateRecord
        )

        $saveParams = @{
            Registry    = $registry
            RuntimePath = $RuntimePath
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        # The existing storage function validates the complete
        # registry before atomically replacing the JSON file.
        Save-ABCertificateRegistry @saveParams

    }
    finally {

        # Release the lock even when validation or storage fails.
        $registryLock.Dispose()
    }
}