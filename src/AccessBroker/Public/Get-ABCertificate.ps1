function Get-ABCertificate {

    <#
    .SYNOPSIS
        Lists registered SSH user certificates.

    .DESCRIPTION
        Reads the AccessBroker certificate registry and
        returns structured certificate records.

        Certificate status is calculated dynamically using
        the current UTC time and the registered validity
        interval.

        A certificate can be NotYetValid, Active or Expired.

        Optional filters can restrict the returned records
        by status, requester, principal, server group or
        certificate serial number.

        This command is read-only. It does not modify the
        registry, certificate files or CA keys.

        The calculated status represents temporal validity
        according to the registry. It does not guarantee
        that a certificate is accepted by a remote server.

    .PARAMETER Status
        Filters certificates by their calculated validity
        status. Defaults to All.

    .PARAMETER UserName
        Filters certificates by requester identity.

    .PARAMETER Principal
        Filters certificates by SSH certificate principal.

    .PARAMETER Group
        Filters certificates by target server group.

    .PARAMETER Serial
        Filters certificates by their unique serial number.

    .PARAMETER RuntimePath
        Root directory containing the AccessBroker runtime.

    .EXAMPLE
        PS > Get-ABCertificate

        Lists all registered certificates.

    .EXAMPLE
        PS > Get-ABCertificate -Status Active

        Lists certificates that are currently within their
        registered validity interval.

    .EXAMPLE
        PS > Get-ABCertificate -Status Expired -UserName alice

        Lists expired certificates issued to alice.

    .EXAMPLE
        PS > Get-ABCertificate -Serial 7

        Returns the registered certificate with serial 7,
        if it exists.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (

        [Parameter()]
        [ValidateSet(
            'All',
            'NotYetValid',
            'Active',
            'Expired'
        )]
        [string]$Status = 'All',

        [Parameter()]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$UserName,

        [Parameter()]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$Principal,

        [Parameter()]
        [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')]
        [string]$Group,

        [Parameter()]
        [ValidateRange(1, [long]::MaxValue)]
        [long]$Serial,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        )
    )

    #region Registry loading

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    # Reuse the validated registry reader rather than
    # implementing a second JSON parsing mechanism.
    $registry = Import-ABCertificateRegistry @runtimeParams

    # Capture UTC time once so all records in this
    # invocation are evaluated against the same instant.
    $currentUtc = [datetime]::UtcNow

    $culture = [System.Globalization.CultureInfo]::InvariantCulture

    $dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"

    $dateStyles = (
        [System.Globalization.DateTimeStyles]::AssumeUniversal -bor
        [System.Globalization.DateTimeStyles]::AdjustToUniversal
    )

    #endregion

    #region Certificate filtering and status calculation

    foreach ($record in $registry.Certificates) {

        if (
            $PSBoundParameters.ContainsKey('UserName') -and
            $record.UserName -cne $UserName
        ) {
            continue
        }

        if (
            $PSBoundParameters.ContainsKey('Principal') -and
            $record.Principal -cne $Principal
        ) {
            continue
        }

        if (
            $PSBoundParameters.ContainsKey('Group') -and
            $record.Group -cne $Group
        ) {
            continue
        }

        if (
            $PSBoundParameters.ContainsKey('Serial') -and
            $record.Serial -ne $Serial
        ) {
            continue
        }

        $validFromUtc = [datetime]::ParseExact(
            $record.ValidFromUtc,
            $dateFormat,
            $culture,
            $dateStyles
        )

        $validToUtc = [datetime]::ParseExact(
            $record.ValidToUtc,
            $dateFormat,
            $culture,
            $dateStyles
        )

        $issuedAtUtc = [datetime]::ParseExact(
            $record.IssuedAtUtc,
            $dateFormat,
            $culture,
            $dateStyles
        )

        # The validity interval includes its start time
        # but excludes its end time.
        if ($currentUtc -lt $validFromUtc) {

            $certificateStatus = 'NotYetValid'

        } elseif ($currentUtc -ge $validToUtc) {

            $certificateStatus = 'Expired'

        } else {

            $certificateStatus = 'Active'
        }

        if (
            $Status -ne 'All' -and
            $certificateStatus -ne $Status
        ) {
            continue
        }

        # Return an absolute path for administrator usability
        # while preserving the relative path in the registry.
        $certificatePath = Join-Path `
            -Path $paths.RootPath `
            -ChildPath $record.CertificatePath

        [pscustomobject]@{
            Serial               = [long]$record.Serial
            UserName             = $record.UserName
            PublicKeyFingerprint = $record.PublicKeyFingerprint
            Principal            = $record.Principal
            Group                = $record.Group
            ValidFromUtc         = $validFromUtc
            ValidToUtc           = $validToUtc
            IssuedAtUtc          = $issuedAtUtc
            Status               = $certificateStatus
            CertificatePath      = $certificatePath
        }
    }

    #endregion
}