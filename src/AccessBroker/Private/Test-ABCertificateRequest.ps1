function Test-ABCertificateRequest {
    <#
    .SYNOPSIS
        Validates an SSH certificate request against an access policy.

    .DESCRIPTION
        Imports a validated AccessBroker policy and verifies the
        requested user, public key, server group, principal and
        certificate validity period.

        Unauthorized requests generate a terminating error.
        Successful requests return structured authorization data.

        This function does not issue or sign certificates.

    .PARAMETER PolicyPath
        Path to the AccessBroker policy file.

    .PARAMETER UserName
        Name of the authorized requester.

    .PARAMETER PublicKeyPath
        Path to the requester's SSH public key.

    .PARAMETER Group
        Requested server group.

    .PARAMETER Principal
        Requested SSH certificate principal.

    .PARAMETER ValidityMinutes
        Requested certificate validity in minutes.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Test-ABCertificateRequest -PolicyPath './Policy.psd1' `
            -UserName 'alice' -PublicKeyPath './alice.pub' `
            -Group 'group-a' -Principal 'team-a' `
            -ValidityMinutes 30
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$UserName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Group,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Principal,

        [Parameter(Mandatory)]
        [object]$ValidityMinutes
    )

    #region Validate request input

    $identifierPattern = '\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z'

    if ($UserName -cnotmatch $identifierPattern) {
        throw 'The requested user name is invalid.'
    }

    if ($Group -cnotmatch $identifierPattern) {
        throw 'The requested server group is invalid.'
    }

    if ($Principal -cnotmatch $identifierPattern) {
        throw 'The requested principal is invalid.'
    }

    # Validate before conversion to avoid rounding fractional values.
    if (
        $ValidityMinutes -isnot [int] -or
        $ValidityMinutes -le 0
    ) {
        throw 'Requested validity must be a positive integer.'
    }

    #endregion

    #region Load and validate policy

    $policyParams = @{
        PolicyPath = $PolicyPath
    }

    $policy = Import-ABPolicy @policyParams

    #endregion

    #region Authorize requester

    # Require an exact identity match rather than relying on
    # PowerShell's default case-insensitive hashtable lookup.
    if ($policy.Users.Keys -cnotcontains $UserName) {
        throw 'The requested user is not authorized.'
    }

    $user = $policy.Users[$UserName]

    #endregion

    #region Authorize group and principal

    # Match the group exactly, consistently with policy import.
    if ($policy.ServerGroups.Keys -cnotcontains $Group) {
        throw 'The requested server group does not exist.'
    }

    $matchingPermissions = @(
        foreach ($permission in $user.Permissions) {
            if (
                $permission.Group -ceq $Group -and
                $permission.Principal -ceq $Principal
            ) {
                $permission
            }
        }
    )

    # Require a single explicit permission for the combination.
    if ($matchingPermissions.Count -ne 1) {
        throw 'The requested group and principal combination is not authorized.'
    }

    $permission = $matchingPermissions[0]

    # Reject excessive validity rather than silently shortening the request.
    if ($ValidityMinutes -gt $permission.MaxValidityMinutes) {
        throw 'Requested validity exceeds the authorized maximum.'
    }

    # Confirm that the principal maps to at least one account.
    $authorizedAccounts = @(
        foreach ($accountName in $policy.ServerGroups[$Group].Accounts.Keys) {
            $accountPrincipals = $policy.ServerGroups[$Group].Accounts[$accountName]

            if ($accountPrincipals -ccontains $Principal) {
                $accountName
            }
        }
    )

    if ($authorizedAccounts.Count -eq 0) {
        throw 'The requested principal has no authorized account mapping.'
    }

    #endregion

    #region Authorize public key

    $fingerprintParams = @{
        PublicKeyPath = $PublicKeyPath
    }

    # Calculate the fingerprint from the supplied key rather
    # than accepting an unverified fingerprint from the caller.
    $fingerprint = Get-ABPublicKeyFingerprint @fingerprintParams

    # Base64 fingerprints are case-sensitive; ignoring casing could
    # incorrectly match a different public key.
    if ($user.PublicKeyFingerprints -cnotcontains $fingerprint) {
        throw 'The supplied public key is not authorized for this user.'
    }

    #endregion

    #region Return authorization result

    [pscustomobject]@{
        IsAuthorized         = $true
        UserName             = $UserName
        PublicKeyFingerprint = $fingerprint
        Group                = $Group
        Principal            = $Principal
        ValidityMinutes      = $ValidityMinutes
        MaxValidityMinutes   = $permission.MaxValidityMinutes
        AuthorizedAccounts   = @($authorizedAccounts | Sort-Object)
    }

    #endregion
}