function Import-ABPolicy {
    <#
    .SYNOPSIS
        Imports and validates an AccessBroker policy.

    .DESCRIPTION
        Loads a PowerShell data file and validates its schema,
        authorized users, public key fingerprints, permissions
        and server group mappings.

        Invalid policies are rejected before they can be used
        for certificate issuance or server configuration.

    .PARAMETER PolicyPath
        Path to the AccessBroker PSD1 policy file.

    .OUTPUTS
        System.Collections.Hashtable

    .EXAMPLE
        Import-ABPolicy -PolicyPath './config/Policy.example.psd1'
    #>

    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath
    )

    #region Import policy

    if ([System.IO.Path]::GetExtension($PolicyPath) -ine '.psd1') {
        throw 'The policy file must have a .psd1 extension.'
    }

    $itemParams = @{
        LiteralPath = $PolicyPath
        ErrorAction = 'Stop'
    }

    $policyFile = Get-Item @itemParams

    if ($policyFile -isnot [System.IO.FileInfo]) {
        throw 'The policy path must refer to a filesystem file.'
    }

    $importParams = @{
        LiteralPath = $policyFile.FullName
        ErrorAction = 'Stop'
    }

    # Import configuration as data instead of executing a script.
    $policy = Import-PowerShellDataFile @importParams

    #endregion

    #region Validate policy structure

    if ($policy -isnot [hashtable]) {
        throw 'The policy must contain a hashtable.'
    }

    if (
        $policy.SchemaVersion -isnot [int] -or
        $policy.SchemaVersion -ne 1
    ) {
        throw 'Unsupported or missing policy schema version.'
    }

    if (
        $policy.Users -isnot [hashtable] -or
        $policy.Users.Count -eq 0
    ) {
        throw 'The policy must contain at least one authorized user.'
    }

    if (
        $policy.ServerGroups -isnot [hashtable] -or
        $policy.ServerGroups.Count -eq 0
    ) {
        throw 'The policy must contain at least one server group.'
    }

    # Restrict identifiers to a predictable, safe character set.
    $identifierPattern = '\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\z'
    $accountPattern = '\A[a-z_][a-z0-9_-]*\$?\z'

    # OpenSSH SHA256 fingerprints use unpadded Base64.
    $fingerprintPattern = '\ASHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\z'

    #endregion

    #region Validate server groups

    # Reject cross-group principal reuse: a certificate containing that
    # principal could otherwise be accepted by unrelated server groups.
    $principalOwners = [System.Collections.Generic.Dictionary[string,string]]::new(
        [System.StringComparer]::Ordinal
    )

    $groupPrincipals = @{}

    foreach ($groupName in $policy.ServerGroups.Keys) {
        if (
            $groupName -isnot [string] -or
            $groupName -cnotmatch $identifierPattern
        ) {
            throw 'The policy contains an invalid server group name.'
        }

        $group = $policy.ServerGroups[$groupName]

        if ($group -isnot [hashtable]) {
            throw "Server group '$groupName' must be a hashtable."
        }

        if (
            $group.Accounts -isnot [hashtable] -or
            $group.Accounts.Count -eq 0
        ) {
            throw "Server group '$groupName' must contain account mappings."
        }

        $allowedPrincipals = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::Ordinal
        )

        foreach ($accountName in $group.Accounts.Keys) {
            if (
                $accountName -isnot [string] -or
                $accountName -cnotmatch $accountPattern
            ) {
                throw "Server group '$groupName' contains an invalid account name."
            }

            $principals = $group.Accounts[$accountName]

            if (
                $principals -isnot [array] -or
                $principals.Count -eq 0
            ) {
                throw "Account '$accountName' must contain allowed principals."
            }

            foreach ($principal in $principals) {
                if (
                    $principal -isnot [string] -or
                    $principal -cnotmatch $identifierPattern
                ) {
                    throw "Account '$accountName' contains an invalid principal."
                }

                if ($principalOwners.ContainsKey($principal)) {
                    if ($principalOwners[$principal] -cne $groupName) {
                        throw "Principal '$principal' is shared by multiple server groups."
                    }
                }
                else {
                    $principalOwners.Add($principal, $groupName)
                }

                [void]$allowedPrincipals.Add($principal)
            }
        }

        $groupPrincipals[$groupName] = $allowedPrincipals
    }

    #endregion

    #region Validate authorized users

    foreach ($userName in $policy.Users.Keys) {
        if (
            $userName -isnot [string] -or
            $userName -cnotmatch $identifierPattern
        ) {
            throw 'The policy contains an invalid user name.'
        }

        $user = $policy.Users[$userName]

        if ($user -isnot [hashtable]) {
            throw "User '$userName' must be a hashtable."
        }

        if (
            $user.PublicKeyFingerprints -isnot [array] -or
            $user.PublicKeyFingerprints.Count -eq 0
        ) {
            throw "User '$userName' must contain public key fingerprints."
        }

        foreach ($fingerprint in $user.PublicKeyFingerprints) {
            if (
                $fingerprint -isnot [string] -or
                $fingerprint -cnotmatch $fingerprintPattern
            ) {
                throw "User '$userName' contains an invalid SHA256 fingerprint."
            }
        }

        if (
            $user.Permissions -isnot [array] -or
            $user.Permissions.Count -eq 0
        ) {
            throw "User '$userName' must contain permissions."
        }

        # Track exact group/principal combinations to avoid ambiguous limits.
        # Distinct principal casing represents distinct SSH principals.
        $permissionKeys = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::Ordinal
        )

        foreach ($permission in $user.Permissions) {
            if ($permission -isnot [hashtable]) {
                throw "User '$userName' contains an invalid permission."
            }

            if (
                $permission.Group -isnot [string] -or
                $permission.Group -cnotmatch $identifierPattern
            ) {
                throw "User '$userName' contains an invalid permission group."
            }

            if (
                $permission.Principal -isnot [string] -or
                $permission.Principal -cnotmatch $identifierPattern
            ) {
                throw "User '$userName' contains an invalid permission principal."
            }

            if (
                $permission.MaxValidityMinutes -isnot [int] -or
                $permission.MaxValidityMinutes -le 0
            ) {
                throw "User '$userName' must have a positive integer validity limit."
            }

            # Require the exact group name used by request authorization.
            # Hashtable lookup alone would accept different letter casing.
            if ($policy.ServerGroups.Keys -cnotcontains $permission.Group) {
                throw "User '$userName' references an unknown server group."
            }

            $allowedPrincipals = $groupPrincipals[$permission.Group]

            if (-not $allowedPrincipals.Contains($permission.Principal)) {
                throw "User '$userName' references a principal not allowed in the server group."
            }

            $permissionKey = '{0}:{1}' -f (
                $permission.Group,
                $permission.Principal
            )

            if (-not $permissionKeys.Add($permissionKey)) {
                throw "User '$userName' contains duplicate permission combinations."
            }
        }
    }

    #endregion

    return $policy
}