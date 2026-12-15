function Test-ABPolicy {
    <#
    .SYNOPSIS
        Validates an AccessBroker access policy.

    .DESCRIPTION
        Checks whether an AccessBroker PSD1 policy can be
        imported and satisfies the supported policy schema.

        Returns a structured validation result containing
        the validation status, errors, warnings and policy
        summary information.

        This command is read-only. It does not modify the
        policy, initialize runtime storage, issue certificates
        or connect to remote servers.

    .PARAMETER PolicyPath
        Path to the AccessBroker PSD1 policy file.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Test-ABPolicy -PolicyPath './config/Policy.example.psd1'

        Validates the example policy and displays the result.

    .EXAMPLE
        $result = Test-ABPolicy -PolicyPath './Policy.psd1'

        if ($result.IsValid) {
            Write-Host 'The policy is valid.'
        }
        else {
            $result.Errors
        }

        Uses the structured result to determine whether
        the policy is valid.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath
    )

    #region Initialize validation result

    # Use a consistent result structure for both successful
    # and unsuccessful validation. This allows callers to
    # process the result without parsing console messages.
    $result = [ordered]@{
        PolicyPath       = $PolicyPath
        IsValid          = $false
        SchemaVersion    = $null
        UserCount        = 0
        ServerGroupCount = 0
        Errors           = @()
        Warnings         = @()
    }

    #endregion

    #region Import and validate policy

    $policyParams = @{
        PolicyPath = $PolicyPath
    }

    try {
        # Reuse the internal validator to maintain a single
        # source of truth for all policy validation rules.
        # Certificate issuance uses the same validation logic.
        $policy = Import-ABPolicy @policyParams

        $result.SchemaVersion = $policy.SchemaVersion
        $result.UserCount = $policy.Users.Count
        $result.ServerGroupCount = $policy.ServerGroups.Count

        # Mark the policy as valid only after all mandatory
        # validation checks have completed successfully.
        $result.IsValid = $true
    }
    catch {
        # Convert validation failures into structured results
        # for administrators. The internal validator continues
        # to throw terminating errors during certificate issuance.
        $result.Errors = @($_.Exception.Message)
    }

    #endregion

    #region Return structured result

    # Return an object instead of formatted text so callers
    # can filter, export and process the validation result.
    return [pscustomobject]$result

    #endregion
}