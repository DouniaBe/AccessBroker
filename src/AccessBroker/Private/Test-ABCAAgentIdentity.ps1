function Test-ABCAAgentIdentity {

    <#
    .SYNOPSIS
        Checks whether the SSH agent contains the CA identity.

    .DESCRIPTION
        Compares the SHA256 fingerprint of the CA public key
        with the identities currently available in the SSH agent.

        An unavailable agent or missing CA identity returns false.

    .PARAMETER PublicKeyPath
        Path to the CA public key.

    .OUTPUTS
        System.Boolean
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath

    )

    #region Determine the expected CA identity

    $fingerprintParams = @{
        PublicKeyPath = $PublicKeyPath
        ErrorAction   = 'Stop'
    }

    $expectedFingerprint = Get-ABPublicKeyFingerprint @fingerprintParams

    #endregion

    #region Check agent availability

    if ([string]::IsNullOrWhiteSpace($env:SSH_AUTH_SOCK)) {

        Write-Verbose 'No SSH agent socket is available.'

        return $false
    }

    $commandParams = @{
        Name        = 'ssh-add'
        CommandType = 'Application'
        ErrorAction = 'SilentlyContinue'
    }

    $sshAdd = Get-Command @commandParams |
        Select-Object -First 1

    if ($null -eq $sshAdd) {

        Write-Verbose 'The ssh-add executable is unavailable.'

        return $false
    }

    #endregion

    #region Inspect loaded identities

    $sshArguments = @(
        '-l'
        '-E'
        'sha256'
    )

    $PSNativeCommandUseErrorActionPreference = $false

    $agentOutput = & $sshAdd.Source @sshArguments 2>&1

    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {

        Write-Verbose "SSH agent identity lookup failed (exit code $exitCode)."

        return $false
    }

    $fingerprintPattern = '\A[0-9]+[ \t]+(SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048])(?:[ \t]|\z)'

    foreach ($line in $agentOutput) {

        $identityMatch = [regex]::Match(
            [string]$line,
            $fingerprintPattern
        )

        if (
            $identityMatch.Success -and
            $identityMatch.Groups[1].Value -ceq $expectedFingerprint
        ) {
            return $true
        }
    }

    return $false

    #endregion
}