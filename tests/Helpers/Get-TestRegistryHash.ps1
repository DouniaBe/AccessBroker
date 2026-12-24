function Get-TestRegistryHash {

    <#
    .SYNOPSIS
        Calculates a SHA256 hash for a registry test file.

    .DESCRIPTION
        Allows unit tests to verify whether a registry file
        was modified during an operation.

        The caller supplies the path explicitly to avoid
        dependencies on shared test state.

    .PARAMETER Path
        Path to the registry test file.

    .OUTPUTS
        System.String
    #>

    [CmdletBinding()]
    [OutputType([string])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    $hashParams = @{
        LiteralPath = $Path
        Algorithm   = 'SHA256'
        ErrorAction = 'Stop'
    }

    return (Get-FileHash @hashParams).Hash
}