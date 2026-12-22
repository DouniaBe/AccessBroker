
function Import-ABCertificateRegistry {
    <#
    .SYNOPSIS
        Imports and validates the certificate registry.

    .DESCRIPTION
        Reads an existing AccessBroker JSON certificate registry
        without modifying its contents.

        Validates the registry directories, file and permissions
        before delegating JSON validation to ConvertFrom-ABRegistryJson.

        Missing or invalid registry state is rejected to prevent
        accidental serial number reuse or loss of certificate history.

    .PARAMETER RuntimePath
        The AccessBroker runtime directory.

    .OUTPUTS
        System.Collections.IDictionary

    .EXAMPLE
        Import-ABCertificateRegistry

        Imports the registry from the default runtime directory.

    .EXAMPLE
        Import-ABCertificateRegistry -RuntimePath './runtime'

        Imports the registry from a custom runtime directory.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        )
    )

    #region Resolve and validate registry directories

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams
    $registryPath = $paths.RegistryFilePath

    # Reject insecure directories before accessing registry data.
    Assert-ABRegistryDirectorySecurity @runtimeParams

    #endregion

    #region Validate registry file

    # Reject symbolic links, including dangling links.
    $registryInfo = [System.IO.FileInfo]::new(
        $registryPath
    )

    if ($null -ne $registryInfo.LinkTarget) {
        throw 'The certificate registry must not be a symbolic link.'
    }

    if (-not (Test-Path -LiteralPath $registryPath)) {
        throw 'The certificate registry does not exist.'
    }

    $itemParams = @{
        LiteralPath = $registryPath
        ErrorAction = 'Stop'
    }

    $registryFile = Get-Item @itemParams

    if ($registryFile -isnot [System.IO.FileInfo]) {
        throw 'The certificate registry must be a regular file.'
    }

    if (
        $registryFile.Attributes -band
        [System.IO.FileAttributes]::ReparsePoint
    ) {
        throw 'The certificate registry must not be a symbolic link.'
    }

    if ($registryFile.Length -eq 0) {
        throw 'The certificate registry is empty.'
    }

    # Registry metadata must only be accessible to its owner.
    $expectedMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    $actualMode = [System.IO.File]::GetUnixFileMode(
        $registryPath
    )

    if ($actualMode -ne $expectedMode) {
        throw 'The certificate registry must have 0600 permissions.'
    }

    #endregion

    #region Read registry content

    $contentParams = @{
        LiteralPath = $registryPath
        Raw         = $true
        ErrorAction = 'Stop'
    }

    $jsonContent = Get-Content @contentParams

    if ([string]::IsNullOrWhiteSpace($jsonContent)) {
        throw 'The certificate registry is empty.'
    }

    #endregion

    #region Validate registry content

    # Reuse the same schema validation during import and saving.
    $validationParams = @{
        JsonContent = $jsonContent
        ErrorAction = 'Stop'
    }

    $registry = ConvertFrom-ABRegistryJson @validationParams

    #endregion

    return $registry
}
