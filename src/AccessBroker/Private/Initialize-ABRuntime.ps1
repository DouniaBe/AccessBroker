function Initialize-ABRuntime {
    <#
    .SYNOPSIS
        Initializes the AccessBroker runtime directories.

    .DESCRIPTION
        Creates missing runtime directories while preserving existing
        files and directories.

        Reuses Get-ABRuntimePaths to maintain a consistent storage
        structure and rejects conflicting files and symbolic links,
        including links with missing targets.

        On Unix systems, runtime directories must have permissions
        restricted to the owner (0700).

        The parent directory must already exist and must be trusted
        by the caller.

        This function does not validate ownership, extended ACLs or
        symbolic links in ancestor directories. Concurrent changes
        to the file system are not supported.

        Windows ACL hardening is not implemented.

    .PARAMETER RuntimePath
        The root directory for AccessBroker runtime data.
        Defaults to the .accessbroker directory in the user's home.

    .EXAMPLE
        Initialize-ABRuntime

        Initializes the default runtime directories.

    .EXAMPLE
        Initialize-ABRuntime -RuntimePath './runtime'

        Initializes a custom runtime environment.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>

    [CmdletBinding()]
    param (
        [Parameter()]
        [ValidateScript(
            { -not [string]::IsNullOrWhiteSpace($_) },
            ErrorMessage = 'RuntimePath must not be null, empty or whitespace.'
        )]
        [string]$RuntimePath = (Join-Path -Path $HOME -ChildPath '.accessbroker')
    )

    #region Runtime path preparation

    # Reuse the central runtime storage definition.
    $paths = Get-ABRuntimePaths -RuntimePath $RuntimePath

    $parentPath = [System.IO.Path]::GetDirectoryName(
        $paths.RootPath
    )

    # Avoid creating unexpected ancestor directories.
    if ([string]::IsNullOrWhiteSpace($parentPath) -or
        -not [System.IO.Directory]::Exists($parentPath)) {
        throw "Runtime parent directory must already exist: $parentPath"
    }

    $directories = @(
        $paths.RootPath
        $paths.CAPath
        $paths.CertificatesPath
        $paths.RegistryPath
        $paths.LogsPath
        $paths.ConfigPath
        $paths.SSHPath
    )

    $isUnix = $IsLinux -or $IsMacOS

    if ($isUnix) {
        # Restrict runtime directory access to the owner.
        $requiredMode = [System.IO.UnixFileMode]::UserRead -bor
            [System.IO.UnixFileMode]::UserWrite -bor
            [System.IO.UnixFileMode]::UserExecute
    }

    #endregion

    #region Runtime directory validation

    # Validate existing paths before creating any directories.
    foreach ($directory in $directories) {
        # LinkTarget also detects links whose targets do not exist.
        $directoryInfo = [System.IO.DirectoryInfo]::new(
            $directory
        )

        if ($null -ne $directoryInfo.LinkTarget) {
            throw "Runtime directory must not be a symbolic link: $directory"
        }

        try {
            $item = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
        }
        catch [System.Management.Automation.ItemNotFoundException] {
            continue
        }

        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Runtime directory must not be a symbolic link: $directory"
        }

        if (-not $item.PSIsContainer) {
            throw "Runtime directory conflicts with an existing file: $directory"
        }

        # Reject insecure permissions instead of changing them silently.
        if ($isUnix) {
            $currentMode = [System.IO.File]::GetUnixFileMode(
                $directory
            )

            if ($currentMode -ne $requiredMode) {
                throw "Runtime directory must have permissions 0700: $directory"
            }
        }
    }

    #endregion

    #region Runtime directory creation

    # Create only missing directories to preserve existing runtime data.
    foreach ($directory in $directories) {
        if (-not [System.IO.Directory]::Exists($directory)) {
            if ($isUnix) {
                $null = [System.IO.Directory]::CreateDirectory(
                    $directory,
                    $requiredMode
                )
            }
            else {
                $null = [System.IO.Directory]::CreateDirectory(
                    $directory
                )
            }
        }

        # Verify the resulting directory permissions.
        if ($isUnix) {
            $currentMode = [System.IO.File]::GetUnixFileMode(
                $directory
            )

            if ($currentMode -ne $requiredMode) {
                throw "Runtime directory must have permissions 0700: $directory"
            }
        }
    }

    #endregion

    # Return the paths for use by subsequent AccessBroker operations.
    return $paths
}