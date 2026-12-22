
function Assert-ABRegistryDirectorySecurity {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath
    )

    if (-not ($IsLinux -or $IsMacOS)) {
        throw 'Secure registry storage requires Linux or macOS.'
    }

    $pathParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @pathParams

    $requiredMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::UserExecute
    )

    $requiredDirectories = @(
        $paths.RootPath
        $paths.RegistryPath
    )

    foreach ($directoryPath in $requiredDirectories) {

        $directoryInfo = [System.IO.DirectoryInfo]::new(
            $directoryPath
        )

        # Check LinkTarget before Exists to reject dangling links.
        if ($null -ne $directoryInfo.LinkTarget) {
            throw 'Registry directories must not be symbolic links.'
        }

        if (-not $directoryInfo.Exists) {
            throw 'A required registry directory does not exist.'
        }

        if (
            $directoryInfo.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        ) {
            throw 'Registry directories must not be symbolic links.'
        }

        # Reject insecure permissions instead of silently changing them.
        $actualMode = [System.IO.File]::GetUnixFileMode(
            $directoryPath
        )

        if ($actualMode -ne $requiredMode) {
            throw 'Registry directories must have 0700 permissions.'
        }
    }
}
