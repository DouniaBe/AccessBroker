function Copy-ABSigningPublicKey {

    <#
    .SYNOPSIS
        Copies a public key into a protected signing workspace.

    .DESCRIPTION
        Creates a bounded snapshot of a public key inside an
        existing private workspace.

        The caller owns the workspace and is responsible for
        its cleanup after the signing operation.

    .PARAMETER PublicKeyPath
        Path to the original public key.

    .PARAMETER WorkspacePath
        Path to an existing workspace with 0700 permissions.

    .OUTPUTS
        System.String
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PublicKeyPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$WorkspacePath

    )

    #region Validate filesystem objects

    if (-not ($IsLinux -or $IsMacOS)) {

        throw 'Secure signing workspaces require Linux or macOS.'
    }

    $sourceParams = @{
        LiteralPath = $PublicKeyPath
        Force       = $true
        ErrorAction = 'Stop'
    }

    $sourceFile = Get-Item @sourceParams

    if (
        $sourceFile -isnot [System.IO.FileInfo] -or
        $null -ne $sourceFile.LinkTarget -or
        (
            $sourceFile.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        )
    ) {
        throw 'The signing public key must be a regular file.'
    }

    if (
        $sourceFile.Length -eq 0 -or
        $sourceFile.Length -gt 65536
    ) {
        throw 'The signing public key has an invalid file size.'
    }

    $workspaceParams = @{
        LiteralPath = $WorkspacePath
        Force       = $true
        ErrorAction = 'Stop'
    }

    $workspace = Get-Item @workspaceParams

    if (
        $workspace -isnot [System.IO.DirectoryInfo] -or
        $null -ne $workspace.LinkTarget -or
        (
            $workspace.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint
        )
    ) {
        throw 'The signing workspace must be a regular directory.'
    }

    $directoryMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::UserExecute
    )

    if (
        [System.IO.File]::GetUnixFileMode(
            $workspace.FullName
        ) -ne $directoryMode
    ) {
        throw 'The signing workspace must have 0700 permissions.'
    }

    $destinationPath = Join-Path `
        -Path $workspace.FullName `
        -ChildPath 'request.pub'

    #endregion

    #region Confirm operation

    if (
        -not $PSCmdlet.ShouldProcess(
            $destinationPath,
            'Create protected public key snapshot'
        )
    ) {
        return
    }

    #endregion

    #region Read a bounded snapshot

    $sourceStream = $null

    $buffer = [byte[]]::new(65537)

    $bytesRead = 0

    try {

        $sourceStream = [System.IO.File]::Open(
            $sourceFile.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )

        while ($bytesRead -lt $buffer.Length) {

            $readCount = $sourceStream.Read(
                $buffer,
                $bytesRead,
                $buffer.Length - $bytesRead
            )

            if ($readCount -eq 0) {
                break
            }

            $bytesRead += $readCount
        }

    } finally {

        if ($null -ne $sourceStream) {
            $sourceStream.Dispose()
        }
    }

    if ($bytesRead -eq 0 -or $bytesRead -gt 65536) {

        throw 'The signing public key has an invalid snapshot size.'
    }

    #endregion

    #region Create the protected copy

    $fileMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    $streamOptions = [System.IO.FileStreamOptions]::new()

    $streamOptions.Mode = [System.IO.FileMode]::CreateNew
    $streamOptions.Access = [System.IO.FileAccess]::Write
    $streamOptions.Share = [System.IO.FileShare]::None
    $streamOptions.UnixCreateMode = $fileMode

    $destinationStream = $null

    $destinationCreated = $false

    try {

        try {

            $destinationStream = [System.IO.FileStream]::new(
                $destinationPath,
                $streamOptions
            )

            $destinationCreated = $true

            if (
                [System.IO.File]::GetUnixFileMode(
                    $destinationPath
                ) -ne $fileMode
            ) {
                throw 'The public key snapshot must have 0600 permissions.'
            }

            $destinationStream.Write(
                $buffer,
                0,
                $bytesRead
            )

            $destinationStream.Flush($true)

        } finally {

            if ($null -ne $destinationStream) {
                $destinationStream.Dispose()
            }
        }

        # Validate the exact snapshot that will be signed.
        $fingerprintParams = @{
            PublicKeyPath = $destinationPath
            ErrorAction   = 'Stop'
        }

        $null = Get-ABPublicKeyFingerprint @fingerprintParams

    } catch {

        if ($destinationCreated) {

            try {

                [System.IO.File]::Delete($destinationPath)

            } catch {

                Write-Warning `
                    -Message 'The public key snapshot could not be removed.' `
                    -WarningAction Continue
            }
        }

        throw
    }

    return $destinationPath

    #endregion
}