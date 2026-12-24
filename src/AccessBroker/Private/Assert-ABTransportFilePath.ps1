function Assert-ABTransportFilePath {
    <#
    .SYNOPSIS
        Validates paths for a temporary deployment file transfer.

    .DESCRIPTION
        Checks the local path syntax and restricts the remote
        filename to an approved staging name.

        Does not open files or access the network. The real
        transport separately checks file existence, type,
        content and sensitive key material.

    .PARAMETER LocalPath
        Absolute local deployment file path.

    .PARAMETER RemotePath
        Temporary remote deployment filename.
    #>

    [CmdletBinding()]
    param (
        [Parameter()]
        [AllowEmptyString()]
        [string]$LocalPath,

        [Parameter()]
        [AllowEmptyString()]
        [string]$RemotePath
    )

    if (
        [string]::IsNullOrWhiteSpace($LocalPath) -or
        [string]::IsNullOrWhiteSpace($RemotePath)
    ) {
        throw 'CopyFile requires both LocalPath and RemotePath.'
    }

    # Only permit unique temporary deployment filenames.
    # Absolute paths, directory traversal, shell characters
    # and arbitrary remote destinations are not accepted.

    $remotePathPattern = (
        '\Aaccessbroker-stage-[a-f0-9]{32}\.' +
        '(?:pub|conf|principals|txt)\z'
    )

    if ($RemotePath -cnotmatch $remotePathPattern) {
        throw 'RemotePath must be a valid temporary deployment filename.'
    }

    if (
        -not [System.IO.Path]::IsPathFullyQualified($LocalPath)
    ) {
        throw 'LocalPath must use an absolute file system path.'
    }

    if ($LocalPath -cmatch '\p{Cc}') {
        throw 'LocalPath contains unsupported control characters.'
    }
}