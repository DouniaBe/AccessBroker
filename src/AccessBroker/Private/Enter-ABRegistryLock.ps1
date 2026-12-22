
function Enter-ABRegistryLock {
    <#
    .SYNOPSIS
        Acquires an exclusive certificate registry lock.

    .DESCRIPTION
        Opens a persistent lock file with exclusive file sharing.

        Concurrent AccessBroker processes must acquire the same
        lock before modifying the certificate registry.

        The caller owns the returned stream and must dispose of it
        in a finally block.

        The lock file must not be deleted after releasing the lock.

    .PARAMETER RuntimePath
        The AccessBroker runtime directory.

    .PARAMETER TimeoutSeconds
        Maximum time to wait for an unavailable lock.

    .OUTPUTS
        System.IO.FileStream

    .EXAMPLE
        $lock = Enter-ABRegistryLock -TimeoutSeconds 10

        try {
            # Perform the registry transaction.
        } finally {
            $lock.Dispose()
        }
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.IO.FileStream])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds = 10
    )

    #region Resolve and validate runtime

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    Assert-ABRegistryDirectorySecurity @runtimeParams

    $lockPath = $paths.RegistryLockPath

    $expectedMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    #endregion

    #region Confirm operation

    if (
        -not $PSCmdlet.ShouldProcess(
            $lockPath,
            'Acquire exclusive registry lock'
        )
    ) {
        return
    }

    #endregion

    #region Configure exclusive file access

    $options = [System.IO.FileStreamOptions]::new()

    # Preserve the lock file between registry transactions.
    $options.Mode = [System.IO.FileMode]::OpenOrCreate

    $options.Access = [System.IO.FileAccess]::ReadWrite
    $options.Share = [System.IO.FileShare]::None
    $options.UnixCreateMode = $expectedMode

    # Use elapsed time rather than the system clock.
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    #endregion

    #region Acquire lock

    while ($true) {

        Assert-ABRegistryDirectorySecurity @runtimeParams

        $lockInfo = [System.IO.FileInfo]::new(
            $lockPath
        )

        # Reject symbolic links, including dangling links.
        if ($null -ne $lockInfo.LinkTarget) {
            throw 'The registry lock must not be a symbolic link.'
        }

        if ([System.IO.Directory]::Exists($lockPath)) {
            throw 'The registry lock must be a regular file.'
        }

        if ($lockInfo.Exists) {

            if (
                $lockInfo.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
            ) {
                throw 'The registry lock must not be a symbolic link.'
            }

            $actualMode = [System.IO.File]::GetUnixFileMode(
                $lockPath
            )

            if ($actualMode -ne $expectedMode) {
                throw 'The registry lock must have 0600 permissions.'
            }
        }

        $stream = $null

        try {

            $stream = [System.IO.FileStream]::new(
                $lockPath,
                $options
            )

        } catch [System.IO.IOException] {

            # Another process may currently own the lock.
            if (
                $stopwatch.Elapsed.TotalSeconds -ge
                $TimeoutSeconds
            ) {
                throw [System.TimeoutException]::new(
                    'Unable to acquire the registry lock within the configured timeout.',
                    $_.Exception
                )
            }

            $remainingMilliseconds = (
                ($TimeoutSeconds * 1000) -
                $stopwatch.Elapsed.TotalMilliseconds
            )

            $delayMilliseconds = [int](
                [Math]::Max(
                    0,
                    [Math]::Min(
                        100,
                        $remainingMilliseconds
                    )
                )
            )

            Start-Sleep -Milliseconds $delayMilliseconds

            continue
        }

        # Validate the acquired lock before transferring ownership.
        try {

            $actualMode = [System.IO.File]::GetUnixFileMode(
                $lockPath
            )

            if ($actualMode -ne $expectedMode) {
                throw 'The registry lock must have 0600 permissions.'
            }

            $lockInfo = [System.IO.FileInfo]::new(
                $lockPath
            )

            if ($null -ne $lockInfo.LinkTarget) {
                throw 'The registry lock must not be a symbolic link.'
            }

            return $stream

        } catch {

            $stream.Dispose()

            throw
        }
    }

    #endregion
}
