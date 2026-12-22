function Invoke-ABNativeProcess {

    <#
    .SYNOPSIS
        Executes a native application with a bounded execution time.

    .DESCRIPTION
        Starts a local executable without using an intermediate shell.

        Passes command-line arguments separately and captures
        standard output and standard error asynchronously.

        Enforces an execution timeout and attempts to terminate
        the process tree when the timeout expires.

        Returns a structured result containing the exit code,
        captured output, execution duration and timeout status.

        Standard input is closed to prevent the process from
        waiting for interactive input.

        Process startup failures and unexpected execution errors
        are returned as terminating errors.

    .PARAMETER FilePath
        Absolute file system path to the executable.

    .PARAMETER ArgumentList
        Individual command-line arguments passed to the executable.

    .PARAMETER TimeoutSeconds
        Maximum execution time in seconds, excluding bounded
        process cleanup.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Invoke-ABNativeProcess `
            -FilePath '/usr/bin/ssh' `
            -ArgumentList @('-V') `
            -TimeoutSeconds 10

        Executes the local OpenSSH version command.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$FilePath,

        [Parameter()]
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$ArgumentList = @(),

        [Parameter()]
        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30
    )

    #region Validate executable path

    if (-not [System.IO.Path]::IsPathFullyQualified($FilePath)) {
        throw 'FilePath must contain an absolute executable path.'
    }

    if (-not [System.IO.File]::Exists($FilePath)) {
        throw 'The specified executable file does not exist.'
    }

    #endregion

    #region Configure native process

    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()

    $startInfo.FileName = $FilePath
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true

    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $startInfo.StandardOutputEncoding = (
        [System.Text.UTF8Encoding]::new($false)
    )

    $startInfo.StandardErrorEncoding = (
        [System.Text.UTF8Encoding]::new($false)
    )

    foreach ($argument in $ArgumentList) {

        if (
            $null -eq $argument -or
            $argument.Contains([char]0)
        ) {
            throw 'The argument list contains an invalid argument.'
        }

        $startInfo.ArgumentList.Add($argument)
    }

    $process = [System.Diagnostics.Process]::new()

    $process.StartInfo = $startInfo

    #endregion

    #region Initialize execution state

    $timeoutMilliseconds = $TimeoutSeconds * 1000

    $cleanupTimeoutMilliseconds = 2000

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $started = $false
    $timedOut = $false
    $exitCode = $null

    $standardOutput = ''
    $standardError = ''

    $outputReader = $null
    $errorReader = $null

    #endregion

    try {

        #region Start native process

        $started = $process.Start()

        if (-not $started) {
            throw 'The native process could not be started.'
        }

        $outputReader = $process.StandardOutput
        $errorReader = $process.StandardError

        # Begin reading both streams before waiting for
        # process completion to avoid blocked output streams.

        $outputTask = $outputReader.ReadToEndAsync()
        $errorTask = $errorReader.ReadToEndAsync()

        $readTasks = [System.Threading.Tasks.Task[]]@(
            $outputTask
            $errorTask
        )

        # Close standard input to prevent interactive
        # input from blocking automated execution.

        $process.StandardInput.Close()

        #endregion

        #region Wait for process completion

        $remainingMilliseconds = [int][Math]::Max(
            0,
            $timeoutMilliseconds - $stopwatch.ElapsedMilliseconds
        )

        $processExited = $process.WaitForExit(
            $remainingMilliseconds
        )

        $streamsCompleted = $false

        if ($processExited) {

            # Output collection must use the same execution
            # time budget as the native process.

            $remainingMilliseconds = [int][Math]::Max(
                0,
                $timeoutMilliseconds - $stopwatch.ElapsedMilliseconds
            )

            $streamsCompleted = [System.Threading.Tasks.Task]::WaitAll(
                $readTasks,
                $remainingMilliseconds
            )
        }

        $timedOut = -not (
            $processExited -and
            $streamsCompleted
        )

        #endregion

        #region Handle execution timeout

        if ($timedOut) {

            if (-not $process.HasExited) {

                try {

                    # Terminate the process and its descendants
                    # when the execution time limit is exceeded.

                    $process.Kill($true)
                }
                catch {

                    # The process may exit between the state
                    # check and the attempted termination.

                    if (-not $process.HasExited) {
                        throw
                    }
                }
            }

            $processTerminated = $process.WaitForExit(
                $cleanupTimeoutMilliseconds
            )

            if (-not $processTerminated) {
                throw 'The timed-out native process could not be terminated.'
            }

            # Allow a bounded amount of time for redirected
            # streams to close after process termination.

            $null = [System.Threading.Tasks.Task]::WaitAll(
                $readTasks,
                $cleanupTimeoutMilliseconds
            )
        }
        else {

            $exitCode = $process.ExitCode
        }

        #endregion

        #region Collect process output

        if ($outputTask.IsCompletedSuccessfully) {

            $standardOutput = $outputTask.GetAwaiter().GetResult()
        }

        if ($errorTask.IsCompletedSuccessfully) {

            $standardError = $errorTask.GetAwaiter().GetResult()
        }

        #endregion
    }
    finally {

        #region Release native process resources

        try {

            if (
                $started -and
                -not $process.HasExited
            ) {

                try {
                    $process.Kill($true)
                }
                catch {

                    if (-not $process.HasExited) {
                        throw
                    }
                }

                $processTerminated = $process.WaitForExit(
                    $cleanupTimeoutMilliseconds
                )

                if (-not $processTerminated) {
                    throw 'Native process cleanup did not complete.'
                }
            }
        }
        finally {

            if ($null -ne $outputReader) {
                $outputReader.Dispose()
            }

            if ($null -ne $errorReader) {
                $errorReader.Dispose()
            }

            $process.Dispose()

            $stopwatch.Stop()
        }

        #endregion
    }

    #region Return structured execution result

    $result = [ordered]@{

        Success = (
            -not $timedOut -and
            $exitCode -eq 0
        )

        ExitCode       = $exitCode
        StandardOutput = $standardOutput
        StandardError  = $standardError
        TimedOut       = $timedOut
        DurationMs     = $stopwatch.ElapsedMilliseconds
    }

    return [pscustomobject]$result

    #endregion
}