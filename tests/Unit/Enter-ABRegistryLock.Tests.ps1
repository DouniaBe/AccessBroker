
BeforeAll {

    $projectRoot = Split-Path -Parent (
        Split-Path -Parent $PSScriptRoot
    )

    $manifestPath = Join-Path `
        -Path $projectRoot `
        -ChildPath 'src/AccessBroker/AccessBroker.psd1'

    $importParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @importParams

    $testState = @{}

    function Initialize-TestLockState {
        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [string]$RootPath
        )

        $testState.RuntimePath = Join-Path `
            -Path $RootPath `
            -ChildPath ('runtime-' + [guid]::NewGuid().ToString())

        $runtimeParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        $testState.Paths = & $module {
            param($Request)

            Initialize-ABRuntime @Request
        } $runtimeParams
    }

    function Get-TestLockPath {
        [CmdletBinding()]
        param ()

        return $testState.Paths.RegistryLockPath
    }

    function Get-TestRuntimePath {
        [CmdletBinding()]
        param ()

        return $testState.RuntimePath
    }

    function Get-TestRegistryDirectory {
        [CmdletBinding()]
        param ()

        return $testState.Paths.RegistryPath
    }

    function Get-TestRegistryFilePath {
        [CmdletBinding()]
        param ()

        return $testState.Paths.RegistryFilePath
    }

    function Invoke-TestLock {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter()]
            [int]$TimeoutSeconds = 1,

            [Parameter()]
            [switch]$Simulate
        )

        $request = @{
            RuntimePath    = Get-TestRuntimePath
            TimeoutSeconds = $TimeoutSeconds
            Confirm        = $false
            WhatIf         = $Simulate.IsPresent
            ErrorAction    = 'Stop'
        }

        if (
            $PSCmdlet.ShouldProcess(
                $request.RuntimePath,
                'Test registry lock acquisition'
            )
        ) {
            & $module {
                param($Request)

                Enter-ABRegistryLock @Request
            } $request
        }
    }

    function New-TestLockFile {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter()]
            [int]$Mode = 384
        )

        $lockPath = Get-TestLockPath

        if (
            $PSCmdlet.ShouldProcess(
                $lockPath,
                'Create registry lock fixture'
            )
        ) {

            $options = [System.IO.FileStreamOptions]::new()

            $options.Mode = [System.IO.FileMode]::CreateNew
            $options.Access = [System.IO.FileAccess]::ReadWrite
            $options.Share = [System.IO.FileShare]::None
            $options.UnixCreateMode = [System.IO.UnixFileMode]$Mode

            $stream = [System.IO.FileStream]::new(
                $lockPath,
                $options
            )

            try {
                # Set the exact fixture mode independently of umask.
                [System.IO.File]::SetUnixFileMode(
                    $lockPath,
                    [System.IO.UnixFileMode]$Mode
                )
            } finally {
                $stream.Dispose()
            }
        }
    }

    function Test-LockFunctionExport {
        [CmdletBinding()]
        param ()

        return $module.ExportedFunctions.ContainsKey(
            'Enter-ABRegistryLock'
        )
    }

    function Invoke-TestChildLock {
        [CmdletBinding()]
        param ()

        # Use a separate PowerShell process to verify exclusivity.
        $childCode = @'
try {
    $stream = [System.IO.File]::Open(
        $env:AB_PESTER_LOCK_PATH,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )

    try {
        Write-Output 'Lock acquired'
    } finally {
        $stream.Dispose()
    }

    exit 0

} catch [System.IO.IOException] {

    Write-Output 'Lock unavailable'
    exit 10

} catch {

    Write-Output $_.Exception.Message
    exit 20
}
'@

        $previousPath = $env:AB_PESTER_LOCK_PATH

        try {

            $env:AB_PESTER_LOCK_PATH = Get-TestLockPath

            $PSNativeCommandUseErrorActionPreference = $false

            $output = @(
                & pwsh -NoProfile -NonInteractive `
                    -Command $childCode 2>&1
            )

            $exitCode = $LASTEXITCODE

            return [pscustomobject]@{
                ExitCode = $exitCode
                Output   = $output -join "`n"
            }

        } finally {

            $env:AB_PESTER_LOCK_PATH = $previousPath
        }
    }
}

Describe 'Enter-ABRegistryLock' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestLockState -RootPath $TestDrive
    }

    #region Lock acquisition

    Context 'Lock acquisition' {

        It 'Creates the registry lock file' {

            $lockPath = Get-TestLockPath

            Test-Path -LiteralPath $lockPath |
                Should -BeFalse

            $lock = Invoke-TestLock

            try {

                Test-Path -LiteralPath $lockPath -PathType Leaf |
                    Should -BeTrue

            } finally {

                $lock.Dispose()
            }
        }

        It 'Returns an open FileStream' {

            $lock = Invoke-TestLock

            try {

                ($lock -is [System.IO.FileStream]) |
                    Should -BeTrue

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }

        It 'Returns a readable and writable stream' {

            $lock = Invoke-TestLock

            try {

                $lock.CanRead | Should -BeTrue
                $lock.CanWrite | Should -BeTrue

            } finally {

                $lock.Dispose()
            }
        }

        It 'Creates the lock file with 0600 permissions' {

            $lock = Invoke-TestLock

            try {

                $mode = [int](
                    [System.IO.File]::GetUnixFileMode(
                        (Get-TestLockPath)
                    )
                )

                $mode | Should -Be 384

            } finally {

                $lock.Dispose()
            }
        }

        It 'Does not create a certificate registry' {

            $lock = Invoke-TestLock

            try {

                Test-Path -LiteralPath (Get-TestRegistryFilePath) |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }
    }

    #endregion

    #region Lock release

    Context 'Lock release and reuse' {

        It 'Preserves the lock file after release' {

            $lock = Invoke-TestLock

            $lock.Dispose()

            Test-Path -LiteralPath (Get-TestLockPath) -PathType Leaf |
                Should -BeTrue
        }

        It 'Allows another acquisition after release' {

            $firstLock = Invoke-TestLock

            $firstLock.Dispose()

            $secondLock = Invoke-TestLock

            try {

                $secondLock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $secondLock.Dispose()
            }
        }

        It 'Does not truncate an existing lock file' {

            New-TestLockFile -Confirm:$false

            $lockPath = Get-TestLockPath

            [System.IO.File]::WriteAllText(
                $lockPath,
                'persistent-lock-fixture'
            )

            $lock = Invoke-TestLock

            try {

                $lock.Length |
                    Should -Be 23

            } finally {

                $lock.Dispose()
            }

            [System.IO.File]::ReadAllText($lockPath) |
                Should -BeExactly 'persistent-lock-fixture'
        }
    }

    #endregion

    #region Exclusive access

    Context 'Exclusive access and timeout' {

        It 'Rejects another process while the lock is held' {

            $lock = Invoke-TestLock

            try {

                $result = Invoke-TestChildLock

                $result.ExitCode | Should -Be 10

                $result.Output |
                    Should -Match 'Lock unavailable'

            } finally {

                $lock.Dispose()
            }
        }

        It 'Allows another process after the lock is released' {

            $lock = Invoke-TestLock

            $lock.Dispose()

            $result = Invoke-TestChildLock

            $result.ExitCode | Should -Be 0

            $result.Output |
                Should -Match 'Lock acquired'
        }

        It 'Throws a timeout when the lock remains unavailable' {

            $lock = Invoke-TestLock

            try {

                $stopwatch = (
                    [System.Diagnostics.Stopwatch]::StartNew()
                )

                {
                    $unexpectedLock = Invoke-TestLock `
                        -TimeoutSeconds 1

                    if ($null -ne $unexpectedLock) {
                        $unexpectedLock.Dispose()
                    }

                } | Should -Throw `
                    '*Unable to acquire the registry lock within the configured timeout*'

                $stopwatch.Stop()

                $stopwatch.Elapsed.TotalMilliseconds |
                    Should -BeGreaterOrEqual 900

                $stopwatch.Elapsed.TotalSeconds |
                    Should -BeLessThan 5

            } finally {

                $lock.Dispose()
            }
        }
    }

    #endregion

    #region Directory security

    Context 'Registry directory security' {

        It 'Rejects unsafe runtime directory permissions' {

            $runtimePath = Get-TestRuntimePath

            [System.IO.File]::SetUnixFileMode(
                $runtimePath,
                [System.IO.UnixFileMode]493
            )

            try {

                { Invoke-TestLock } |
                    Should -Throw '*directories must have 0700 permissions*'

                Test-Path -LiteralPath (Get-TestLockPath) |
                    Should -BeFalse

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $runtimePath,
                    [System.IO.UnixFileMode]448
                )
            }
        }

        It 'Rejects unsafe registry directory permissions' {

            $registryPath = Get-TestRegistryDirectory

            [System.IO.File]::SetUnixFileMode(
                $registryPath,
                [System.IO.UnixFileMode]493
            )

            try {

                { Invoke-TestLock } |
                    Should -Throw '*directories must have 0700 permissions*'

                Test-Path -LiteralPath (Get-TestLockPath) |
                    Should -BeFalse

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $registryPath,
                    [System.IO.UnixFileMode]448
                )
            }
        }

        It 'Does not recreate a missing registry directory' {

            $registryPath = Get-TestRegistryDirectory

            [System.IO.Directory]::Delete($registryPath)

            { Invoke-TestLock } |
                Should -Throw '*required registry directory does not exist*'

            Test-Path -LiteralPath $registryPath |
                Should -BeFalse
        }

        It 'Rejects a symbolic link at the registry directory' {

            $registryPath = Get-TestRegistryDirectory

            $targetPath = $registryPath + '-target'

            [System.IO.Directory]::Move(
                $registryPath,
                $targetPath
            )

            try {

                $null = [System.IO.Directory]::CreateSymbolicLink(
                    $registryPath,
                    $targetPath
                )

                { Invoke-TestLock } |
                    Should -Throw '*directories must not be symbolic links*'

            } finally {

                $link = [System.IO.DirectoryInfo]::new(
                    $registryPath
                )

                if ($null -ne $link.LinkTarget) {

                    [System.IO.Directory]::Delete(
                        $registryPath
                    )
                }

                [System.IO.Directory]::Move(
                    $targetPath,
                    $registryPath
                )
            }
        }
    }

    #endregion

    #region Lock file security

    Context 'Lock file security' {

        It 'Rejects unsafe lock file permissions' {

            New-TestLockFile -Mode 420 -Confirm:$false

            { Invoke-TestLock } |
                Should -Throw '*registry lock must have 0600 permissions*'
        }

        It 'Does not modify unsafe lock file permissions' {

            New-TestLockFile -Mode 420 -Confirm:$false

            { Invoke-TestLock } |
                Should -Throw

            $actualMode = [int](
                [System.IO.File]::GetUnixFileMode(
                    (Get-TestLockPath)
                )
            )

            $actualMode | Should -Be 420
        }

        It 'Rejects a directory at the lock file path' {

            $null = [System.IO.Directory]::CreateDirectory(
                (Get-TestLockPath)
            )

            { Invoke-TestLock } |
                Should -Throw '*registry lock must be a regular file*'
        }

        It 'Rejects a symbolic link to an existing lock file' {

            $lockPath = Get-TestLockPath

            $targetPath = $lockPath + '-target'

            [System.IO.File]::WriteAllText(
                $targetPath,
                'lock-target'
            )

            [System.IO.File]::SetUnixFileMode(
                $targetPath,
                [System.IO.UnixFileMode]384
            )

            try {

                $null = [System.IO.File]::CreateSymbolicLink(
                    $lockPath,
                    $targetPath
                )

                { Invoke-TestLock } |
                    Should -Throw '*registry lock must not be a symbolic link*'

                [System.IO.File]::ReadAllText($targetPath) |
                    Should -BeExactly 'lock-target'

            } finally {

                [System.IO.File]::Delete($lockPath)

                [System.IO.File]::Delete($targetPath)
            }
        }

        It 'Rejects a dangling symbolic link' {

            $lockPath = Get-TestLockPath

            $targetPath = $lockPath + '-missing'

            try {

                $null = [System.IO.File]::CreateSymbolicLink(
                    $lockPath,
                    $targetPath
                )

                { Invoke-TestLock } |
                    Should -Throw '*registry lock must not be a symbolic link*'

                Test-Path -LiteralPath $targetPath |
                    Should -BeFalse

            } finally {

                [System.IO.File]::Delete($lockPath)
            }
        }
    }

    #endregion

    #region Parameter validation

    Context 'Parameter validation' {

        It 'Rejects a timeout of zero seconds' {

            { Invoke-TestLock -TimeoutSeconds 0 } |
                Should -Throw

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }

        It 'Rejects a negative timeout' {

            { Invoke-TestLock -TimeoutSeconds -1 } |
                Should -Throw

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }

        It 'Rejects a timeout above the supported maximum' {

            { Invoke-TestLock -TimeoutSeconds 301 } |
                Should -Throw

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }

        It 'Accepts the maximum supported timeout' {

            $lock = Invoke-TestLock -TimeoutSeconds 300

            try {

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }
    }

    #endregion

    #region WhatIf and module interface

    Context 'WhatIf and module interface' {

        It 'Does not create a lock file in WhatIf mode' {

            $result = Invoke-TestLock -Simulate

            $result | Should -BeNullOrEmpty

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }

        It 'Does not modify an existing lock file in WhatIf mode' {

            New-TestLockFile -Confirm:$false

            $lockPath = Get-TestLockPath

            [System.IO.File]::WriteAllText(
                $lockPath,
                'existing-lock'
            )

            $hashParams = @{
                LiteralPath = $lockPath
                Algorithm   = 'SHA256'
                ErrorAction = 'Stop'
            }

            $hashBefore = (Get-FileHash @hashParams).Hash

            $result = Invoke-TestLock -Simulate

            $result | Should -BeNullOrEmpty

            $hashAfter = (Get-FileHash @hashParams).Hash

            $hashAfter | Should -BeExactly $hashBefore
        }

        It 'Does not export the private registry lock function' {

            Test-LockFunctionExport |
                Should -BeFalse
        }
    }

    #endregion
}
