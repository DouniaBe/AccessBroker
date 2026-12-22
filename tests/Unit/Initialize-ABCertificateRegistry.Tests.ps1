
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

    function Initialize-TestRegistryState {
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

            $null = Initialize-ABRuntime @Request

            Get-ABRuntimePaths @Request
        } $runtimeParams
    }

    function Get-TestRuntimePath {
        [CmdletBinding()]
        param ()

        return $testState.RuntimePath
    }

    function Get-TestRegistryPath {
        [CmdletBinding()]
        param ()

        return $testState.Paths.RegistryFilePath
    }

    function Get-TestRegistryDirectory {
        [CmdletBinding()]
        param ()

        return $testState.Paths.RegistryPath
    }

    function Get-TestLockPath {
        [CmdletBinding()]
        param ()

        return $testState.Paths.RegistryLockPath
    }

    function Invoke-TestRegistryInitialization {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter()]
            [AllowNull()]
            [object]$InitialSerial = 1,

            [Parameter()]
            [int]$TimeoutSeconds = 1,

            [Parameter()]
            [switch]$Simulate
        )

        $request = @{
            RuntimePath    = Get-TestRuntimePath
            InitialSerial  = $InitialSerial
            TimeoutSeconds = $TimeoutSeconds
            Confirm        = $false
            WhatIf         = $Simulate.IsPresent
            ErrorAction    = 'Stop'
        }

        if (
            $PSCmdlet.ShouldProcess(
                $request.RuntimePath,
                'Test registry initialization'
            )
        ) {
            & $module {
                param($Request)

                Initialize-ABCertificateRegistry @Request
            } $request
        }
    }

    function Invoke-TestRegistryImport {
        [CmdletBinding()]
        param ()

        $request = @{
            RuntimePath = Get-TestRuntimePath
            ErrorAction = 'Stop'
        }

        & $module {
            param($Request)

            Import-ABCertificateRegistry @Request
        } $request
    }

    function Invoke-TestRegistryLock {
        [CmdletBinding(SupportsShouldProcess)]
        param ()

        $request = @{
            RuntimePath    = Get-TestRuntimePath
            TimeoutSeconds = 1
            Confirm        = $false
            ErrorAction    = 'Stop'
        }

        if (
            $PSCmdlet.ShouldProcess(
                $request.RuntimePath,
                'Acquire test registry lock'
            )
        ) {
            & $module {
                param($Request)

                Enter-ABRegistryLock @Request
            } $request
        }
    }

    function Get-TestRegistryHash {
        [CmdletBinding()]
        param ()

        $hashParams = @{
            LiteralPath = Get-TestRegistryPath
            Algorithm   = 'SHA256'
            ErrorAction = 'Stop'
        }

        return (Get-FileHash @hashParams).Hash
    }

    function Write-TestRegistryFixture {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter(Mandatory)]
            [string]$Content
        )

        $path = Get-TestRegistryPath

        if (
            $PSCmdlet.ShouldProcess(
                $path,
                'Write registry test fixture'
            )
        ) {

            $options = [System.IO.FileStreamOptions]::new()

            $options.Mode = [System.IO.FileMode]::CreateNew
            $options.Access = [System.IO.FileAccess]::Write
            $options.Share = [System.IO.FileShare]::None
            $options.UnixCreateMode = [System.IO.UnixFileMode]384

            $encoding = [System.Text.UTF8Encoding]::new($false)

            $bytes = $encoding.GetBytes($Content)

            $stream = [System.IO.FileStream]::new(
                $path,
                $options
            )

            try {

                $stream.Write(
                    $bytes,
                    0,
                    $bytes.Length
                )

                $stream.Flush($true)

            } finally {

                $stream.Dispose()
            }

            [System.IO.File]::SetUnixFileMode(
                $path,
                [System.IO.UnixFileMode]384
            )
        }
    }

    function Test-RegistryInitializationExport {
        [CmdletBinding()]
        param ()

        return $module.ExportedFunctions.ContainsKey(
            'Initialize-ABCertificateRegistry'
        )
    }
}

Describe 'Initialize-ABCertificateRegistry' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestRegistryState -RootPath $TestDrive
    }

    #region Successful initialization

    Context 'Successful initialization' {

        It 'Creates an empty certificate registry' {

            Invoke-TestRegistryInitialization -InitialSerial 1

            $registry = Invoke-TestRegistryImport

            $registry.Certificates.Count |
                Should -Be 0

            ($registry.Certificates -is [object[]]) |
                Should -BeTrue
        }

        It 'Creates the expected registry schema' {

            Invoke-TestRegistryInitialization -InitialSerial 1

            $registry = Invoke-TestRegistryImport

            $registry.SchemaVersion |
                Should -Be 1

            $registry.Count |
                Should -Be 3
        }

        It 'Starts a new registry at serial one' {

            Invoke-TestRegistryInitialization -InitialSerial 1

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 1

            ($registry.NextSerial -is [long]) |
                Should -BeTrue
        }

        It 'Accepts an explicitly supplied serial floor' {

            Invoke-TestRegistryInitialization -InitialSerial 6

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 6

            $registry.Certificates.Count |
                Should -Be 0
        }

        It 'Preserves serial precision above the safe double range' {

            $serial = [long]9007199254740993

            Invoke-TestRegistryInitialization -InitialSerial $serial

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be $serial

            ($registry.NextSerial -is [long]) |
                Should -BeTrue
        }

        It 'Accepts the highest supported initial serial' {

            $serial = [long]::MaxValue - 1

            Invoke-TestRegistryInitialization -InitialSerial $serial

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be $serial
        }

        It 'Creates the registry with 0600 permissions' {

            Invoke-TestRegistryInitialization -InitialSerial 1

            $mode = [int](
                [System.IO.File]::GetUnixFileMode(
                    (Get-TestRegistryPath)
                )
            )

            $mode | Should -Be 384
        }

        It 'Produces no unexpected output or temporary files' {

            $result = @(
                Invoke-TestRegistryInitialization -InitialSerial 1
            )

            $result.Count |
                Should -Be 0

            $temporaryParams = @{
                LiteralPath = Get-TestRegistryDirectory
                Filter      = '.certificates-*.tmp'
                Force       = $true
                ErrorAction = 'Stop'
            }

            $temporaryFiles = @(
                Get-ChildItem @temporaryParams
            )

            $temporaryFiles.Count |
                Should -Be 0
        }
    }

    #endregion

    #region Initial serial validation

    Context 'Initial serial validation' {

        It 'Rejects invalid initial serial: <Name>' -ForEach @(
            @{
                Name = 'zero'
                Value = 0
            }
            @{
                Name = 'negative integer'
                Value = -1
            }
            @{
                Name = 'Int64 maximum'
                Value = [long]::MaxValue
            }
            @{
                Name = 'fractional double'
                Value = 1.7
            }
            @{
                Name = 'fractional decimal'
                Value = [decimal]2.5
            }
            @{
                Name = 'integral double'
                Value = [double]6
            }
            @{
                Name = 'numeric string'
                Value = '6'
            }
            @{
                Name = 'boolean'
                Value = $true
            }
            @{
                Name = 'null'
                Value = $null
            }
            @{
                Name = 'array'
                Value = @(1, 2)
            }
        ) {

            {
                Invoke-TestRegistryInitialization `
                    -InitialSerial $Value

            } | Should -Throw

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }
    }

    #endregion

    #region Existing registry protection

    Context 'Existing registry protection' {

        It 'Rejects initialization of an existing registry' {

            Invoke-TestRegistryInitialization -InitialSerial 6

            {
                Invoke-TestRegistryInitialization -InitialSerial 1

            } | Should -Throw '*registry already exists*'

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 6
        }

        It 'Preserves the hash of an existing registry' {

            Invoke-TestRegistryInitialization -InitialSerial 6

            $hashBefore = Get-TestRegistryHash

            {
                Invoke-TestRegistryInitialization -InitialSerial 10

            } | Should -Throw '*registry already exists*'

            Get-TestRegistryHash |
                Should -BeExactly $hashBefore
        }

        It 'Does not replace a malformed existing registry' {

            Write-TestRegistryFixture `
                -Content '{invalid-json' `
                -Confirm:$false

            $hashBefore = Get-TestRegistryHash

            {
                Invoke-TestRegistryInitialization -InitialSerial 1

            } | Should -Throw

            Get-TestRegistryHash |
                Should -BeExactly $hashBefore
        }

        It 'Does not replace a symbolic link at the registry path' {

            $registryPath = Get-TestRegistryPath

            $targetPath = $registryPath + '-target'

            [System.IO.File]::WriteAllText(
                $targetPath,
                'existing-target'
            )

            [System.IO.File]::SetUnixFileMode(
                $targetPath,
                [System.IO.UnixFileMode]384
            )

            try {

                $null = [System.IO.File]::CreateSymbolicLink(
                    $registryPath,
                    $targetPath
                )

                {
                    Invoke-TestRegistryInitialization -InitialSerial 1

                } | Should -Throw

                $fileInfo = [System.IO.FileInfo]::new(
                    $registryPath
                )

                $fileInfo.LinkTarget |
                    Should -Not -BeNullOrEmpty

                [System.IO.File]::ReadAllText($targetPath) |
                    Should -BeExactly 'existing-target'

            } finally {

                [System.IO.File]::Delete($registryPath)

                [System.IO.File]::Delete($targetPath)
            }
        }
    }

    #endregion

    #region Lock management

    Context 'Lock management and failure handling' {

        It 'Preserves the lock file after initialization' {

            Invoke-TestRegistryInitialization -InitialSerial 1

            Test-Path -LiteralPath (Get-TestLockPath) -PathType Leaf |
                Should -BeTrue
        }

        It 'Releases the lock after successful initialization' {

            Invoke-TestRegistryInitialization -InitialSerial 1

            $lock = Invoke-TestRegistryLock

            try {

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }

        It 'Releases the lock after registry creation fails' {

            Mock -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry storage failure.'
                }

            {
                Invoke-TestRegistryInitialization -InitialSerial 1

            } | Should -Throw '*Simulated registry storage failure*'

            Should -Invoke `
                -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse

            $lock = Invoke-TestRegistryLock

            try {

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }

        It 'Does not create a registry when the lock times out' {

            $lock = Invoke-TestRegistryLock

            try {

                {
                    Invoke-TestRegistryInitialization `
                        -InitialSerial 1 `
                        -TimeoutSeconds 1

                } | Should -Throw '*Unable to acquire the registry lock*'

                Test-Path -LiteralPath (Get-TestRegistryPath) |
                    Should -BeFalse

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

                {
                    Invoke-TestRegistryInitialization -InitialSerial 1

                } | Should -Throw '*directories must have 0700 permissions*'

                Test-Path -LiteralPath (Get-TestRegistryPath) |
                    Should -BeFalse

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

                {
                    Invoke-TestRegistryInitialization -InitialSerial 1

                } | Should -Throw '*directories must have 0700 permissions*'

                Test-Path -LiteralPath (Get-TestRegistryPath) |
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

            {
                Invoke-TestRegistryInitialization -InitialSerial 1

            } | Should -Throw '*required registry directory does not exist*'

            Test-Path -LiteralPath $registryPath |
                Should -BeFalse
        }
    }

    #endregion

    #region WhatIf and module interface

    Context 'WhatIf and module interface' {

        It 'Does not create registry or lock files in WhatIf mode' {

            $result = Invoke-TestRegistryInitialization `
                -InitialSerial 1 `
                -Simulate

            $result | Should -BeNullOrEmpty

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }

        It 'Does not modify an existing registry in WhatIf mode' {

            Invoke-TestRegistryInitialization -InitialSerial 6

            $hashBefore = Get-TestRegistryHash

            Invoke-TestRegistryInitialization `
                -InitialSerial 1 `
                -Simulate

            Get-TestRegistryHash |
                Should -BeExactly $hashBefore
        }

        It 'Does not export the private initialization function' {

            Test-RegistryInitializationExport |
                Should -BeFalse
        }
    }

    #endregion
}
