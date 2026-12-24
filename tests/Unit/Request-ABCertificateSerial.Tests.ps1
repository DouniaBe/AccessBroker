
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

    function Initialize-TestSerialState {
        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [string]$RootPath
        )

        $testState.RuntimePath = Join-Path `
            -Path $RootPath `
            -ChildPath ('runtime-' + [guid]::NewGuid().ToString())

        $request = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        $testState.Paths = & $module {
            param($Request)

            $null = Initialize-ABRuntime @Request

            Get-ABRuntimePaths @Request
        } $request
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

    function Initialize-TestRegistry {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter()]
            [long]$InitialSerial = 1
        )

        $request = @{
            RuntimePath   = Get-TestRuntimePath
            InitialSerial = $InitialSerial
            Confirm       = $false
            ErrorAction   = 'Stop'
        }

        if (
            $PSCmdlet.ShouldProcess(
                $request.RuntimePath,
                'Initialize test certificate registry'
            )
        ) {
            & $module {
                param($Request)

                Initialize-ABCertificateRegistry @Request
            } $request
        }
    }

    function Invoke-TestSerialRequest {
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
                'Request test certificate serial'
            )
        ) {
            & $module {
                param($Request)

                Request-ABCertificateSerial @Request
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

    function Invoke-TestRegistrySave {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter(Mandatory)]
            [System.Collections.IDictionary]$Registry,

            [Parameter()]
            [switch]$Create
        )

        $request = @{
            Registry    = $Registry
            RuntimePath = Get-TestRuntimePath
            Create      = $Create.IsPresent
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        if (
            $PSCmdlet.ShouldProcess(
                $request.RuntimePath,
                'Save test registry fixture'
            )
        ) {
            & $module {
                param($Request)

                Save-ABCertificateRegistry @Request
            } $request
        }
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

    . (Join-Path $PSScriptRoot '../Helpers/Get-TestRegistryHash.ps1')

    function Get-TestCertificateRecord {
        [CmdletBinding()]
        [OutputType([System.Collections.Specialized.OrderedDictionary])]
        param (
            [Parameter()]
            [long]$Serial = 1
        )

        return [ordered]@{
            Serial               = $Serial
            UserName             = 'alice'
            PublicKeyFingerprint = (
                'SHA256:' + ('A' * 43)
            )
            Principal            = 'team-a'
            Group                = 'group-a'
            ValidFromUtc         = '2026-12-22T10:00:00Z'
            ValidToUtc           = '2026-12-22T11:00:00Z'
            IssuedAtUtc          = '2026-12-22T10:00:00Z'
            CertificatePath      = "certificates/alice-$Serial-cert.pub"
        }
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

    function Test-SerialRequestExport {
        [CmdletBinding()]
        param ()

        return $module.ExportedFunctions.ContainsKey(
            'Request-ABCertificateSerial'
        )
    }
}

Describe 'Request-ABCertificateSerial' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestSerialState -RootPath $TestDrive
    }

    #region Successful reservation

    Context 'Successful serial reservation' {

        It 'Returns the first available serial number' {

            Initialize-TestRegistry -InitialSerial 1

            $serial = Invoke-TestSerialRequest

            $serial | Should -Be 1
        }

        It 'Returns an Int64 serial number' {

            Initialize-TestRegistry -InitialSerial 1

            $serial = Invoke-TestSerialRequest

            ($serial -is [long]) |
                Should -BeTrue
        }

        It 'Persists the incremented NextSerial' {

            Initialize-TestRegistry -InitialSerial 1

            $null = Invoke-TestSerialRequest

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 2
        }

        It 'Respects the explicitly configured serial floor' {

            Initialize-TestRegistry -InitialSerial 6

            $serial = Invoke-TestSerialRequest

            $serial | Should -Be 6

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 7
        }

        It 'Returns unique sequential serial numbers' {

            Initialize-TestRegistry -InitialSerial 6

            $serials = @(
                foreach ($iteration in 1..10) {

                    Invoke-TestSerialRequest
                }
            )

            $serials.Count |
                Should -Be 10

            @(
                $serials | Sort-Object -Unique
            ).Count | Should -Be 10

            ($serials -join ',') |
                Should -BeExactly '6,7,8,9,10,11,12,13,14,15'

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 16
        }

        It 'Does not reuse a reserved but unused serial' {

            Initialize-TestRegistry -InitialSerial 6

            # Simulate a later signing failure by not registering
            # a certificate for the first reserved serial.
            $firstSerial = Invoke-TestSerialRequest

            $secondSerial = Invoke-TestSerialRequest

            $firstSerial | Should -Be 6
            $secondSerial | Should -Be 7

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 8

            $registry.Certificates.Count |
                Should -Be 0
        }

        It 'Preserves secure storage without temporary files' {

            Initialize-TestRegistry -InitialSerial 1

            $result = @(Invoke-TestSerialRequest)

            $result.Count |
                Should -Be 1

            $mode = [int](
                [System.IO.File]::GetUnixFileMode(
                    (Get-TestRegistryPath)
                )
            )

            $mode | Should -Be 384

            $temporaryParams = @{
                LiteralPath = Get-TestRegistryDirectory
                Filter      = '.certificates-*.tmp'
                Force       = $true
                ErrorAction = 'Stop'
            }

            @(
                Get-ChildItem @temporaryParams
            ).Count | Should -Be 0
        }
    }

    #endregion

    #region Existing certificate records

    Context 'Existing certificate record preservation' {

        It 'Preserves existing certificate records' {

            $record = Get-TestCertificateRecord -Serial 1

            $registry = [ordered]@{
                SchemaVersion = 1
                NextSerial    = [long]6
                Certificates  = @($record)
            }

            Invoke-TestRegistrySave `
                -Registry $registry `
                -Create `
                -Confirm:$false

            $serial = Invoke-TestSerialRequest

            $serial | Should -Be 6

            $updatedRegistry = Invoke-TestRegistryImport

            $updatedRegistry.NextSerial |
                Should -Be 7

            $updatedRegistry.Certificates.Count |
                Should -Be 1

            foreach ($propertyName in $record.Keys) {

                $updatedRegistry.Certificates[0][$propertyName] |
                    Should -BeExactly $record[$propertyName]
            }
        }

        It 'Does not create certificate records during reservation' {

            Initialize-TestRegistry -InitialSerial 1

            $null = Invoke-TestSerialRequest

            $registry = Invoke-TestRegistryImport

            $registry.Certificates.Count |
                Should -Be 0
        }
    }

    #endregion

    #region Int64 boundaries

    Context 'Int64 serial boundaries' {

        It 'Preserves precision above the safe double range' {

            $initialSerial = [long]9007199254740993

            Initialize-TestRegistry `
                -InitialSerial $initialSerial

            $serial = Invoke-TestSerialRequest

            $serial | Should -Be $initialSerial

            ($serial -is [long]) |
                Should -BeTrue

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be ([long]9007199254740994)
        }

        It 'Reserves the highest supported certificate serial' {

            $initialSerial = [long]::MaxValue - 1

            Initialize-TestRegistry `
                -InitialSerial $initialSerial

            $serial = Invoke-TestSerialRequest

            $serial | Should -Be $initialSerial

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be ([long]::MaxValue)
        }

        It 'Rejects serial exhaustion without changing the registry' {

            $initialSerial = [long]::MaxValue - 1

            Initialize-TestRegistry `
                -InitialSerial $initialSerial

            $null = Invoke-TestSerialRequest

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            {
                Invoke-TestSerialRequest

            } | Should -Throw '*certificate serial number range is exhausted*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }
    }

    #endregion

    #region Invalid registry handling

    Context 'Invalid registry handling' {

        It 'Rejects a missing certificate registry' {

            { Invoke-TestSerialRequest } |
                Should -Throw '*registry does not exist*'

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse
        }

        It 'Rejects malformed JSON without changing the registry' {

            Write-TestRegistryFixture `
                -Content '{invalid-json' `
                -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            { Invoke-TestSerialRequest } |
                Should -Throw '*invalid JSON*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }

        It 'Rejects an invalid NextSerial value' {

            $content = '{"SchemaVersion":1,"NextSerial":0,"Certificates":[]}'

            Write-TestRegistryFixture `
                -Content $content `
                -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            { Invoke-TestSerialRequest } |
                Should -Throw '*NextSerial must be a positive integer*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }

        It 'Rejects unsafe registry file permissions' {

            Initialize-TestRegistry -InitialSerial 1

            $registryPath = Get-TestRegistryPath

            [System.IO.File]::SetUnixFileMode(
                $registryPath,
                [System.IO.UnixFileMode]420
            )

            try {

                $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

                { Invoke-TestSerialRequest } |
                    Should -Throw '*registry must have 0600 permissions*'

                Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                    Should -BeExactly $hashBefore

                $actualMode = [int](
                    [System.IO.File]::GetUnixFileMode(
                        $registryPath
                    )
                )

                $actualMode | Should -Be 420

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $registryPath,
                    [System.IO.UnixFileMode]384
                )
            }
        }

        It 'Rejects a symbolic link at the registry path' {

            Initialize-TestRegistry -InitialSerial 1

            $registryPath = Get-TestRegistryPath

            $targetPath = $registryPath + '-target'

            [System.IO.File]::Move(
                $registryPath,
                $targetPath
            )

            try {

                $null = [System.IO.File]::CreateSymbolicLink(
                    $registryPath,
                    $targetPath
                )

                $hashParams = @{
                    LiteralPath = $targetPath
                    Algorithm   = 'SHA256'
                    ErrorAction = 'Stop'
                }

                $hashBefore = (
                    Get-FileHash @hashParams
                ).Hash

                { Invoke-TestSerialRequest } |
                    Should -Throw '*registry must not be a symbolic link*'

                (Get-FileHash @hashParams).Hash |
                    Should -BeExactly $hashBefore

            } finally {

                [System.IO.File]::Delete($registryPath)

                [System.IO.File]::Move(
                    $targetPath,
                    $registryPath
                )
            }
        }
    }

    #endregion

    #region Lock and failure handling

    Context 'Lock management and failure handling' {

        It 'Releases the lock after successful reservation' {

            Initialize-TestRegistry -InitialSerial 1

            $null = Invoke-TestSerialRequest

            $lock = Invoke-TestRegistryLock

            try {

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }

        It 'Releases the lock after registry import fails' {

            { Invoke-TestSerialRequest } |
                Should -Throw '*registry does not exist*'

            $lock = Invoke-TestRegistryLock

            try {

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }

        It 'Does not return a serial when registry saving fails' {

            Initialize-TestRegistry -InitialSerial 6

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            Mock -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry storage failure.'
                }

            $output = [System.Collections.Generic.List[object]]::new()

            {
                Invoke-TestSerialRequest |
                    ForEach-Object {
                        $output.Add($_)
                    }

            } | Should -Throw '*Simulated registry storage failure*'

            $output.Count |
                Should -Be 0

            Should -Invoke `
                -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 6
        }

        It 'Releases the lock after registry saving fails' {

            Initialize-TestRegistry -InitialSerial 1

            Mock -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry storage failure.'
                }

            { Invoke-TestSerialRequest } |
                Should -Throw '*Simulated registry storage failure*'

            $lock = Invoke-TestRegistryLock

            try {

                $lock.SafeFileHandle.IsClosed |
                    Should -BeFalse

            } finally {

                $lock.Dispose()
            }
        }

        It 'Does not modify the registry when the lock times out' {

            Initialize-TestRegistry -InitialSerial 6

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $lock = Invoke-TestRegistryLock

            try {

                {
                    Invoke-TestSerialRequest -TimeoutSeconds 1

                } | Should -Throw '*Unable to acquire the registry lock*'

                Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                    Should -BeExactly $hashBefore

                $registry = Invoke-TestRegistryImport

                $registry.NextSerial |
                    Should -Be 6

            } finally {

                $lock.Dispose()
            }
        }
    }

    #endregion

    #region WhatIf

    Context 'WhatIf behavior' {

        It 'Returns no serial in WhatIf mode' {

            Initialize-TestRegistry -InitialSerial 6

            $result = @(Invoke-TestSerialRequest -Simulate)

            $result.Count |
                Should -Be 0
        }

        It 'Preserves the registry in WhatIf mode' {

            Initialize-TestRegistry -InitialSerial 6

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $null = Invoke-TestSerialRequest -Simulate

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial |
                Should -Be 6
        }

        It 'Does not create registry or lock files in WhatIf mode' {

            $result = @(Invoke-TestSerialRequest -Simulate)

            $result.Count |
                Should -Be 0

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse

            Test-Path -LiteralPath (Get-TestLockPath) |
                Should -BeFalse
        }
    }

    #endregion

    #region Module interface

    Context 'Module interface' {

        It 'Does not export the private serial request function' {

            Test-SerialRequestExport |
                Should -BeFalse
        }
    }

    #endregion
}
