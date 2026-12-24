
BeforeAll {

    $projectRoot = Split-Path -Parent (
        Split-Path -Parent $PSScriptRoot
    )

    $manifestPath = Join-Path `
        $projectRoot 'src/AccessBroker/AccessBroker.psd1'

    $importParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @importParams

    $testState = @{}

    function Get-TestCertificateRecord {

        [OutputType([System.Collections.Specialized.OrderedDictionary])]
        param (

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
            ValidFromUtc         = '2026-12-22T12:00:00Z'
            ValidToUtc           = '2026-12-22T12:30:00Z'
            IssuedAtUtc          = '2026-12-22T12:00:00Z'
            CertificatePath      = "certificates/alice-$Serial-cert.pub"
        }
    }

    function Get-TestRegistry {

        $request = @{
            RuntimePath = $testState.Runtime
            ErrorAction = 'Stop'
        }

        & $module {
            param($Request)

            Import-ABCertificateRegistry @Request
        } $request
    }

    . (Join-Path $PSScriptRoot '../Helpers/Get-TestRegistryHash.ps1')

    function Get-TestReservedSerial {

        $request = @{
            RuntimePath = $testState.Runtime
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        & $module {
            param($Request)

            Request-ABCertificateSerial @Request
        } $request
    }

    function Invoke-TestRegistration {

        [CmdletBinding(SupportsShouldProcess)]
        param (

            [Parameter(Mandatory)]
            [System.Collections.IDictionary]$Record,

            [switch]$Simulate,

            [int]$TimeoutSeconds = 10

        )

        if (-not $PSCmdlet.ShouldProcess(
            $testState.Runtime,
            'Run certificate registration test'
        )) {

            return
        }

        $request = @{
            CertificateRecord = $Record
            RuntimePath       = $testState.Runtime
            TimeoutSeconds    = $TimeoutSeconds
            Confirm           = $false
            WhatIf            = $Simulate.IsPresent
            ErrorAction       = 'Stop'
        }

        & $module {
            param($Request)

            Register-ABCertificate @Request
        } $request
    }
}

Describe 'Register-ABCertificate' -Skip:$IsWindows {

    BeforeEach {

        $testState.Runtime = Join-Path `
            $TestDrive ([guid]::NewGuid().ToString())

        $runtimeParams = @{
            RuntimePath = $testState.Runtime
            ErrorAction = 'Stop'
        }

        $testState.Paths = & $module {
            param($Request)

            Initialize-ABRuntime @Request
        } $runtimeParams

        $registryParams = @{
            RuntimePath   = $testState.Runtime
            InitialSerial = [long]1
            Confirm       = $false
            ErrorAction   = 'Stop'
        }

        & $module {
            param($Request)

            Initialize-ABCertificateRegistry @Request
        } $registryParams

        $testState.Serial = Get-TestReservedSerial

        $testState.Record = Get-TestCertificateRecord `
            -Serial $testState.Serial
    }

    Context 'Successful registration' {

        It 'registers a certificate with a reserved serial' {

            Invoke-TestRegistration -Record $testState.Record

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 1

            $registry.Certificates[0].Serial |
                Should -Be $testState.Serial
        }

        It 'preserves every certificate metadata field' {

            Invoke-TestRegistration -Record $testState.Record

            $registry = Get-TestRegistry

            $record = $registry.Certificates[0]

            foreach ($field in $testState.Record.Keys) {

                $record[$field] |
                    Should -BeExactly $testState.Record[$field]
            }
        }

        It 'does not advance the serial reservation counter' {

            $before = (Get-TestRegistry).NextSerial

            Invoke-TestRegistration -Record $testState.Record

            (Get-TestRegistry).NextSerial | Should -Be $before
        }

        It 'preserves the registry schema version' {

            Invoke-TestRegistration -Record $testState.Record

            (Get-TestRegistry).SchemaVersion | Should -Be 1
        }

        It 'preserves the Int64 serial type' {

            Invoke-TestRegistration -Record $testState.Record

            $registry = Get-TestRegistry

            $registry.Certificates[0].Serial.GetType().Name |
                Should -Be 'Int64'
        }

        It 'returns no output on successful registration' {

            @(
                Invoke-TestRegistration -Record $testState.Record
            ).Count | Should -Be 0
        }

        It 'preserves 0600 registry permissions' {

            Invoke-TestRegistration -Record $testState.Record

            [int][System.IO.File]::GetUnixFileMode(
                $testState.Paths.RegistryFilePath
            ) | Should -Be 384
        }

        It 'leaves no temporary registry files' {

            Invoke-TestRegistration -Record $testState.Record

            $request = @{
                LiteralPath = $testState.Paths.RegistryPath
                Filter      = '.certificates-*.tmp'
                Force       = $true
                ErrorAction = 'Stop'
            }

            @(Get-ChildItem @request).Count | Should -Be 0
        }
    }

    Context 'Historical records and reservation order' {

        It 'appends a second record without removing the first' {

            Invoke-TestRegistration -Record $testState.Record

            $secondSerial = Get-TestReservedSerial

            $secondRecord = Get-TestCertificateRecord `
                -Serial $secondSerial

            Invoke-TestRegistration -Record $secondRecord

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 2

            $registry.Certificates[0].Serial |
                Should -Be $testState.Serial

            $registry.Certificates[1].Serial |
                Should -Be $secondSerial
        }

        It 'preserves all fields of previously registered records' {

            Invoke-TestRegistration -Record $testState.Record

            $original = (Get-TestRegistry).Certificates[0]

            $secondSerial = Get-TestReservedSerial

            $secondRecord = Get-TestCertificateRecord `
                -Serial $secondSerial

            Invoke-TestRegistration -Record $secondRecord

            $preserved = (Get-TestRegistry).Certificates[0]

            foreach ($field in $original.Keys) {

                $preserved[$field] |
                    Should -BeExactly $original[$field]
            }
        }

        It 'accepts reserved serials registered out of order' {

            $secondSerial = Get-TestReservedSerial

            $secondRecord = Get-TestCertificateRecord `
                -Serial $secondSerial

            Invoke-TestRegistration -Record $secondRecord

            Invoke-TestRegistration -Record $testState.Record

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 2

            $registry.Certificates[0].Serial |
                Should -Be $secondSerial

            $registry.Certificates[1].Serial |
                Should -Be $testState.Serial
        }

        It 'allows gaps caused by unsuccessful signing attempts' {

            # The first reservation remains unused.
            $secondSerial = Get-TestReservedSerial

            $secondRecord = Get-TestCertificateRecord `
                -Serial $secondSerial

            Invoke-TestRegistration -Record $secondRecord

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 1

            $registry.Certificates[0].Serial | Should -Be 2

            $registry.NextSerial | Should -Be 3
        }
    }

    Context 'Invalid serial numbers and duplicate records' {

        It 'rejects a serial equal to NextSerial' {

            $testState.Record.Serial = (Get-TestRegistry).NextSerial

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*has not been reserved*'

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }

        It 'rejects a serial greater than NextSerial' {

            $testState.Record.Serial = [long]100

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*has not been reserved*'
        }

        It 'rejects a zero serial' {

            $testState.Record.Serial = [long]0

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*must be positive*'
        }

        It 'rejects a negative serial' {

            $testState.Record.Serial = [long]-1

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*must be positive*'
        }

        It 'rejects a string serial' {

            $testState.Record.Serial = '1'

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*must be an integer*'
        }

        It 'rejects a fractional serial' {

            $testState.Record.Serial = 1.5

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*must be an integer*'
        }

        It 'rejects a missing serial' {

            $testState.Record.Remove('Serial')

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*must be an integer*'
        }

        It 'rejects an already registered serial' {

            Invoke-TestRegistration -Record $testState.Record

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*already exists*'

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }

        It 'rejects a duplicate certificate path' {

            Invoke-TestRegistration -Record $testState.Record

            $secondSerial = Get-TestReservedSerial

            $secondRecord = Get-TestCertificateRecord `
                -Serial $secondSerial

            $secondRecord.CertificatePath =
                $testState.Record.CertificatePath

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            {
                Invoke-TestRegistration -Record $secondRecord
            } | Should -Throw '*path is already registered*'

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }
    }

    Context 'Metadata validation' {

        It 'rejects a missing required field' {

            $testState.Record.Remove('Principal')

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }

        It 'rejects an unknown metadata field' {

            $testState.Record.Add('UnexpectedField', 'invalid')

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw
        }

        It 'rejects an invalid public key fingerprint' {

            $testState.Record.PublicKeyFingerprint = 'invalid'

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw
        }

        It 'rejects an invalid validity interval' {

            $testState.Record.ValidToUtc =
                $testState.Record.ValidFromUtc

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw
        }

        It 'rejects an invalid UTC timestamp' {

            $testState.Record.IssuedAtUtc = 'invalid'

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw
        }

        It 'rejects a path traversal certificate path' {

            $testState.Record.CertificatePath =
                'certificates/../outside-cert.pub'

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw
        }

        It 'rejects an absolute certificate path' {

            $testState.Record.CertificatePath =
                '/tmp/alice-1-cert.pub'

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw
        }
    }

    Context 'Storage failures and locking' {

        It 'rejects a missing registry without recreating it' {

            [System.IO.File]::Delete(
                $testState.Paths.RegistryFilePath
            )

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw

            Test-Path -LiteralPath `
                $testState.Paths.RegistryFilePath |
                Should -BeFalse
        }

        It 'rejects a malformed registry without overwriting it' {

            [System.IO.File]::WriteAllText(
                $testState.Paths.RegistryFilePath,
                '{invalid json'
            )

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }

        It 'rejects an insecure registry file' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Paths.RegistryFilePath,
                [System.IO.UnixFileMode]420
            )

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*0600 permissions*'
        }

        It 'rejects an insecure registry directory' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Paths.RegistryPath,
                [System.IO.UnixFileMode]493
            )

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*0700 permissions*'
        }

        It 'preserves the registry when saving fails' {

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            Mock -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry storage failure.'
                }

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*Simulated registry storage failure*'

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }

        It 'releases the registry lock after a storage failure' {

            Mock -CommandName Save-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry storage failure.'
                }

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw

            $lockParams = @{
                RuntimePath    = $testState.Runtime
                TimeoutSeconds = 1
                Confirm        = $false
                ErrorAction    = 'Stop'
            }

            $lock = $null

            try {

                $lock = & $module {
                    param($Request)

                    Enter-ABRegistryLock @Request
                } $lockParams

                $lock | Should -Not -BeNullOrEmpty

            }
            finally {

                if ($null -ne $lock) {

                    $lock.Dispose()
                }
            }
        }

        It 'releases the registry lock after successful registration' {

            Invoke-TestRegistration -Record $testState.Record

            $nextSerial = Get-TestReservedSerial

            $nextSerial | Should -Be 2
        }

        It 'releases the registry lock after metadata rejection' {

            $testState.Record.Principal = ''

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw

            $nextSerial = Get-TestReservedSerial

            $nextSerial | Should -Be 2
        }

        It 'rejects registration when the registry lock is unavailable' {

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            Mock -CommandName Enter-ABRegistryLock `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Unable to acquire the registry lock.'
                }

            {
                Invoke-TestRegistration -Record $testState.Record
            } | Should -Throw '*Unable to acquire the registry lock*'

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before
        }
    }

    Context 'WhatIf' {

        It 'does not modify the registry in WhatIf mode' {

            $before = Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath

            Invoke-TestRegistration `
                -Record $testState.Record `
                -Simulate

            Get-TestRegistryHash -Path $testState.Paths.RegistryFilePath | Should -BeExactly $before

            (Get-TestRegistry).Certificates.Count |
                Should -Be 0
        }

        It 'returns no output in WhatIf mode' {

            @(
                Invoke-TestRegistration `
                    -Record $testState.Record `
                    -Simulate
            ).Count | Should -Be 0
        }

        It 'does not acquire the registry lock in WhatIf mode' {

            Mock -CommandName Enter-ABRegistryLock `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'The lock must not be acquired.'
                }

            Invoke-TestRegistration `
                -Record $testState.Record `
                -Simulate

            Should -Invoke `
                -CommandName Enter-ABRegistryLock `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }
}

Describe 'Certificate registration module interface' {

    It 'keeps Register-ABCertificate private' {

        $exportedNames = @(
            Get-Command -Module AccessBroker |
                Select-Object -ExpandProperty Name
        )

        $exportedNames |
            Should -Not -Contain 'Register-ABCertificate'
    }
}
