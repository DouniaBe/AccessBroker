BeforeAll {

    $repositoryRoot = Split-Path (
        Split-Path $PSScriptRoot -Parent
    ) -Parent

    $manifestPath = Join-Path $repositoryRoot `
        'src/AccessBroker/AccessBroker.psd1'

    $importParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $testState = @{
        Module        = Import-Module @importParams
        Paths         = $null
        RuntimePath   = $null
        RuntimeParams = $null
        ListParams    = $null
    }

    # Ensure the module is available before running the tests.
    if ($null -eq $testState.Module) {
        throw 'The AccessBroker test module could not be loaded.'
    }

    function Get-TestCertificateRecord {

        [CmdletBinding()]
        [OutputType(
            [System.Collections.Specialized.OrderedDictionary]
        )]
        param (

            [Parameter(Mandatory)]
            [long]$Serial,

            [Parameter(Mandatory)]
            [string]$UserName,

            [Parameter(Mandatory)]
            [string]$Principal,

            [Parameter(Mandatory)]
            [string]$Group,

            [Parameter(Mandatory)]
            [datetime]$ValidFromUtc,

            [Parameter(Mandatory)]
            [datetime]$ValidToUtc
        )

        $culture = [System.Globalization.CultureInfo]::InvariantCulture

        $format = "yyyy-MM-dd'T'HH:mm:ss'Z'"

        [ordered]@{
            Serial = $Serial

            UserName = $UserName

            PublicKeyFingerprint = (
                'SHA256:' + ('A' * 43)
            )

            Principal = $Principal

            Group = $Group

            ValidFromUtc = $ValidFromUtc.ToString(
                $format,
                $culture
            )

            ValidToUtc = $ValidToUtc.ToString(
                $format,
                $culture
            )

            IssuedAtUtc = $ValidFromUtc.ToString(
                $format,
                $culture
            )

            CertificatePath = (
                "certificates/$UserName-$Serial-cert.pub"
            )
        }
    }

    function Get-TestRegistryHash {

        [CmdletBinding()]
        [OutputType([string])]
        param (

            [Parameter(Mandatory)]
            [string]$Path
        )

        $hashParams = @{
            LiteralPath = $Path
            Algorithm   = 'SHA256'
            ErrorAction = 'Stop'
        }

        (Get-FileHash @hashParams).Hash
    }
}

Describe 'Get-ABCertificate' {

    BeforeEach {

        $testState.RuntimePath = Join-Path $TestDrive (
            'runtime-' + [guid]::NewGuid().ToString('N')
        )

        $testState.RuntimeParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        $testState.Paths = & $testState.Module {

            param($Request)

            Initialize-ABRuntime @Request

        } $testState.RuntimeParams

        $initializationParams = @{
            RuntimePath   = $testState.RuntimePath
            InitialSerial = 1
            Confirm       = $false
            ErrorAction   = 'Stop'
        }

        $null = & $testState.Module {

            param($Request)

            Initialize-ABCertificateRegistry @Request

        } $initializationParams

        # Use wide validity intervals so ordinary status
        # tests do not depend on execution speed.
        $now = [datetime]::UtcNow

        $recordParams = @(
            @{
                Serial       = 1
                UserName     = 'alice'
                Principal    = 'team-a'
                Group        = 'group-a'
                ValidFromUtc = $now.AddHours(-2)
                ValidToUtc   = $now.AddHours(-1)
            }
            @{
                Serial       = 2
                UserName     = 'alice'
                Principal    = 'team-a'
                Group        = 'group-a'
                ValidFromUtc = $now.AddHours(-1)
                ValidToUtc   = $now.AddHours(1)
            }
            @{
                Serial       = 3
                UserName     = 'bob'
                Principal    = 'team-b'
                Group        = 'group-b'
                ValidFromUtc = $now.AddHours(-1)
                ValidToUtc   = $now.AddHours(2)
            }
            @{
                Serial       = 4
                UserName     = 'bob'
                Principal    = 'team-b'
                Group        = 'group-b'
                ValidFromUtc = $now.AddHours(1)
                ValidToUtc   = $now.AddHours(2)
            }
        )

        foreach ($parameters in $recordParams) {

            $reservationParams = @{
                RuntimePath = $testState.RuntimePath
                Confirm     = $false
                ErrorAction = 'Stop'
            }

            $reservedSerial = & $testState.Module {

                param($Request)

                Request-ABCertificateSerial @Request

            } $reservationParams

            if ($reservedSerial -ne $parameters.Serial) {
                throw 'Unexpected test certificate serial.'
            }

            $record = Get-TestCertificateRecord @parameters

            $registrationParams = @{
                CertificateRecord = $record
                RuntimePath       = $testState.RuntimePath
                Confirm           = $false
                ErrorAction       = 'Stop'
            }

            $null = & $testState.Module {

                param($Request)

                Register-ABCertificate @Request

            } $registrationParams
        }

        $testState.ListParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }
    }

    #region Certificate listing

    Context 'Certificate listing' {

        It 'Returns all registered certificates by default' {

            $listParams = $testState.ListParams

            $result = @(Get-ABCertificate @listParams)

            $result.Count | Should -Be 4
        }

        It 'Returns all certificates with the All status filter' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Status All
            )

            $result.Count | Should -Be 4
        }

        It 'Returns every registered serial exactly once' {

            $listParams = $testState.ListParams

            $result = @(Get-ABCertificate @listParams)

            ($result.Serial -join ',') |
                Should -Be '1,2,3,4'
        }

        It 'Returns structured PowerShell objects' {

            $listParams = $testState.ListParams

            $result = @(Get-ABCertificate @listParams)

            foreach ($certificate in $result) {

                $certificate |
                    Should -BeOfType ([pscustomobject])
            }
        }

        It 'Returns the expected output properties' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $expectedProperties = @(
                'Serial'
                'UserName'
                'PublicKeyFingerprint'
                'Principal'
                'Group'
                'ValidFromUtc'
                'ValidToUtc'
                'IssuedAtUtc'
                'Status'
                'CertificatePath'
            )

            $actualProperties = @(
                $result.PSObject.Properties.Name
            )

            ($actualProperties -join ',') |
                Should -BeExactly (
                    $expectedProperties -join ','
                )
        }

        It 'Returns serial numbers as Int64 values' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $result.Serial | Should -BeOfType ([long])
        }

        It 'Preserves requester and authorization metadata' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $result.UserName | Should -BeExactly 'alice'

            $result.Principal | Should -BeExactly 'team-a'

            $result.Group | Should -BeExactly 'group-a'

            $result.PublicKeyFingerprint |
                Should -BeExactly (
                    'SHA256:' + ('A' * 43)
                )
        }

        It 'Returns absolute certificate paths' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $expectedPath = Join-Path `
                $testState.Paths.RootPath `
                'certificates/alice-2-cert.pub'

            $result.CertificatePath |
                Should -BeExactly $expectedPath

            [System.IO.Path]::IsPathRooted(
                $result.CertificatePath
            ) | Should -BeTrue
        }

        It 'Returns DateTime values for all timestamps' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $result.ValidFromUtc |
                Should -BeOfType ([datetime])

            $result.ValidToUtc |
                Should -BeOfType ([datetime])

            $result.IssuedAtUtc |
                Should -BeOfType ([datetime])
        }

        It 'Returns timestamps with UTC DateTime kind' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $result.ValidFromUtc.Kind |
                Should -Be ([System.DateTimeKind]::Utc)

            $result.ValidToUtc.Kind |
                Should -Be ([System.DateTimeKind]::Utc)

            $result.IssuedAtUtc.Kind |
                Should -Be ([System.DateTimeKind]::Utc)
        }
    }

    #endregion

    #region Certificate validity status

    Context 'Certificate validity status' {

        It 'Classifies an expired certificate correctly' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 1

            $result.Status | Should -BeExactly 'Expired'
        }

        It 'Classifies an active certificate correctly' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            $result.Status | Should -BeExactly 'Active'
        }

        It 'Classifies a future certificate correctly' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 4

            $result.Status |
                Should -BeExactly 'NotYetValid'
        }

        It 'Returns only active certificates' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Status Active
            )

            $result.Count | Should -Be 2

            ($result.Serial -join ',') |
                Should -Be '2,3'

            foreach ($certificate in $result) {

                $certificate.Status |
                    Should -BeExactly 'Active'
            }
        }

        It 'Returns only expired certificates' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Status Expired
            )

            $result.Count | Should -Be 1

            $result[0].Serial | Should -Be 1
        }

        It 'Returns only certificates that are not yet valid' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams `
                    -Status NotYetValid
            )

            $result.Count | Should -Be 1

            $result[0].Serial | Should -Be 4
        }

        It 'Accepts status filters without case sensitivity' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Status active
            )

            $result.Count | Should -Be 2
        }

        It 'Classifies every record into exactly one status' {

            $listParams = $testState.ListParams

            $result = @(Get-ABCertificate @listParams)

            $active = @(
                $result | Where-Object Status -eq 'Active'
            )

            $expired = @(
                $result | Where-Object Status -eq 'Expired'
            )

            $future = @(
                $result |
                    Where-Object Status -eq 'NotYetValid'
            )

            (
                $active.Count +
                $expired.Count +
                $future.Count
            ) | Should -Be $result.Count
        }
    }

    #endregion

    #region Certificate filters

    Context 'Certificate filters' {

        It 'Filters by requester identity' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -UserName alice
            )

            $result.Count | Should -Be 2

            ($result.Serial -join ',') |
                Should -Be '1,2'
        }

        It 'Filters by principal' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Principal team-b
            )

            $result.Count | Should -Be 2

            ($result.Serial -join ',') |
                Should -Be '3,4'
        }

        It 'Filters by server group' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Group group-a
            )

            $result.Count | Should -Be 2

            ($result.Serial -join ',') |
                Should -Be '1,2'
        }

        It 'Filters by unique serial number' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Serial 3
            )

            $result.Count | Should -Be 1

            $result[0].UserName |
                Should -BeExactly 'bob'
        }

        It 'Combines requester and status filters' {

            $listParams = $testState.ListParams

            $filters = @{
                UserName = 'alice'
                Status   = 'Active'
            }

            $result = @(
                Get-ABCertificate @listParams @filters
            )

            $result.Count | Should -Be 1

            $result[0].Serial | Should -Be 2
        }

        It 'Combines all available filters' {

            $listParams = $testState.ListParams

            $filters = @{
                UserName  = 'bob'
                Principal = 'team-b'
                Group     = 'group-b'
                Status    = 'Active'
                Serial    = 3
            }

            $result = @(
                Get-ABCertificate @listParams @filters
            )

            $result.Count | Should -Be 1

            $result[0].Serial | Should -Be 3
        }

        It 'Returns no results for conflicting filters' {

            $listParams = $testState.ListParams

            $filters = @{
                UserName = 'alice'
                Group    = 'group-b'
            }

            $result = @(
                Get-ABCertificate @listParams @filters
            )

            $result.Count | Should -Be 0
        }

        It 'Returns no results for an unknown requester' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams `
                    -UserName unknown
            )

            $result.Count | Should -Be 0
        }

        It 'Returns no results for an unknown principal' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams `
                    -Principal unknown
            )

            $result.Count | Should -Be 0
        }

        It 'Returns no results for an unknown group' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Group unknown
            )

            $result.Count | Should -Be 0
        }

        It 'Returns no results for an unknown serial' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Serial 999
            )

            $result.Count | Should -Be 0
        }

        It 'Matches requester identities case-sensitively' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -UserName ALICE
            )

            $result.Count | Should -Be 0
        }

        It 'Matches principals case-sensitively' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Principal TEAM-A
            )

            $result.Count | Should -Be 0
        }

        It 'Matches server groups case-sensitively' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams -Group GROUP-A
            )

            $result.Count | Should -Be 0
        }

        It 'Supports filtering with PowerShell pipelines' {

            $listParams = $testState.ListParams

            $result = @(
                Get-ABCertificate @listParams |
                    Where-Object Serial -eq 2
            )

            $result.Count | Should -Be 1

            $result[0].Status |
                Should -BeExactly 'Active'
        }
    }

    #endregion

    #region Parameter validation

    Context 'Parameter validation' {

        It 'Rejects an unsupported certificate status' {

            $listParams = $testState.ListParams

            {
                Get-ABCertificate @listParams -Status Unknown

            } | Should -Throw
        }

        It 'Rejects a zero serial number' {

            $listParams = $testState.ListParams

            {
                Get-ABCertificate @listParams -Serial 0

            } | Should -Throw
        }

        It 'Rejects a negative serial number' {

            $listParams = $testState.ListParams

            {
                Get-ABCertificate @listParams -Serial -1

            } | Should -Throw
        }

        It 'Rejects an invalid requester identifier' {

            $listParams = $testState.ListParams

            {
                Get-ABCertificate @listParams `
                    -UserName '../alice'

            } | Should -Throw
        }

        It 'Rejects an invalid principal identifier' {

            $listParams = $testState.ListParams

            {
                Get-ABCertificate @listParams `
                    -Principal 'team a'

            } | Should -Throw
        }

        It 'Rejects an invalid server group identifier' {

            $listParams = $testState.ListParams

            {
                Get-ABCertificate @listParams `
                    -Group '../group-a'

            } | Should -Throw
        }

        It 'Rejects an empty runtime path' {

            {
                Get-ABCertificate -RuntimePath '' `
                    -ErrorAction Stop

            } | Should -Throw
        }
    }

    #endregion

    #region Registry security and read-only behavior

    Context 'Registry security and read-only behavior' {

        It 'Returns no certificates for an empty registry' {

            $emptyRuntime = Join-Path $TestDrive (
                'empty-' + [guid]::NewGuid().ToString('N')
            )

            $emptyParams = @{
                RuntimePath = $emptyRuntime
                ErrorAction = 'Stop'
            }

            $null = & $testState.Module {

                param($Request)

                Initialize-ABRuntime @Request

            } $emptyParams

            $initializationParams = @{
                RuntimePath   = $emptyRuntime
                InitialSerial = 1
                Confirm       = $false
                ErrorAction   = 'Stop'
            }

            $null = & $testState.Module {

                param($Request)

                Initialize-ABCertificateRegistry @Request

            } $initializationParams

            $result = @(Get-ABCertificate @emptyParams)

            $result.Count | Should -Be 0
        }

        It 'Rejects a missing runtime without creating it' {

            $missingRuntime = Join-Path $TestDrive (
                'missing-' + [guid]::NewGuid().ToString('N')
            )

            $missingParams = @{
                RuntimePath = $missingRuntime
                ErrorAction = 'Stop'
            }

            {
                Get-ABCertificate @missingParams

            } | Should -Throw

            Test-Path -LiteralPath $missingRuntime |
                Should -BeFalse
        }

        It 'Rejects a missing registry file' {

            $listParams = $testState.ListParams

            Remove-Item `
                -LiteralPath $testState.Paths.RegistryFilePath `
                -Force -ErrorAction Stop

            {
                Get-ABCertificate @listParams

            } | Should -Throw

            Test-Path `
                -LiteralPath $testState.Paths.RegistryFilePath |
                Should -BeFalse
        }

        It 'Rejects malformed registry JSON' {

            $listParams = $testState.ListParams

            [System.IO.File]::WriteAllText(
                $testState.Paths.RegistryFilePath,
                '{ invalid JSON'
            )

            {
                Get-ABCertificate @listParams

            } | Should -Throw
        }

        It 'Rejects insecure registry permissions' {

            $listParams = $testState.ListParams

            try {

                [System.IO.File]::SetUnixFileMode(
                    $testState.Paths.RegistryFilePath,
                    [System.IO.UnixFileMode]420
                )

                {
                    Get-ABCertificate @listParams

                } | Should -Throw

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $testState.Paths.RegistryFilePath,
                    [System.IO.UnixFileMode]384
                )
            }
        }

        It 'Rejects a registry stored as a symbolic link' {

            $listParams = $testState.ListParams

            $originalPath = Join-Path `
                $testState.Paths.RegistryPath `
                'original-registry.json'

            [System.IO.File]::Move(
                $testState.Paths.RegistryFilePath,
                $originalPath
            )

            $null = [System.IO.File]::CreateSymbolicLink(
                $testState.Paths.RegistryFilePath,
                $originalPath
            )

            {
                Get-ABCertificate @listParams

            } | Should -Throw
        }

        It 'Does not modify registry contents' {

            $listParams = $testState.ListParams

            $before = Get-TestRegistryHash `
                -Path $testState.Paths.RegistryFilePath

            $null = Get-ABCertificate @listParams

            $after = Get-TestRegistryHash `
                -Path $testState.Paths.RegistryFilePath

            $after | Should -BeExactly $before
        }

        It 'Does not change the next available serial' {

            $listParams = $testState.ListParams

            $before = & $testState.Module {

                param($Request)

                Import-ABCertificateRegistry @Request

            } $testState.RuntimeParams

            $null = Get-ABCertificate @listParams

            $after = & $testState.Module {

                param($Request)

                Import-ABCertificateRegistry @Request

            } $testState.RuntimeParams

            $after.NextSerial |
                Should -Be $before.NextSerial

            $after.NextSerial | Should -Be 5
        }

        It 'Preserves secure registry file permissions' {

            $listParams = $testState.ListParams

            $null = Get-ABCertificate @listParams

            [int][System.IO.File]::GetUnixFileMode(
                $testState.Paths.RegistryFilePath
            ) | Should -Be 384
        }

        It 'Does not create or remove runtime files' {

            $listParams = $testState.ListParams

            $snapshotParams = @{
                LiteralPath = $testState.RuntimePath
                Recurse     = $true
                Force       = $true
                ErrorAction = 'Stop'
            }

            $before = @(
                Get-ChildItem @snapshotParams |
                    Select-Object -ExpandProperty FullName |
                    Sort-Object
            )

            $null = Get-ABCertificate @listParams

            $after = @(
                Get-ChildItem @snapshotParams |
                    Select-Object -ExpandProperty FullName |
                    Sort-Object
            )

            ($after -join "`n") |
                Should -BeExactly ($before -join "`n")
        }

        It 'Lists metadata even when a certificate file is absent' {

            $listParams = $testState.ListParams

            $result = Get-ABCertificate @listParams -Serial 2

            Test-Path -LiteralPath $result.CertificatePath |
                Should -BeFalse

            $result.Status |
                Should -BeExactly 'Active'
        }
    }

    #endregion

    #region Public module interface

    Context 'Public module interface' {

        It 'Exports Get-ABCertificate as a public function' {

            $testState.Module.ExportedFunctions.ContainsKey(
                'Get-ABCertificate'
            ) | Should -BeTrue
        }

        It 'Provides the expected public parameters' {

            $command = Get-Command Get-ABCertificate `
                -Module AccessBroker

            $expectedParameters = @(
                'Status'
                'UserName'
                'Principal'
                'Group'
                'Serial'
                'RuntimePath'
            )

            foreach ($parameterName in $expectedParameters) {

                $command.Parameters.ContainsKey(
                    $parameterName
                ) | Should -BeTrue
            }
        }

        It 'Does not expose state-changing confirmation parameters' {

            $command = Get-Command Get-ABCertificate `
                -Module AccessBroker

            $command.Parameters.ContainsKey('WhatIf') |
                Should -BeFalse

            $command.Parameters.ContainsKey('Confirm') |
                Should -BeFalse
        }
    }

    #endregion
}