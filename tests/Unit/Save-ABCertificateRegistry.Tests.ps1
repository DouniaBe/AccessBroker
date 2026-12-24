
BeforeAll {

    $projectRoot = Split-Path (
        Split-Path $PSScriptRoot -Parent
    ) -Parent

    $manifestPath = Join-Path $projectRoot `
        'src/AccessBroker/AccessBroker.psd1'

    $importParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @importParams

    $testState = @{}

    #region Test helpers

    function Initialize-TestSaveState {
        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [string]$RootPath
        )

        $testState.RuntimePath = Join-Path $RootPath (
            'runtime-' + [guid]::NewGuid().ToString()
        )

        $runtimeParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        $testState.Paths = & $module {

            param($Request)

            Initialize-ABRuntime @Request

        } $runtimeParams
    }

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
            CertificatePath      = (
                "certificates/alice-$Serial-cert.pub"
            )
        }
    }

    function Get-TestRegistry {
        [CmdletBinding()]
        [OutputType([System.Collections.Specialized.OrderedDictionary])]
        param (
            [Parameter()]
            [long]$NextSerial = 1,

            [Parameter()]
            [AllowEmptyCollection()]
            [object[]]$Certificates = @()
        )

        return [ordered]@{
            SchemaVersion = 1
            NextSerial    = $NextSerial
            Certificates  = $Certificates
        }
    }

    function Invoke-TestRegistrySave {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter(Mandatory)]
            [System.Collections.IDictionary]$Registry,

            [Parameter()]
            [switch]$Create,

            [Parameter()]
            [switch]$Simulate
        )

        if (
            $PSCmdlet.ShouldProcess(
                $testState.RuntimePath,
                'Invoke registry save test'
            )
        ) {

            $saveParams = @{
                Registry    = $Registry
                RuntimePath = $testState.RuntimePath
                Create      = $Create.IsPresent
                WhatIf      = $Simulate.IsPresent
                Confirm     = $false
                ErrorAction = 'Stop'
            }

            & $module {

                param($Request)

                Save-ABCertificateRegistry @Request

            } $saveParams
        }
    }

    function Invoke-TestRegistryImport {
        [CmdletBinding()]
        [OutputType([System.Collections.IDictionary])]
        param ()

        $runtimeParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        & $module {

            param($Request)

            Import-ABCertificateRegistry @Request

        } $runtimeParams
    }

    function Get-TestRegistryPath {
        [CmdletBinding()]
        [OutputType([string])]
        param ()

        return $testState.Paths.RegistryFilePath
    }

    function Get-TestRegistryDirectory {
        [CmdletBinding()]
        [OutputType([string])]
        param ()

        return $testState.Paths.RegistryPath
    }

    function Get-TestRuntimePath {
        [CmdletBinding()]
        [OutputType([string])]
        param ()

        return $testState.RuntimePath
    }

    . (Join-Path $PSScriptRoot '../Helpers/Get-TestRegistryHash.ps1')

    function Get-TestTemporaryFileCount {
        [CmdletBinding()]
        [OutputType([int])]
        param ()

        $itemParams = @{
            LiteralPath = Get-TestRegistryDirectory
            Filter      = '.certificates-*.tmp'
            Force       = $true
            ErrorAction = 'Stop'
        }

        return @(Get-ChildItem @itemParams).Count
    }

    function Test-RegistryFunctionExported {
        [CmdletBinding()]
        [OutputType([bool])]
        param ()

        return $module.ExportedFunctions.ContainsKey(
            'Save-ABCertificateRegistry'
        )
    }

    #endregion
}

Describe 'Save-ABCertificateRegistry' -Skip:$IsWindows {

    BeforeEach {

        $stateParams = @{
            RootPath = $TestDrive
        }

        Initialize-TestSaveState @stateParams
    }

    #region Registry creation

    Context 'Registry creation' {

        It 'Creates a new empty registry' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeTrue
        }

        It 'Preserves the empty registry schema' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.SchemaVersion | Should -Be 1
            $result.NextSerial | Should -Be 1
            $result.Certificates.Count | Should -Be 0

            ($result.Certificates -is [object[]]) |
                Should -BeTrue
        }

        It 'Creates the registry with 0600 permissions' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $mode = [int](
                [System.IO.File]::GetUnixFileMode(
                    (Get-TestRegistryPath)
                )
            )

            $mode | Should -Be 384
        }

        It 'Does not leave temporary files after creation' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            Get-TestTemporaryFileCount | Should -Be 0
        }

        It 'Returns no success output' {

            $registry = Get-TestRegistry

            $result = @(
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            )

            $result.Count | Should -Be 0
        }

        It 'Rejects creation without explicit Create' {

            $registry = Get-TestRegistry

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*registry does not exist*'

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse
        }

        It 'Rejects overwriting an existing registry using Create' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*registry already exists*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }

        It 'Preserves an explicitly supplied initial serial floor' {

            $registry = Get-TestRegistry -NextSerial 6

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial | Should -Be 6
        }

        It 'Writes UTF-8 without a byte order mark' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $bytes = [System.IO.File]::ReadAllBytes(
                (Get-TestRegistryPath)
            )

            # The first byte must be the opening JSON brace.
            $bytes[0] | Should -Be 123
        }
    }

    #endregion

    #region Registry updates

    Context 'Registry updates' {

        BeforeEach {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false
        }

        It 'Updates the next serial without adding a certificate' {

            $registry = Get-TestRegistry -NextSerial 2

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial | Should -Be 2
            $result.Certificates.Count | Should -Be 0
        }

        It 'Adds a certificate record' {

            $registryParams = @{
                NextSerial   = 2
                Certificates = @(
                    (Get-TestCertificateRecord)
                )
            }

            $registry = Get-TestRegistry @registryParams

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.Certificates.Count | Should -Be 1
            $result.Certificates[0].Serial | Should -Be 1
        }

        It 'Preserves every certificate metadata property' {

            $certificate = Get-TestCertificateRecord

            $registryParams = @{
                NextSerial   = 2
                Certificates = @($certificate)
            }

            $registry = Get-TestRegistry @registryParams

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            foreach ($propertyName in $certificate.Keys) {

                $result.Certificates[0][$propertyName] |
                    Should -BeExactly $certificate[$propertyName]
            }
        }

        It 'Preserves existing records when adding a certificate' {

            $first = Get-TestCertificateRecord -Serial 1

            $firstParams = @{
                NextSerial   = 2
                Certificates = @($first)
            }

            $registry = Get-TestRegistry @firstParams

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $second = Get-TestCertificateRecord -Serial 2

            $secondParams = @{
                NextSerial   = 3
                Certificates = @($first, $second)
            }

            $registry = Get-TestRegistry @secondParams

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial | Should -Be 3
            $result.Certificates.Count | Should -Be 2

            $result.Certificates[0].Serial | Should -Be 1
            $result.Certificates[1].Serial | Should -Be 2
        }

        It 'Preserves Int64 precision above the safe double range' {

            $registry = Get-TestRegistry `
                -NextSerial 9007199254740993

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial |
                Should -Be ([long]9007199254740993)

            $result.NextSerial |
                Should -BeOfType 'System.Int64'
        }

        It 'Accepts Int64 MaxValue as registry allocation state' {

            $registry = Get-TestRegistry `
                -NextSerial ([long]::MaxValue)

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial |
                Should -Be ([long]::MaxValue)
        }

        It 'Retains 0600 permissions after replacement' {

            $registry = Get-TestRegistry -NextSerial 2

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            $mode = [int](
                [System.IO.File]::GetUnixFileMode(
                    (Get-TestRegistryPath)
                )
            )

            $mode | Should -Be 384
        }

        It 'Does not leave temporary files after replacement' {

            $registry = Get-TestRegistry -NextSerial 2

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            Get-TestTemporaryFileCount | Should -Be 0
        }

        It 'Allows saving an unchanged valid registry' {

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry = Invoke-TestRegistryImport

            Invoke-TestRegistrySave `
                -Registry $registry -Confirm:$false

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }
    }

    #endregion

    #region Candidate validation

    Context 'Candidate registry validation' {

        It 'Rejects unsupported schema versions' {

            $registry = Get-TestRegistry

            $registry.SchemaVersion = 2

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*Unsupported certificate registry schema version*'

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse
        }

        It 'Rejects invalid NextSerial values: <Value>' -ForEach @(
            @{ Value = 0 }
            @{ Value = -1 }
            @{ Value = '2' }
            @{ Value = 1.5 }
            @{ Value = $null }
            @{ Value = $true }
        ) {

            $registry = Get-TestRegistry

            $registry.NextSerial = $Value

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*NextSerial must be a positive integer*'

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse

            Get-TestTemporaryFileCount | Should -Be 0
        }

        It 'Rejects duplicate certificate serials' {

            $registryParams = @{
                NextSerial   = 2
                Certificates = @(
                    (Get-TestCertificateRecord -Serial 1)
                    (Get-TestCertificateRecord -Serial 1)
                )
            }

            $registry = Get-TestRegistry @registryParams

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*duplicate serials*'
        }

        It 'Rejects serials greater than or equal to NextSerial' {

            $registryParams = @{
                NextSerial   = 1
                Certificates = @(
                    (Get-TestCertificateRecord -Serial 1)
                )
            }

            $registry = Get-TestRegistry @registryParams

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*NextSerial must exceed*'
        }

        It 'Rejects unknown registry properties' {

            $registry = Get-TestRegistry

            $registry['UnknownProperty'] = 'unexpected'

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*unsupported property*'
        }

        It 'Rejects missing registry properties' {

            $registry = Get-TestRegistry

            $registry.Remove('Certificates')

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*Missing registry property: Certificates*'
        }

        It 'Rejects invalid certificate metadata' {

            $certificate = Get-TestCertificateRecord

            $certificate.PublicKeyFingerprint = 'invalid'

            $registryParams = @{
                NextSerial   = 2
                Certificates = @($certificate)
            }

            $registry = Get-TestRegistry @registryParams

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*Invalid certificate public key fingerprint*'
        }

        It 'Rejects unsafe certificate paths' {

            $certificate = Get-TestCertificateRecord

            $certificate.CertificatePath = '../outside-cert.pub'

            $registryParams = @{
                NextSerial   = 2
                Certificates = @($certificate)
            }

            $registry = Get-TestRegistry @registryParams

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*Invalid relative certificate path*'
        }

        It 'Preserves an existing registry when candidate validation fails' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry.SchemaVersion = 2

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*Unsupported certificate registry schema version*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            Get-TestTemporaryFileCount | Should -Be 0
        }
    }

    #endregion

    #region Historical integrity

    Context 'Certificate history protection' {

        BeforeEach {

            $registryParams = @{
                NextSerial   = 3
                Certificates = @(
                    (Get-TestCertificateRecord -Serial 1)
                )
            }

            $registry = Get-TestRegistry @registryParams

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false
        }

        It 'Rejects decreasing NextSerial' {

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry = Invoke-TestRegistryImport

            $registry.NextSerial = [long]2

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*NextSerial must not decrease*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }

        It 'Rejects removing existing certificate records' {

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry = Invoke-TestRegistryImport

            $registry.Certificates = @()

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*Existing certificate records must not be removed*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }

        It 'Rejects changing historical metadata: <Property>' -ForEach @(
            @{
                Property = 'UserName'
                Value    = 'bob'
            }
            @{
                Property = 'Principal'
                Value    = 'team-b'
            }
            @{
                Property = 'Group'
                Value    = 'group-b'
            }
            @{
                Property = 'PublicKeyFingerprint'
                Value    = ('SHA256:' + ('B' * 42) + 'A')
            }
            @{
                Property = 'ValidFromUtc'
                Value    = '2026-12-22T09:00:00Z'
            }
            @{
                Property = 'ValidToUtc'
                Value    = '2026-12-22T12:00:00Z'
            }
            @{
                Property = 'IssuedAtUtc'
                Value    = '2026-12-22T09:00:00Z'
            }
            @{
                Property = 'CertificatePath'
                Value    = 'certificates/modified-cert.pub'
            }
        ) {

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry = Invoke-TestRegistryImport

            $registry.Certificates[0][$Property] = $Value

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*Existing certificate records must not be modified*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            Get-TestTemporaryFileCount | Should -Be 0
        }

        It 'Rejects replacing an existing serial with another serial' {

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry = Invoke-TestRegistryImport

            $registry.Certificates[0].Serial = [long]2

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*Existing certificate records must not be removed*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore
        }
    }

    #endregion

    #region Filesystem security

    Context 'Registry filesystem security' {

        It 'Rejects a missing registry directory' {

            $directory = Get-TestRegistryDirectory

            $removeParams = @{
                LiteralPath = $directory
                ErrorAction = 'Stop'
            }

            Remove-Item @removeParams

            $registry = Get-TestRegistry

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*required registry directory does not exist*'

            Test-Path -LiteralPath $directory |
                Should -BeFalse
        }

        It 'Rejects unsafe registry directory permissions' {

            $directory = Get-TestRegistryDirectory

            try {

                [System.IO.File]::SetUnixFileMode(
                    $directory,
                    [System.IO.UnixFileMode]493
                )

                $registry = Get-TestRegistry

                {
                    Invoke-TestRegistrySave `
                        -Registry $registry -Create -Confirm:$false
                } | Should -Throw '*0700 permissions*'

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $directory,
                    [System.IO.UnixFileMode]448
                )
            }
        }

        It 'Rejects unsafe runtime directory permissions' {

            $directory = Get-TestRuntimePath

            try {

                [System.IO.File]::SetUnixFileMode(
                    $directory,
                    [System.IO.UnixFileMode]493
                )

                $registry = Get-TestRegistry

                {
                    Invoke-TestRegistrySave `
                        -Registry $registry -Create -Confirm:$false
                } | Should -Throw '*0700 permissions*'

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $directory,
                    [System.IO.UnixFileMode]448
                )
            }
        }

        It 'Rejects a symbolic registry directory' {

            $directory = Get-TestRegistryDirectory

            $target = Join-Path `
                (Get-TestRuntimePath) 'registry-target'

            $moveParams = @{
                LiteralPath = $directory
                Destination = $target
                ErrorAction = 'Stop'
            }

            Move-Item @moveParams

            $null = [System.IO.Directory]::CreateSymbolicLink(
                $directory,
                $target
            )

            $registry = Get-TestRegistry

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*directories must not be symbolic links*'
        }

        It 'Rejects unsafe existing registry permissions' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $path = Get-TestRegistryPath

            try {

                [System.IO.File]::SetUnixFileMode(
                    $path,
                    [System.IO.UnixFileMode]420
                )

                $registry.NextSerial = [long]2

                {
                    Invoke-TestRegistrySave `
                        -Registry $registry -Confirm:$false
                } | Should -Throw '*0600 permissions*'

                Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                    Should -BeExactly $hashBefore

                [int](
                    [System.IO.File]::GetUnixFileMode($path)
                ) | Should -Be 420

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $path,
                    [System.IO.UnixFileMode]384
                )
            }
        }

        It 'Rejects an existing registry symbolic link' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $path = Get-TestRegistryPath

            $target = Join-Path `
                (Get-TestRegistryDirectory) 'target.json'

            $moveParams = @{
                LiteralPath = $path
                Destination = $target
                ErrorAction = 'Stop'
            }

            Move-Item @moveParams

            $null = [System.IO.File]::CreateSymbolicLink(
                $path,
                $target
            )

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*must not be a symbolic link*'
        }

        It 'Rejects a dangling registry symbolic link' {

            $path = Get-TestRegistryPath

            $target = Join-Path `
                (Get-TestRegistryDirectory) 'missing.json'

            $null = [System.IO.File]::CreateSymbolicLink(
                $path,
                $target
            )

            $registry = Get-TestRegistry

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*must not be a symbolic link*'

            Test-Path -LiteralPath $target |
                Should -BeFalse
        }

        It 'Rejects a directory at the registry file path' {

            $directoryParams = @{
                Path        = Get-TestRegistryPath
                ItemType    = 'Directory'
                ErrorAction = 'Stop'
            }

            $null = New-Item @directoryParams

            $registry = Get-TestRegistry

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*must be a regular file*'
        }

        It 'Does not overwrite a malformed existing registry' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $contentParams = @{
                LiteralPath = Get-TestRegistryPath
                Value       = '{"broken":'
                Encoding    = 'utf8NoBOM'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*invalid JSON*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            Get-TestTemporaryFileCount | Should -Be 0
        }
    }

    #endregion

    #region Technical failure handling

    Context 'Temporary file failure handling' {

        BeforeEach {

            # Allow normal registry reads while fault-specific
            # mocks intercept temporary registry verification.
            Mock -CommandName Get-Content `
                -ModuleName AccessBroker `
                -MockWith {

                    # Preserve normal file reads during test setup
                    # and existing registry validation.
                    [System.IO.File]::ReadAllText(
                        [string]$LiteralPath
                    )
                }
        }

        It 'Cleans up when temporary file verification fails during creation' {

            # Fail only the read-back of the temporary file.
            Mock -CommandName Get-Content `
                -ModuleName AccessBroker `
                -ParameterFilter {
                    $LiteralPath -like '*.certificates-*.tmp'
                } `
                -MockWith {
                    throw 'Simulated temporary registry read failure.'
                }

            $registry = Get-TestRegistry

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Create -Confirm:$false
            } | Should -Throw '*Simulated temporary registry read failure*'

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse

            Get-TestTemporaryFileCount | Should -Be 0

            Should -Invoke `
                -CommandName Get-Content `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -ParameterFilter {
                    $LiteralPath -like '*.certificates-*.tmp'
                }
        }

        It 'Preserves the original registry after a temporary read failure' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            Mock -CommandName Get-Content `
                -ModuleName AccessBroker `
                -ParameterFilter {
                    $LiteralPath -like '*.certificates-*.tmp'
                } `
                -MockWith {
                    throw 'Simulated temporary registry read failure.'
                }

            $registry.NextSerial = [long]2

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*Simulated temporary registry read failure*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            Get-TestTemporaryFileCount | Should -Be 0
        }

        It 'Rejects mismatching temporary registry content' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            Mock -CommandName Get-Content `
                -ModuleName AccessBroker `
                -ParameterFilter {
                    $LiteralPath -like '*.certificates-*.tmp'
                } `
                -MockWith {
                    '{"SchemaVersion":1,"NextSerial":999,"Certificates":[]}'
                }

            $registry.NextSerial = [long]2

            {
                Invoke-TestRegistrySave `
                    -Registry $registry -Confirm:$false
            } | Should -Throw '*temporary registry content does not match*'

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            Get-TestTemporaryFileCount | Should -Be 0
        }
    }

    #endregion

    #region ShouldProcess

    Context 'WhatIf behaviour' {

        It 'Does not create a registry during WhatIf' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry `
                -Create `
                -Simulate `
                -Confirm:$false

            Test-Path -LiteralPath (Get-TestRegistryPath) |
                Should -BeFalse
        }

        It 'Does not create temporary files during WhatIf' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry `
                -Create `
                -Simulate `
                -Confirm:$false

            Get-TestTemporaryFileCount | Should -Be 0
        }

        It 'Does not modify an existing registry during WhatIf' {

            $registry = Get-TestRegistry

            Invoke-TestRegistrySave `
                -Registry $registry -Create -Confirm:$false

            $hashBefore = Get-TestRegistryHash -Path (Get-TestRegistryPath)

            $registry.NextSerial = [long]2

            Invoke-TestRegistrySave `
                -Registry $registry `
                -Simulate `
                -Confirm:$false

            Get-TestRegistryHash -Path (Get-TestRegistryPath) |
                Should -BeExactly $hashBefore

            Get-TestTemporaryFileCount | Should -Be 0
        }
    }

    #endregion

    #region Module interface

    Context 'Module interface' {

        It 'Does not export the private registry save function' {

            Test-RegistryFunctionExported |
                Should -BeFalse
        }
    }

    #endregion
}
