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

    # Shared state keeps each test isolated.
    $testState = @{}

    #region Test helpers

    function Initialize-TestRegistryState {
        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [string]$RootPath
        )

        $testState.RuntimePath = Join-Path $RootPath (
            'runtime-' + [guid]::NewGuid().ToString()
        )

        $testState.RegistryPath = Join-Path `
            $testState.RuntimePath 'registry'

        $testState.RegistryFilePath = Join-Path `
            $testState.RegistryPath 'certificates.json'
    }

    function Get-TestCertificateRecord {
        [CmdletBinding()]
        [OutputType([System.Collections.Specialized.OrderedDictionary])]
        param (
            [Parameter()]
            [long]$Serial = 1001
        )

        return [ordered]@{
            Serial = $Serial
            UserName = 'alice'
            PublicKeyFingerprint = (
                'SHA256:' + ('A' * 43)
            )
            Principal = 'team-a'
            Group = 'group-a'
            ValidFromUtc = '2026-12-08T10:00:00Z'
            ValidToUtc = '2026-12-08T10:30:00Z'
            IssuedAtUtc = '2026-12-08T10:00:00Z'
            CertificatePath = (
                "certificates/alice-$Serial-cert.pub"
            )
        }
    }

    function Get-TestRegistry {
        [CmdletBinding()]
        [OutputType([System.Collections.Specialized.OrderedDictionary])]
        param (
            [Parameter()]
            [long]$NextSerial = 1002,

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

    function Write-TestRegistryFixture {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter(Mandatory)]
            [AllowEmptyString()]
            [string]$Content,

            [Parameter()]
            [int]$Mode = 384
        )

        if (
            -not $PSCmdlet.ShouldProcess(
                $testState.RegistryFilePath,
                'Write test registry fixture'
            )
        ) {
            return
        }

        $runtimeParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        & $module {

            param($Request)

            $null = Initialize-ABRuntime @Request

        } $runtimeParams

        $contentParams = @{
            LiteralPath = $testState.RegistryFilePath
            Value       = $Content
            Encoding    = 'utf8NoBOM'
            ErrorAction = 'Stop'
        }

        Set-Content @contentParams

        if ($IsLinux -or $IsMacOS) {

            [System.IO.File]::SetUnixFileMode(
                $testState.RegistryFilePath,
                [System.IO.UnixFileMode]$Mode
            )
        }
    }

    function Write-TestRegistryObject {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter(Mandatory)]
            [System.Collections.IDictionary]$Registry
        )

        $jsonParams = @{
            InputObject = $Registry
            Depth       = 10
            Compress    = $true
            ErrorAction = 'Stop'
        }

        $content = ConvertTo-Json @jsonParams

        if (
            $PSCmdlet.ShouldProcess(
                $testState.RegistryFilePath,
                'Serialize test registry fixture'
            )
        ) {

            $fixtureParams = @{
                Content = $content
                Confirm = $false
                WhatIf  = $false
            }

            Write-TestRegistryFixture @fixtureParams
        }
    }

    function Invoke-TestRegistryImport {
        [CmdletBinding()]
        [OutputType([System.Collections.IDictionary])]
        param ()

        $requestParams = @{
            RuntimePath = $testState.RuntimePath
            ErrorAction = 'Stop'
        }

        & $module {

            param($Request)

            Import-ABCertificateRegistry @Request

        } $requestParams
    }

    function Get-TestRegistryHash {
        [CmdletBinding()]
        [OutputType([string])]
        param ()

        $hashParams = @{
            LiteralPath = $testState.RegistryFilePath
            Algorithm   = 'SHA256'
            ErrorAction = 'Stop'
        }

        return (Get-FileHash @hashParams).Hash
    }

    function Test-RegistryFunctionExported {
        [CmdletBinding()]
        [OutputType([bool])]
        param ()

        return $module.ExportedFunctions.ContainsKey(
            'Import-ABCertificateRegistry'
        )
    }

    #endregion
}

Describe 'Import-ABCertificateRegistry' {

    BeforeEach {

        $stateParams = @{
            RootPath = $TestDrive
        }

        Initialize-TestRegistryState @stateParams
    }

    #region Valid registries

    Context 'Valid registry structures' {

        It 'Imports an empty registry' {

            $registry = Get-TestRegistry -NextSerial 1

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.SchemaVersion | Should -Be 1
            $result.NextSerial | Should -Be 1
            $result.Certificates.Count | Should -Be 0

            ($result.Certificates -is [object[]]) |
                Should -BeTrue
        }

        It 'Returns a dictionary with the expected schema' {

            $registry = Get-TestRegistry

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            ($result -is [System.Collections.IDictionary]) |
                Should -BeTrue

            $result.Keys.Count | Should -Be 3
        }

        It 'Imports a single certificate record' {

            $certificate = Get-TestCertificateRecord

            $registryParams = @{
                Certificates = @($certificate)
            }

            $registry = Get-TestRegistry @registryParams

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.Certificates.Count | Should -Be 1

            $result.Certificates[0].Serial |
                Should -Be 1001

            $result.Certificates[0].UserName |
                Should -BeExactly 'alice'
        }

        It 'Imports multiple certificate records' {

            $records = @(
                (Get-TestCertificateRecord -Serial 1001)
                (Get-TestCertificateRecord -Serial 1002)
                (Get-TestCertificateRecord -Serial 1003)
            )

            $registryParams = @{
                NextSerial   = 1004
                Certificates = $records
            }

            $registry = Get-TestRegistry @registryParams

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.Certificates.Count | Should -Be 3

            $result.NextSerial | Should -Be 1004
        }

        It 'Preserves all certificate metadata' {

            $certificate = Get-TestCertificateRecord

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            foreach ($property in $certificate.Keys) {

                $result.Certificates[0][$property] |
                    Should -BeExactly $certificate[$property]
            }
        }

        It 'Preserves timestamps as strings' {

            $certificate = Get-TestCertificateRecord

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            foreach (
                $property in @(
                    'ValidFromUtc'
                    'ValidToUtc'
                    'IssuedAtUtc'
                )
            ) {

                $result.Certificates[0][$property] |
                    Should -BeOfType 'System.String'
            }
        }

        It 'Accepts historical expired certificate records' {

            $certificate = Get-TestCertificateRecord

            $certificate.ValidFromUtc = '2020-01-01T10:00:00Z'
            $certificate.ValidToUtc = '2020-01-01T11:00:00Z'
            $certificate.IssuedAtUtc = '2020-01-01T10:00:00Z'

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.Certificates.Count | Should -Be 1
        }

        It 'Accepts future certificate validity periods' {

            $certificate = Get-TestCertificateRecord

            $certificate.ValidFromUtc = '2099-01-01T10:00:00Z'
            $certificate.ValidToUtc = '2099-01-01T11:00:00Z'

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.Certificates.Count | Should -Be 1
        }
    }

    #endregion

    #region Serial allocation

    Context 'Serial allocation consistency' {

        It 'Preserves Int64 serial number types' {

            $certificate = Get-TestCertificateRecord

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial |
                Should -BeOfType 'System.Int64'

            $result.Certificates[0].Serial |
                Should -BeOfType 'System.Int64'
        }

        It 'Preserves integers above the IEEE 754 safe integer range' {

            $certificate = Get-TestCertificateRecord `
                -Serial 9007199254740993

            $registryParams = @{
                NextSerial   = 9007199254740994
                Certificates = @($certificate)
            }

            $registry = Get-TestRegistry @registryParams

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.Certificates[0].Serial |
                Should -Be ([long]9007199254740993)

            $result.NextSerial |
                Should -Be ([long]9007199254740994)
        }

        It 'Accepts Int64.MaxValue as allocation state' {

            $registry = Get-TestRegistry `
                -NextSerial ([long]::MaxValue)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial |
                Should -Be ([long]::MaxValue)
        }

        It 'Accepts gaps between allocated serial numbers' {

            $records = @(
                (Get-TestCertificateRecord -Serial 1001)
                (Get-TestCertificateRecord -Serial 1005)
            )

            $registryParams = @{
                NextSerial   = 1010
                Certificates = $records
            }

            $registry = Get-TestRegistry @registryParams

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial | Should -Be 1010

            $result.Certificates.Count | Should -Be 2
        }

        It 'Rejects duplicate certificate serial numbers' {

            $records = @(
                (Get-TestCertificateRecord -Serial 1001)
                (Get-TestCertificateRecord -Serial 1001)
            )

            $registry = Get-TestRegistry `
                -Certificates $records

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*duplicate serials*'
        }

        It 'Rejects NextSerial equal to an existing serial' {

            $registryParams = @{
                NextSerial = 1001
                Certificates = @(
                    (Get-TestCertificateRecord -Serial 1001)
                )
            }

            $registry = Get-TestRegistry @registryParams

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*NextSerial must exceed*'
        }

        It 'Rejects NextSerial below an existing serial' {

            $registryParams = @{
                NextSerial = 1000
                Certificates = @(
                    (Get-TestCertificateRecord -Serial 1001)
                )
            }

            $registry = Get-TestRegistry @registryParams

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*NextSerial must exceed*'
        }

        It 'Rejects invalid NextSerial: <Value>' -ForEach @(
            @{ Value = '0' }
            @{ Value = '-1' }
            @{ Value = '"1002"' }
            @{ Value = '1002.5' }
            @{ Value = '1002.0' }
            @{ Value = '1e3' }
            @{ Value = 'true' }
            @{ Value = 'null' }
            @{ Value = '9223372036854775808' }
        ) {

            $content = (
                '{"SchemaVersion":1,"NextSerial":' +
                $Value +
                ',"Certificates":[]}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*NextSerial must be a positive integer*'
        }

        It 'Rejects invalid certificate serial: <Value>' -ForEach @(
            @{ Value = '0' }
            @{ Value = '-1' }
            @{ Value = '"1001"' }
            @{ Value = '1001.5' }
            @{ Value = '1001.0' }
            @{ Value = '1e3' }
            @{ Value = 'false' }
            @{ Value = 'null' }
            @{ Value = '9223372036854775808' }
        ) {

            $registry = Get-TestRegistry -Certificates @(
                (Get-TestCertificateRecord)
            )

            $content = ConvertTo-Json `
                -InputObject $registry -Depth 10 -Compress

            $content = $content.Replace(
                '"Serial":1001',
                ('"Serial":' + $Value)
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*Certificate serials must be positive integers*'
        }
    }

    #endregion

    #region JSON syntax and schema

    Context 'JSON syntax and schema validation' {

        It 'Rejects a missing registry' {

            $runtimeParams = @{
                RuntimePath = $testState.RuntimePath
                ErrorAction = 'Stop'
            }

            & $module {
                param($Request)

                $null = Initialize-ABRuntime @Request
            } $runtimeParams


            { Invoke-TestRegistryImport } |
                Should -Throw '*registry does not exist*'
        }

        It 'Rejects an empty registry file' {

            Write-TestRegistryFixture `
                -Content '' -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*registry is empty*'
        }

        It 'Rejects whitespace-only content' {

            Write-TestRegistryFixture `
                -Content " `t`n " -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*registry is empty*'
        }

        It 'Rejects malformed JSON' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":' -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*invalid JSON*'
        }

        It 'Rejects JSON comments' {

            $content = (
                '{"SchemaVersion":1,/* comment */' +
                '"NextSerial":1,"Certificates":[]}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*invalid JSON*'
        }

        It 'Rejects trailing commas' {

            $content = (
                '{"SchemaVersion":1,"NextSerial":1,' +
                '"Certificates":[],}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*invalid JSON*'
        }

        It 'Rejects invalid root type: <Content>' -ForEach @(
            @{ Content = '[]' }
            @{ Content = '[{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}]' }
            @{ Content = '"registry"' }
            @{ Content = '123' }
            @{ Content = 'true' }
            @{ Content = 'null' }
        ) {

            Write-TestRegistryFixture `
                -Content $Content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*must contain a JSON object*'
        }

        It 'Rejects missing root property: <Property>' -ForEach @(
            @{ Property = 'SchemaVersion' }
            @{ Property = 'NextSerial' }
            @{ Property = 'Certificates' }
        ) {

            $registry = Get-TestRegistry

            $registry.Remove($Property)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw "*Missing registry property: $Property*"
        }

        It 'Rejects unsupported schema version: <Value>' -ForEach @(
            @{ Value = '0' }
            @{ Value = '2' }
            @{ Value = '"1"' }
            @{ Value = '1.0' }
            @{ Value = 'true' }
            @{ Value = 'null' }
        ) {

            $content = (
                '{"SchemaVersion":' +
                $Value +
                ',"NextSerial":1,"Certificates":[]}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*Unsupported certificate registry schema version*'
        }

        It 'Rejects duplicate root properties' {

            $content = (
                '{"SchemaVersion":1,"NextSerial":1002,' +
                '"NextSerial":1,"Certificates":[]}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*duplicate properties*'
        }

        It 'Rejects incorrectly capitalized root properties' {

            $content = (
                '{"SchemaVersion":1,"nextserial":1,' +
                '"Certificates":[]}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*unsupported property*'
        }

        It 'Rejects unknown root properties' {

            $registry = Get-TestRegistry

            $registry['UnknownProperty'] = 'unexpected'

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*unsupported property*'
        }

        It 'Rejects invalid Certificates type: <Value>' -ForEach @(
            @{ Value = '{}' }
            @{ Value = 'null' }
            @{ Value = '"certificate"' }
            @{ Value = '123' }
            @{ Value = 'false' }
        ) {

            $content = (
                '{"SchemaVersion":1,"NextSerial":1,' +
                '"Certificates":' + $Value + '}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*Certificates property must be an array*'
        }

        It 'Rejects non-object certificate record: <Value>' -ForEach @(
            @{ Value = 'null' }
            @{ Value = '123' }
            @{ Value = '"certificate"' }
            @{ Value = '[]' }
            @{ Value = 'true' }
        ) {

            $content = (
                '{"SchemaVersion":1,"NextSerial":1002,' +
                '"Certificates":[' + $Value + ']}'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*Each certificate record must be a JSON object*'
        }
    }

    #endregion

    #region Certificate metadata

    Context 'Certificate metadata validation' {

        It 'Rejects missing certificate property: <Property>' -ForEach @(
            @{ Property = 'Serial' }
            @{ Property = 'UserName' }
            @{ Property = 'PublicKeyFingerprint' }
            @{ Property = 'Principal' }
            @{ Property = 'Group' }
            @{ Property = 'ValidFromUtc' }
            @{ Property = 'ValidToUtc' }
            @{ Property = 'IssuedAtUtc' }
            @{ Property = 'CertificatePath' }
        ) {

            $certificate = Get-TestCertificateRecord

            $certificate.Remove($Property)

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw "*Missing certificate property: $Property*"
        }

        It 'Rejects duplicate certificate properties' {

            $registry = Get-TestRegistry -Certificates @(
                (Get-TestCertificateRecord)
            )

            $content = ConvertTo-Json `
                -InputObject $registry -Depth 10 -Compress

            $content = $content.Replace(
                '"UserName":"alice"',
                '"UserName":"alice","UserName":"bob"'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*duplicate properties*'
        }

        It 'Rejects unknown certificate properties' {

            $certificate = Get-TestCertificateRecord

            $certificate['UnknownProperty'] = 'unexpected'

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*unsupported property*'
        }

        It 'Rejects incorrectly capitalized certificate properties' {

            $registry = Get-TestRegistry -Certificates @(
                (Get-TestCertificateRecord)
            )

            $content = ConvertTo-Json `
                -InputObject $registry -Depth 10 -Compress

            $content = $content.Replace(
                '"UserName"',
                '"username"'
            )

            Write-TestRegistryFixture `
                -Content $content -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*unsupported property*'
        }

        It 'Rejects non-string certificate property: <Property>' -ForEach @(
            @{ Property = 'UserName'; Value = 123 }
            @{ Property = 'Principal'; Value = $true }
            @{ Property = 'Group'; Value = $null }
            @{ Property = 'PublicKeyFingerprint'; Value = 123 }
            @{ Property = 'ValidFromUtc'; Value = 123 }
            @{ Property = 'CertificatePath'; Value = @('file.pub') }
        ) {

            $certificate = Get-TestCertificateRecord

            $certificate[$Property] = $Value

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw "*Certificate property must be a string: $Property*"
        }

        It 'Rejects invalid identifier: <Property> = <Value>' -ForEach @(
            @{ Property = 'UserName'; Value = '' }
            @{ Property = 'UserName'; Value = '../alice' }
            @{ Property = 'UserName'; Value = 'alice smith' }
            @{ Property = 'Principal'; Value = 'team-a,team-b' }
            @{ Property = 'Principal'; Value = '-team-a' }
            @{ Property = 'Group'; Value = 'group/a' }
            @{ Property = 'Group'; Value = ' group-a' }
        ) {

            $certificate = Get-TestCertificateRecord

            $certificate[$Property] = $Value

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw "*Invalid certificate identifier: $Property*"
        }

        It 'Rejects invalid fingerprint: <Value>' -ForEach @(
            @{ Value = '' }
            @{ Value = 'SHA256:invalid' }
            @{ Value = 'MD5:1234567890' }
            @{ Value = 'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }
            @{ Value = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB' }
        ) {

            $certificate = Get-TestCertificateRecord

            $certificate.PublicKeyFingerprint = $Value

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*Invalid certificate public key fingerprint*'
        }
    }

    #endregion

    #region Timestamp validation

    Context 'UTC timestamp validation' {

        It 'Rejects invalid timestamp: <Property> = <Value>' -ForEach @(
            @{
                Property = 'ValidFromUtc'
                Value = '2026-12-08T10:00:00'
            }
            @{
                Property = 'ValidFromUtc'
                Value = '2026-12-08T10:00:00+01:00'
            }
            @{
                Property = 'ValidFromUtc'
                Value = '2026-12-08T10:00:00+00:00'
            }
            @{
                Property = 'ValidFromUtc'
                Value = '2026-12-08T10:00:00.123Z'
            }
            @{
                Property = 'ValidFromUtc'
                Value = '2026-02-30T10:00:00Z'
            }
            @{
                Property = 'ValidToUtc'
                Value = 'not-a-date'
            }
            @{
                Property = 'IssuedAtUtc'
                Value = ''
            }
            @{
                Property = 'IssuedAtUtc'
                Value = '2026-12-08'
            }
        ) {

            $certificate = Get-TestCertificateRecord

            $certificate[$Property] = $Value

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw "*Invalid UTC timestamp: $Property*"
        }

        It 'Rejects equal validity start and end timestamps' {

            $certificate = Get-TestCertificateRecord

            $certificate.ValidToUtc = $certificate.ValidFromUtc

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*validity end must follow its start*'
        }

        It 'Rejects a validity end before its start' {

            $certificate = Get-TestCertificateRecord

            $certificate.ValidToUtc = '2026-12-08T09:00:00Z'

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*validity end must follow its start*'
        }
    }

    #endregion

    #region Certificate paths

    Context 'Certificate path validation' {

        It 'Rejects invalid certificate path: <Value>' -ForEach @(
            @{ Value = '' }
            @{ Value = '/etc/ssh/ca_key' }
            @{ Value = '../alice-cert.pub' }
            @{ Value = 'certificates/../../alice-cert.pub' }
            @{ Value = 'certificates/sub/alice-cert.pub' }
            @{ Value = 'certificates\alice-cert.pub' }
            @{ Value = 'certificates/alice.pub' }
            @{ Value = 'other/alice-cert.pub' }
            @{ Value = 'certificates/.hidden-cert.pub' }
        ) {

            $certificate = Get-TestCertificateRecord

            $certificate.CertificatePath = $Value

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            { Invoke-TestRegistryImport } |
                Should -Throw '*Invalid relative certificate path*'
        }

        It 'Accepts metadata without requiring the certificate file' {

            $certificate = Get-TestCertificateRecord

            $registry = Get-TestRegistry `
                -Certificates @($certificate)

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $certificatePath = Join-Path `
                $testState.RuntimePath `
                $certificate.CertificatePath

            Test-Path -LiteralPath $certificatePath |
                Should -BeFalse

            $result = Invoke-TestRegistryImport

            $result.Certificates.Count | Should -Be 1
        }
    }

    #endregion

    #region File security

    Context 'Registry file security' {

        It 'Rejects a directory at the registry file path' {

            $runtimeParams = @{
                RuntimePath = $testState.RuntimePath
                ErrorAction = 'Stop'
            }

            & $module {
                param($Request)

                $null = Initialize-ABRuntime @Request
            } $runtimeParams


            $directoryParams = @{
                Path        = $testState.RegistryFilePath
                ItemType    = 'Directory'
                Force       = $true
                ErrorAction = 'Stop'
            }

            $null = New-Item @directoryParams

            { Invoke-TestRegistryImport } |
                Should -Throw '*must be a regular file*'
        }

        It 'Rejects unsafe Unix permissions: <Mode>' `
            -Skip:($IsWindows) -ForEach @(
                @{ Mode = 420 }
                @{ Mode = 438 }
                @{ Mode = 256 }
                @{ Mode = 448 }
            ) {

            $content = (
                '{"SchemaVersion":1,"NextSerial":1,' +
                '"Certificates":[]}'
            )

            $fixtureParams = @{
                Content = $content
                Mode    = $Mode
                Confirm = $false
            }

            Write-TestRegistryFixture @fixtureParams

            { Invoke-TestRegistryImport } |
                Should -Throw '*0600 permissions*'
        }

        It 'Rejects a symbolic link to an existing registry' `
            -Skip:($IsWindows) {

            $registry = Get-TestRegistry

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $targetPath = Join-Path `
                $testState.RegistryPath 'target.json'

            $moveParams = @{
                LiteralPath = $testState.RegistryFilePath
                Destination = $targetPath
                ErrorAction = 'Stop'
            }

            Move-Item @moveParams

            $linkParams = @{
                Path        = $testState.RegistryFilePath
                ItemType    = 'SymbolicLink'
                Target      = $targetPath
                ErrorAction = 'Stop'
            }

            $null = New-Item @linkParams

            { Invoke-TestRegistryImport } |
                Should -Throw '*must not be a symbolic link*'
        }

        It 'Rejects a dangling symbolic link' `
            -Skip:($IsWindows) {

            $registry = Get-TestRegistry

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $removeParams = @{
                LiteralPath = $testState.RegistryFilePath
                ErrorAction = 'Stop'
            }

            Remove-Item @removeParams

            $targetPath = Join-Path `
                $testState.RegistryPath 'missing.json'

            $linkParams = @{
                Path        = $testState.RegistryFilePath
                ItemType    = 'SymbolicLink'
                Target      = $targetPath
                ErrorAction = 'Stop'
            }

            $null = New-Item @linkParams

            { Invoke-TestRegistryImport } |
                Should -Throw '*must not be a symbolic link*'
        }
    }

    #endregion

    #region Read-only behaviour

    Context 'Registry directory security' -Skip:$IsWindows {

        It 'Rejects unsafe runtime directory permissions' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}' `
                -Confirm:$false

            [System.IO.File]::SetUnixFileMode(
                $testState.RuntimePath,
                [System.IO.UnixFileMode]493
            )

            try {
                { Invoke-TestRegistryImport } |
                    Should -Throw '*directories must have 0700 permissions*'
            } finally {
                [System.IO.File]::SetUnixFileMode(
                    $testState.RuntimePath,
                    [System.IO.UnixFileMode]448
                )
            }
        }

        It 'Rejects unsafe registry directory permissions' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}' `
                -Confirm:$false

            [System.IO.File]::SetUnixFileMode(
                $testState.RegistryPath,
                [System.IO.UnixFileMode]493
            )

            try {
                { Invoke-TestRegistryImport } |
                    Should -Throw '*directories must have 0700 permissions*'
            } finally {
                [System.IO.File]::SetUnixFileMode(
                    $testState.RegistryPath,
                    [System.IO.UnixFileMode]448
                )
            }
        }

        It 'Rejects a symbolic link at the runtime directory' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}' `
                -Confirm:$false

            $targetPath = $testState.RuntimePath + '-target'

            [System.IO.Directory]::Move(
                $testState.RuntimePath,
                $targetPath
            )

            try {
                $null = [System.IO.Directory]::CreateSymbolicLink(
                    $testState.RuntimePath,
                    $targetPath
                )

                { Invoke-TestRegistryImport } |
                    Should -Throw '*directories must not be symbolic links*'

            } finally {

                $link = [System.IO.DirectoryInfo]::new(
                    $testState.RuntimePath
                )

                if ($null -ne $link.LinkTarget) {
                    [System.IO.Directory]::Delete(
                        $testState.RuntimePath
                    )
                }

                [System.IO.Directory]::Move(
                    $targetPath,
                    $testState.RuntimePath
                )
            }
        }

        It 'Rejects a symbolic link at the registry directory' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}' `
                -Confirm:$false

            $targetPath = $testState.RegistryPath + '-target'

            [System.IO.Directory]::Move(
                $testState.RegistryPath,
                $targetPath
            )

            try {
                $null = [System.IO.Directory]::CreateSymbolicLink(
                    $testState.RegistryPath,
                    $targetPath
                )

                { Invoke-TestRegistryImport } |
                    Should -Throw '*directories must not be symbolic links*'

            } finally {

                $link = [System.IO.DirectoryInfo]::new(
                    $testState.RegistryPath
                )

                if ($null -ne $link.LinkTarget) {
                    [System.IO.Directory]::Delete(
                        $testState.RegistryPath
                    )
                }

                [System.IO.Directory]::Move(
                    $targetPath,
                    $testState.RegistryPath
                )
            }
        }

        It 'Does not recreate a missing registry directory' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}' `
                -Confirm:$false

            $targetPath = $testState.RegistryPath + '-target'

            [System.IO.Directory]::Move(
                $testState.RegistryPath,
                $targetPath
            )

            try {
                { Invoke-TestRegistryImport } |
                    Should -Throw '*required registry directory does not exist*'

                Test-Path -LiteralPath $testState.RegistryPath |
                    Should -BeFalse

            } finally {

                [System.IO.Directory]::Move(
                    $targetPath,
                    $testState.RegistryPath
                )
            }
        }

        It 'Does not modify unsafe directory permissions or registry content' {

            Write-TestRegistryFixture `
                -Content '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}' `
                -Confirm:$false

            $hashBefore = Get-TestRegistryHash

            [System.IO.File]::SetUnixFileMode(
                $testState.RegistryPath,
                [System.IO.UnixFileMode]493
            )

            try {
                { Invoke-TestRegistryImport } |
                    Should -Throw '*directories must have 0700 permissions*'

                $actualMode = [int](
                    [System.IO.File]::GetUnixFileMode(
                        $testState.RegistryPath
                    )
                )

                $actualMode | Should -Be 493

                Get-TestRegistryHash |
                    Should -Be $hashBefore

            } finally {

                [System.IO.File]::SetUnixFileMode(
                    $testState.RegistryPath,
                    [System.IO.UnixFileMode]448
                )
            }
        }
    }

    Context 'Read-only behaviour' {

        It 'Does not create a missing runtime' {

            { Invoke-TestRegistryImport } |
                Should -Throw '*required registry directory does not exist*'

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Does not modify a valid registry file' {

            $registry = Get-TestRegistry -Certificates @(
                (Get-TestCertificateRecord)
            )

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $hashBefore = Get-TestRegistryHash

            $null = Invoke-TestRegistryImport

            Get-TestRegistryHash |
                Should -BeExactly $hashBefore
        }

        It 'Does not modify a malformed registry file' {

            Write-TestRegistryFixture `
                -Content '{"broken":' -Confirm:$false

            $hashBefore = Get-TestRegistryHash

            { Invoke-TestRegistryImport } |
                Should -Throw '*invalid JSON*'

            Get-TestRegistryHash |
                Should -BeExactly $hashBefore
        }

        It 'Does not modify unsafe registry permissions' `
            -Skip:($IsWindows) {

            $fixtureParams = @{
                Content = '{"SchemaVersion":1,"NextSerial":1,"Certificates":[]}'
                Mode    = 420
                Confirm = $false
            }

            Write-TestRegistryFixture @fixtureParams

            { Invoke-TestRegistryImport } |
                Should -Throw '*0600 permissions*'

            $actualMode = [int](
                [System.IO.File]::GetUnixFileMode(
                    $testState.RegistryFilePath
                )
            )

            $actualMode | Should -Be 420
        }

        It 'Does not persist changes to the returned dictionary' {

            $registry = Get-TestRegistry -NextSerial 1

            Write-TestRegistryObject `
                -Registry $registry -Confirm:$false

            $result = Invoke-TestRegistryImport

            $result.NextSerial = [long]500

            $secondResult = Invoke-TestRegistryImport

            $secondResult.NextSerial | Should -Be 1
        }
    }

    #endregion

    #region Module interface

    Context 'Module interface' {

        It 'Does not export the private registry import function' {

            Test-RegistryFunctionExported |
                Should -BeFalse
        }
    }

    #endregion
}