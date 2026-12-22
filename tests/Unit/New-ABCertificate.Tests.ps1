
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

    function Get-TestCertificateFile {

        $request = @{
            LiteralPath = $testState.Paths.CertificatesPath
            Filter      = '*-cert.pub'
            File        = $true
            Force       = $true
            ErrorAction = 'Stop'
        }

        Get-ChildItem @request
    }

    function Get-TestIssuanceWorkspace {

        $request = @{
            LiteralPath = $testState.Paths.CertificatesPath
            Filter      = '.issuance-*'
            Directory   = $true
            Force       = $true
            ErrorAction = 'Stop'
        }

        Get-ChildItem @request
    }

    function Get-TestRegistryHash {

        $request = @{
            LiteralPath = $testState.Paths.RegistryFilePath
            Algorithm   = 'SHA256'
            ErrorAction = 'Stop'
        }

        (Get-FileHash @request).Hash
    }
}

Describe 'New-ABCertificate' -Skip:$IsWindows {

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

        $testState.PublicKeyPath = Join-Path `
            $testState.Runtime 'alice.pub'

        [System.IO.File]::WriteAllText(
            $testState.PublicKeyPath,
            'Synthetic public key fixture'
        )

        $testState.Request = @{
            UserName        = 'alice'
            PublicKeyPath   = $testState.PublicKeyPath
            Principal       = 'team-a'
            Group           = 'group-a'
            ValidityMinutes = 30
            RuntimePath     = $testState.Runtime
            Confirm         = $false
            ErrorAction     = 'Stop'
        }

        Mock -CommandName Copy-ABSigningPublicKey `
            -ModuleName AccessBroker `
            -MockWith {

                $snapshotPath = Join-Path `
                    $WorkspacePath 'request.pub'

                [System.IO.File]::Copy(
                    $PublicKeyPath,
                    $snapshotPath,
                    $false
                )

                [System.IO.File]::SetUnixFileMode(
                    $snapshotPath,
                    [System.IO.UnixFileMode]384
                )

                return $snapshotPath
            }

        Mock -CommandName Test-ABCertificateRequest `
            -ModuleName AccessBroker `
            -MockWith {

                [pscustomobject]@{
                    IsAuthorized         = $true
                    UserName             = $UserName
                    PublicKeyFingerprint = (
                        'SHA256:' + ('A' * 43)
                    )
                    Group                = $Group
                    Principal            = $Principal
                    ValidityMinutes      = $ValidityMinutes
                    MaxValidityMinutes   = 60
                    AuthorizedAccounts   = @('accessuser')
                }
            }

        Mock -CommandName Invoke-ABCertificateSigning `
            -ModuleName AccessBroker `
            -MockWith {

                $certificatePath = Join-Path `
                    (Split-Path -Parent $PublicKeyPath) `
                    'request-cert.pub'

                [System.IO.File]::WriteAllText(
                    $certificatePath,
                    'Synthetic signed certificate fixture'
                )

                [System.IO.File]::SetUnixFileMode(
                    $certificatePath,
                    [System.IO.UnixFileMode]384
                )

                $now = [datetime]::UtcNow

                $validFrom = $now.AddTicks(
                    -($now.Ticks % [timespan]::TicksPerSecond)
                )

                [pscustomobject]@{
                    CertificatePath      = $certificatePath
                    Serial               = [long]$Serial
                    KeyId                = "accessbroker-$UserName-$Serial"
                    UserName             = $UserName
                    Principal            = $Principal
                    PublicKeyFingerprint = (
                        'SHA256:' + ('A' * 43)
                    )
                    CAFingerprint        = (
                        'SHA256:' + ('B' * 42) + 'A'
                    )
                    ValidFromUtc         = $validFrom
                    ValidToUtc           = $validFrom.AddMinutes(
                        $ValidityMinutes
                    )
                    SigningMethod        = 'Agent'
                }
            }

        Mock -CommandName Test-ABSignedCertificate `
            -ModuleName AccessBroker `
            -MockWith {

                return $true
            }

        Mock -CommandName Write-ABLogEvent `
            -ModuleName AccessBroker `
            -MockWith {
            }
    }

    Context 'Successful certificate issuance' {

        It 'returns one structured certificate result' {

            $request = $testState.Request

            $results = @(New-ABCertificate @request)

            $results.Count | Should -Be 1

            $results[0] |
                Should -BeOfType ([pscustomobject])
        }

        It 'returns the reserved certificate serial' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            $result.Serial | Should -Be 1

            $result.Serial.GetType().Name |
                Should -Be 'Int64'
        }

        It 'returns the requested identity and principal' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            $result.UserName | Should -BeExactly 'alice'

            $result.Principal | Should -BeExactly 'team-a'

            $result.Group | Should -BeExactly 'group-a'
        }

        It 'returns the expected key identifier' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            $result.KeyId |
                Should -BeExactly 'accessbroker-alice-1'
        }

        It 'returns the signing method' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            $result.SigningMethod |
                Should -BeExactly 'Agent'
        }

        It 'returns the requested validity duration' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            (
                $result.ValidToUtc -
                $result.ValidFromUtc
            ).TotalMinutes | Should -Be 30
        }

        It 'publishes the certificate in the runtime certificate directory' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            $expectedPath = Join-Path `
                $testState.Paths.CertificatesPath `
                'alice-1-cert.pub'

            $result.CertificatePath |
                Should -BeExactly $expectedPath

            Test-Path -LiteralPath $expectedPath |
                Should -BeTrue
        }

        It 'publishes the certificate with 0600 permissions' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            [int][System.IO.File]::GetUnixFileMode(
                $result.CertificatePath
            ) | Should -Be 384
        }

        It 'registers the published certificate' {

            $request = $testState.Request

            $result = New-ABCertificate @request

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 1

            $registry.Certificates[0].Serial |
                Should -Be $result.Serial

            $registry.Certificates[0].CertificatePath |
                Should -BeExactly 'certificates/alice-1-cert.pub'
        }

        It 'advances the serial counter exactly once' {

            $request = $testState.Request

            $null = New-ABCertificate @request

            (Get-TestRegistry).NextSerial | Should -Be 2
        }

        It 'removes the temporary issuance workspace' {

            $request = $testState.Request

            $null = New-ABCertificate @request

            @(Get-TestIssuanceWorkspace).Count |
                Should -Be 0
        }

        It 'preserves the original public key file' {

            $before = (
                Get-FileHash -LiteralPath $testState.PublicKeyPath
            ).Hash

            $request = $testState.Request

            $null = New-ABCertificate @request

            $after = (
                Get-FileHash -LiteralPath $testState.PublicKeyPath
            ).Hash

            $after | Should -BeExactly $before
        }

        It 'supports multiple successive certificate requests' {

            $request = $testState.Request

            $first = New-ABCertificate @request

            $second = New-ABCertificate @request

            $first.Serial | Should -Be 1

            $second.Serial | Should -Be 2

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 2

            $registry.NextSerial | Should -Be 3

            @(Get-TestCertificateFile).Count |
                Should -Be 2
        }
    }

    Context 'Policy authorization' {

        It 'uses the protected snapshot for policy authorization' {

            $request = $testState.Request

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    (Split-Path -Leaf $PublicKeyPath) -eq
                        'request.pub'
                }
        }

        It 'uses the protected snapshot for signing' {

            $request = $testState.Request

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    (Split-Path -Leaf $PublicKeyPath) -eq
                        'request.pub'
                }
        }

        It 'uses the runtime policy path by default' {

            $request = $testState.Request

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    (Split-Path -Leaf $PolicyPath) -eq
                        'policy.psd1'
                }
        }

        It 'supports an explicitly supplied policy path' {

            $request = $testState.Request

            $request.PolicyPath = Join-Path `
                $testState.Runtime 'custom-policy.psd1'

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    (Split-Path -Leaf $PolicyPath) -eq
                        'custom-policy.psd1'
                }
        }

        It 'rejects an unauthorized request before serial reservation' {

            Mock -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated policy rejection.'
                }

            $before = Get-TestRegistryHash

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*Simulated policy rejection*'

            Get-TestRegistryHash | Should -BeExactly $before

            (Get-TestRegistry).NextSerial | Should -Be 1
        }

        It 'does not sign an unauthorized request' {

            Mock -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated policy rejection.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'rejects a false authorization result' {

            Mock -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -MockWith {

                    [pscustomobject]@{
                        IsAuthorized = $false
                    }
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*not authorized*'

            (Get-TestRegistry).NextSerial | Should -Be 1
        }

        It 'cleans the workspace after policy rejection' {

            Mock -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated policy rejection.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            @(Get-TestIssuanceWorkspace).Count |
                Should -Be 0

            @(Get-TestCertificateFile).Count |
                Should -Be 0
        }
    }

    Context 'Input and runtime validation' {

        It 'rejects fractional validity values' {

            $request = $testState.Request

            $request.ValidityMinutes = 30.5

            {
                New-ABCertificate @request
            } | Should -Throw '*positive integer*'

            (Get-TestRegistry).NextSerial | Should -Be 1
        }

        It 'rejects string validity values' {

            $request = $testState.Request

            $request.ValidityMinutes = '30'

            {
                New-ABCertificate @request
            } | Should -Throw '*positive integer*'
        }

        It 'rejects zero validity' {

            $request = $testState.Request

            $request.ValidityMinutes = 0

            {
                New-ABCertificate @request
            } | Should -Throw '*positive integer*'
        }

        It 'rejects negative validity' {

            $request = $testState.Request

            $request.ValidityMinutes = -30

            {
                New-ABCertificate @request
            } | Should -Throw '*positive integer*'
        }

        It 'rejects unsafe requester identifiers' {

            $request = $testState.Request

            $request.UserName = '../alice'

            {
                New-ABCertificate @request
            } | Should -Throw
        }

        It 'rejects a missing certificate registry' {

            [System.IO.File]::Delete(
                $testState.Paths.RegistryFilePath
            )

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            Test-Path -LiteralPath `
                $testState.Paths.RegistryFilePath |
                Should -BeFalse
        }

        It 'rejects an insecure certificate directory' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Paths.CertificatesPath,
                [System.IO.UnixFileMode]493
            )

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*0700 permissions*'

            (Get-TestRegistry).NextSerial | Should -Be 1
        }

        It 'does not reserve a serial after a snapshot failure' {

            Mock -CommandName Copy-ABSigningPublicKey `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated snapshot failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*Simulated snapshot failure*'

            (Get-TestRegistry).NextSerial | Should -Be 1

            @(Get-TestIssuanceWorkspace).Count |
                Should -Be 0
        }
    }

    Context 'Signing and certificate validation failures' {

        It 'preserves a consumed serial after signing failure' {

            Mock -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated signing failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*Simulated signing failure*'

            $registry = Get-TestRegistry

            $registry.NextSerial | Should -Be 2

            $registry.Certificates.Count | Should -Be 0
        }

        It 'cleans the workspace after signing failure' {

            Mock -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated signing failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            @(Get-TestIssuanceWorkspace).Count |
                Should -Be 0

            @(Get-TestCertificateFile).Count |
                Should -Be 0
        }

        It 'rejects a certificate that fails validation' {

            Mock -CommandName Test-ABSignedCertificate `
                -ModuleName AccessBroker `
                -MockWith {

                    return $false
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*validation failed*'

            (Get-TestRegistry).Certificates.Count |
                Should -Be 0

            @(Get-TestCertificateFile).Count |
                Should -Be 0
        }

        It 'rejects a certificate validation exception' {

            Mock -CommandName Test-ABSignedCertificate `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated certificate inspection failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*inspection failure*'

            @(Get-TestIssuanceWorkspace).Count |
                Should -Be 0
        }

        It 'rejects a signed key that differs from the authorized key' {

            Mock -CommandName Test-ABCertificateRequest `
                -ModuleName AccessBroker `
                -MockWith {

                    [pscustomobject]@{
                        IsAuthorized         = $true
                        PublicKeyFingerprint = (
                            'SHA256:' + ('B' * 42) + 'A'
                        )
                    }
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*does not match the authorized key*'

            (Get-TestRegistry).Certificates.Count |
                Should -Be 0
        }
    }

    Context 'Publication and registration failures' {

        It 'never overwrites an existing destination certificate' {

            $destination = Join-Path `
                $testState.Paths.CertificatesPath `
                'alice-1-cert.pub'

            [System.IO.File]::WriteAllText(
                $destination,
                'Existing certificate'
            )

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*destination certificate already exists*'

            [System.IO.File]::ReadAllText($destination) |
                Should -BeExactly 'Existing certificate'

            (Get-TestRegistry).Certificates.Count |
                Should -Be 0
        }

        It 'rejects a symbolic link at the destination' {

            $destination = Join-Path `
                $testState.Paths.CertificatesPath `
                'alice-1-cert.pub'

            $target = Join-Path `
                $testState.Runtime 'protected-target.pub'

            [System.IO.File]::WriteAllText(
                $target,
                'Protected target'
            )

            $null = [System.IO.File]::CreateSymbolicLink(
                $destination,
                $target
            )

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            [System.IO.File]::ReadAllText($target) |
                Should -BeExactly 'Protected target'

            (Get-TestRegistry).Certificates.Count |
                Should -Be 0
        }

        It 'removes the published certificate when registration fails' {

            Mock -CommandName Register-ABCertificate `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated registration failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*Simulated registration failure*'

            @(Get-TestCertificateFile).Count |
                Should -Be 0

            (Get-TestRegistry).Certificates.Count |
                Should -Be 0
        }

        It 'preserves the consumed serial when registration fails' {

            Mock -CommandName Register-ABCertificate `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated registration failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            (Get-TestRegistry).NextSerial | Should -Be 2
        }

        It 'preserves previously issued certificates after a later failure' {

            $request = $testState.Request

            $first = New-ABCertificate @request

            $before = (
                Get-FileHash -LiteralPath $first.CertificatePath
            ).Hash

            Mock -CommandName Register-ABCertificate `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated registration failure.'
                }

            {
                New-ABCertificate @request
            } | Should -Throw

            $registry = Get-TestRegistry

            $registry.Certificates.Count | Should -Be 1

            $registry.Certificates[0].Serial | Should -Be 1

            $registry.NextSerial | Should -Be 3

            (
                Get-FileHash -LiteralPath $first.CertificatePath
            ).Hash | Should -BeExactly $before

            @(Get-TestCertificateFile).Count |
                Should -Be 1
        }
    }

    Context 'Logging' {

        It 'logs successful certificate issuance exactly once' {

            $request = $testState.Request

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $EventType -eq 'CertificateIssued'
                }
        }

        It 'logs a failed certificate issuance' {

            Mock -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated signing failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $EventType -eq 'CertificateIssuanceFailed'
                }
        }

        It 'does not log success after a signing failure' {

            Mock -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated signing failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $EventType -eq 'CertificateIssued'
                }
        }

        It 'preserves a successfully issued certificate when logging fails' {

            Mock -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Simulated logging failure.'
                }

            $request = $testState.Request

            $result = New-ABCertificate @request

            Test-Path -LiteralPath $result.CertificatePath |
                Should -BeTrue

            (Get-TestRegistry).Certificates.Count |
                Should -Be 1
        }

        It 'preserves the original error when failure logging also fails' {

            Mock -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Original signing failure.'
                }

            Mock -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -MockWith {

                    throw 'Secondary logging failure.'
                }

            $request = $testState.Request

            {
                New-ABCertificate @request
            } | Should -Throw '*Original signing failure*'
        }
    }

    Context 'WhatIf' {

        It 'does not modify the registry in WhatIf mode' {

            $before = Get-TestRegistryHash

            $request = $testState.Request

            $request.WhatIf = $true

            $null = New-ABCertificate @request

            Get-TestRegistryHash | Should -BeExactly $before
        }

        It 'does not create an issuance workspace in WhatIf mode' {

            $request = $testState.Request

            $request.WhatIf = $true

            $null = New-ABCertificate @request

            @(Get-TestIssuanceWorkspace).Count |
                Should -Be 0

            @(Get-TestCertificateFile).Count |
                Should -Be 0
        }

        It 'does not sign a certificate in WhatIf mode' {

            $request = $testState.Request

            $request.WhatIf = $true

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Invoke-ABCertificateSigning `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'does not write log events in WhatIf mode' {

            $request = $testState.Request

            $request.WhatIf = $true

            $null = New-ABCertificate @request

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'returns no certificate result in WhatIf mode' {

            $request = $testState.Request

            $request.WhatIf = $true

            @(New-ABCertificate @request).Count |
                Should -Be 0
        }
    }
}

Describe 'New-ABCertificate module interface' {

    It 'exports New-ABCertificate as a public function' {

        $exportedNames = @(
            Get-Command -Module AccessBroker |
                Select-Object -ExpandProperty Name
        )

        $exportedNames |
            Should -Contain 'New-ABCertificate'
    }

    It 'supports WhatIf and Confirm' {

        $command = Get-Command -Name New-ABCertificate

        $command.Parameters.ContainsKey('WhatIf') |
            Should -BeTrue

        $command.Parameters.ContainsKey('Confirm') |
            Should -BeTrue
    }
}
