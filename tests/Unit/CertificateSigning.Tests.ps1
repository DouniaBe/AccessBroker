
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

    $fixtureRoot = Join-Path $TestDrive 'signing-fixtures'

    $null = [System.IO.Directory]::CreateDirectory(
        $fixtureRoot,
        [System.IO.UnixFileMode]448
    )

    $fixtureCA = Join-Path $fixtureRoot 'fixture_ca'

    $fixtureUser = Join-Path $fixtureRoot 'fixture_user'

    # These disposable keys are used only for automated tests.
    # No operational CA keys or credentials are accessed.
    foreach ($keyPath in @($fixtureCA, $fixtureUser)) {

        $arguments = @(
            '-q'
            '-t'
            'ed25519'
            '-N'
            ''
            '-f'
            $keyPath
        )

        & ssh-keygen @arguments

        if ($LASTEXITCODE -ne 0) {

            throw 'Unable to generate disposable test keys.'
        }
    }

    $fingerprintParams = @{
        PublicKeyPath = "$fixtureCA.pub"
        ErrorAction   = 'Stop'
    }

    $fixtureCAFingerprint = & $module {
        param($Request)

        Get-ABPublicKeyFingerprint @Request
    } $fingerprintParams

    $fingerprintParams.PublicKeyPath = "$fixtureUser.pub"

    $fixtureUserFingerprint = & $module {
        param($Request)

        Get-ABPublicKeyFingerprint @Request
    } $fingerprintParams

    function Initialize-TestSigningState {

        $testState.Root = Join-Path `
            $TestDrive ([guid]::NewGuid().ToString())

        $null = [System.IO.Directory]::CreateDirectory(
            $testState.Root,
            [System.IO.UnixFileMode]448
        )

        $testState.Workspace = Join-Path `
            $testState.Root 'workspace'

        $null = [System.IO.Directory]::CreateDirectory(
            $testState.Workspace,
            [System.IO.UnixFileMode]448
        )

        $testState.Runtime = Join-Path `
            $testState.Root 'runtime'

        $runtimeParams = @{
            RuntimePath = $testState.Runtime
            ErrorAction = 'Stop'
        }

        $testState.Paths = & $module {
            param($Request)

            Initialize-ABRuntime @Request
        } $runtimeParams

        [System.IO.File]::Copy(
            $fixtureCA,
            $testState.Paths.CAPrivateKeyPath,
            $false
        )

        [System.IO.File]::Copy(
            "$fixtureCA.pub",
            $testState.Paths.CAPublicKeyPath,
            $false
        )

        [System.IO.File]::SetUnixFileMode(
            $testState.Paths.CAPrivateKeyPath,
            [System.IO.UnixFileMode]384
        )

        [System.IO.File]::SetUnixFileMode(
            $testState.Paths.CAPublicKeyPath,
            [System.IO.UnixFileMode]420
        )

        $testState.Source = "$fixtureUser.pub"

        $testState.Snapshot = Join-Path `
            $testState.Workspace 'request.pub'

        $testState.Certificate = Join-Path `
            $testState.Workspace 'request-cert.pub'
    }

    function Invoke-TestSnapshot {

        [CmdletBinding(SupportsShouldProcess)]
        param (

            [switch]$Simulate

        )

        if (-not $PSCmdlet.ShouldProcess(
            $testState.Workspace,
            'Run public key snapshot test'
        )) {
            return
        }

        $request = @{
            PublicKeyPath = $testState.Source
            WorkspacePath = $testState.Workspace
            Confirm       = $false
            WhatIf        = $Simulate.IsPresent
            ErrorAction   = 'Stop'
        }

        & $module {
            param($Request)

            Copy-ABSigningPublicKey @Request
        } $request
    }

    function Invoke-TestAgentCheck {

        $request = @{
            PublicKeyPath = $testState.Paths.CAPublicKeyPath
            ErrorAction   = 'Stop'
        }

        & $module {
            param($Request)

            Test-ABCAAgentIdentity @Request
        } $request
    }

    function Invoke-TestSigning {

        [CmdletBinding(SupportsShouldProcess)]
        param (

            [switch]$Simulate

        )

        if (-not $PSCmdlet.ShouldProcess(
            $testState.Workspace,
            'Run certificate signing test'
        )) {
            return
        }

        $request = @{
            RuntimePath     = $testState.Runtime
            PublicKeyPath   = $testState.Snapshot
            UserName        = 'alice'
            Principal       = 'team-a'
            Serial          = [long]100
            ValidityMinutes = 30
            Confirm         = $false
            WhatIf          = $Simulate.IsPresent
            ErrorAction     = 'Stop'
        }

        & $module {
            param($Request)

            Invoke-ABCertificateSigning @Request
        } $request
    }

    function Initialize-TestSignedCertificate {

        $null = Invoke-TestSnapshot

        $culture = [System.Globalization.CultureInfo]::InvariantCulture

        $now = [datetime]::UtcNow

        $validFrom = $now.AddTicks(
            -($now.Ticks % [timespan]::TicksPerSecond)
        )

        $validTo = $validFrom.AddMinutes(30)

        $format = "yyyyMMddHHmmss'Z'"

        $validity = (
            $validFrom.ToString($format, $culture) +
            ':' +
            $validTo.ToString($format, $culture)
        )

        $arguments = @(
            '-q'
            '-s'
            $fixtureCA
            '-I'
            'accessbroker-alice-100'
            '-n'
            'team-a'
            '-z'
            '100'
            '-V'
            $validity
            $testState.Snapshot
        )

        & ssh-keygen @arguments

        if ($LASTEXITCODE -ne 0) {

            throw 'Unable to create the certificate test fixture.'
        }

        $testState.Result = [pscustomobject]@{
            CertificatePath      = $testState.Certificate
            Serial               = [long]100
            KeyId                = 'accessbroker-alice-100'
            UserName             = 'alice'
            Principal            = 'team-a'
            PublicKeyFingerprint = $fixtureUserFingerprint
            CAFingerprint        = $fixtureCAFingerprint
            ValidFromUtc         = $validFrom
            ValidToUtc           = $validTo
            SigningMethod        = 'Fixture'
        }
    }

    function Invoke-TestCertificateValidation {

        $request = @{
            SigningResult = $testState.Result
            ErrorAction   = 'Stop'
        }

        & $module {
            param($Request)

            Test-ABSignedCertificate @Request
        } $request
    }
}

Describe 'Test-ABCAAgentIdentity' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestSigningState

        $testState.OriginalAgentSocket = $env:SSH_AUTH_SOCK
    }

    AfterEach {

        $env:SSH_AUTH_SOCK = $testState.OriginalAgentSocket
    }

    It 'returns false when the agent socket is unavailable' {

        $env:SSH_AUTH_SOCK = $null

        Invoke-TestAgentCheck | Should -BeFalse
    }

    It 'returns a Boolean when the agent socket is unavailable' {

        $env:SSH_AUTH_SOCK = $null

        $result = Invoke-TestAgentCheck

        $result.GetType().Name | Should -Be 'Boolean'
    }

    It 'returns false for an unreachable agent socket' {

        $env:SSH_AUTH_SOCK = Join-Path `
            $testState.Root 'missing-agent.sock'

        Invoke-TestAgentCheck | Should -BeFalse
    }

    It 'rejects an invalid CA public key' {

        [System.IO.File]::WriteAllText(
            $testState.Paths.CAPublicKeyPath,
            'invalid public key'
        )

        { Invoke-TestAgentCheck } | Should -Throw
    }
}

Describe 'Copy-ABSigningPublicKey' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestSigningState
    }

    Context 'Successful snapshots' {

        It 'returns the protected snapshot path' {

            Invoke-TestSnapshot |
                Should -BeExactly $testState.Snapshot
        }

        It 'preserves the original public key bytes' {

            $null = Invoke-TestSnapshot

            $sourceHash = (
                Get-FileHash -LiteralPath $testState.Source
            ).Hash

            $snapshotHash = (
                Get-FileHash -LiteralPath $testState.Snapshot
            ).Hash

            $snapshotHash | Should -BeExactly $sourceHash
        }

        It 'creates the snapshot with 0600 permissions' {

            $null = Invoke-TestSnapshot

            [int][System.IO.File]::GetUnixFileMode(
                $testState.Snapshot
            ) | Should -Be 384
        }

        It 'does not modify the source file' {

            $hashBefore = (
                Get-FileHash -LiteralPath $testState.Source
            ).Hash

            $null = Invoke-TestSnapshot

            (
                Get-FileHash -LiteralPath $testState.Source
            ).Hash | Should -BeExactly $hashBefore
        }

        It 'returns exactly one output object' {

            @(Invoke-TestSnapshot).Count | Should -Be 1
        }
    }

    Context 'Invalid input and unsafe storage' {

        It 'rejects a missing source file' {

            $testState.Source = Join-Path `
                $testState.Root 'missing.pub'

            { Invoke-TestSnapshot } | Should -Throw
        }

        It 'rejects a directory as the source' {

            $testState.Source = $testState.Root

            { Invoke-TestSnapshot } |
                Should -Throw '*regular file*'
        }

        It 'rejects an empty source file' {

            $testState.Source = Join-Path `
                $testState.Root 'empty.pub'

            [System.IO.File]::WriteAllText(
                $testState.Source,
                ''
            )

            { Invoke-TestSnapshot } |
                Should -Throw '*invalid file size*'
        }

        It 'rejects an oversized public key' {

            $testState.Source = Join-Path `
                $testState.Root 'oversized.pub'

            [System.IO.File]::WriteAllBytes(
                $testState.Source,
                [byte[]]::new(65537)
            )

            { Invoke-TestSnapshot } |
                Should -Throw '*invalid file size*'
        }

        It 'rejects a symbolic link as the source' {

            $linkPath = Join-Path `
                $testState.Root 'linked.pub'

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $testState.Source
            )

            $testState.Source = $linkPath

            { Invoke-TestSnapshot } |
                Should -Throw '*regular file*'
        }

        It 'rejects an insecure workspace' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Workspace,
                [System.IO.UnixFileMode]493
            )

            { Invoke-TestSnapshot } |
                Should -Throw '*0700 permissions*'
        }

        It 'rejects a missing workspace' {

            $testState.Workspace = Join-Path `
                $testState.Root 'missing-workspace'

            { Invoke-TestSnapshot } | Should -Throw
        }

        It 'removes an invalid public key snapshot' {

            $testState.Source = Join-Path `
                $testState.Root 'invalid.pub'

            [System.IO.File]::WriteAllText(
                $testState.Source,
                'invalid public key'
            )

            { Invoke-TestSnapshot } | Should -Throw

            Test-Path -LiteralPath $testState.Snapshot |
                Should -BeFalse
        }

        It 'does not overwrite an existing snapshot' {

            [System.IO.File]::WriteAllText(
                $testState.Snapshot,
                'existing snapshot'
            )

            { Invoke-TestSnapshot } | Should -Throw

            [System.IO.File]::ReadAllText(
                $testState.Snapshot
            ) | Should -BeExactly 'existing snapshot'
        }

        It 'does not overwrite a symbolic link target' {

            $target = Join-Path `
                $testState.Root 'protected-target.pub'

            [System.IO.File]::WriteAllText(
                $target,
                'protected target'
            )

            $null = [System.IO.File]::CreateSymbolicLink(
                $testState.Snapshot,
                $target
            )

            { Invoke-TestSnapshot } | Should -Throw

            [System.IO.File]::ReadAllText($target) |
                Should -BeExactly 'protected target'
        }
    }

    Context 'WhatIf' {

        It 'does not create a snapshot in WhatIf mode' {

            @(Invoke-TestSnapshot -Simulate).Count |
                Should -Be 0

            Test-Path -LiteralPath $testState.Snapshot |
                Should -BeFalse
        }
    }
}

Describe 'Invoke-ABCertificateSigning' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestSigningState

        $null = Invoke-TestSnapshot

        Mock -CommandName Test-ABCAAgentIdentity `
            -ModuleName AccessBroker `
            -MockWith { $false }
    }

    Context 'Signing protection' {

        It 'rejects an unencrypted CA private key' {

            { Invoke-TestSigning } |
                Should -Throw '*private key must be encrypted*'
        }

        It 'rejects an insecure private key' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Paths.CAPrivateKeyPath,
                [System.IO.UnixFileMode]420
            )

            { Invoke-TestSigning } |
                Should -Throw '*0600 permissions*'
        }

        It 'rejects an insecure signing snapshot' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Snapshot,
                [System.IO.UnixFileMode]420
            )

            { Invoke-TestSigning } |
                Should -Throw '*0600 permissions*'
        }

        It 'rejects an insecure signing workspace' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Workspace,
                [System.IO.UnixFileMode]493
            )

            { Invoke-TestSigning } |
                Should -Throw '*0700 permissions*'
        }

        It 'rejects an insecure CA directory' {

            [System.IO.File]::SetUnixFileMode(
                $testState.Paths.CAPath,
                [System.IO.UnixFileMode]493
            )

            { Invoke-TestSigning } |
                Should -Throw '*0700 permissions*'
        }

        It 'rejects an existing certificate without overwriting it' {

            [System.IO.File]::WriteAllText(
                $testState.Certificate,
                'existing certificate'
            )

            { Invoke-TestSigning } |
                Should -Throw '*output already exists*'

            [System.IO.File]::ReadAllText(
                $testState.Certificate
            ) | Should -BeExactly 'existing certificate'
        }

        It 'rejects a noninteractive signing session' {

            Mock -CommandName Test-ABPrivateKeyEncryption `
                -ModuleName AccessBroker `
                -MockWith { $true }

            Mock -CommandName Test-ABInteractiveSession `
                -ModuleName AccessBroker `
                -MockWith { $false }

            { Invoke-TestSigning } |
                Should -Throw '*requires an interactive session*'

            Test-Path -LiteralPath $testState.Certificate |
                Should -BeFalse
        }
    }

    Context 'WhatIf' {

        It 'returns no certificate result in WhatIf mode' {

            @(Invoke-TestSigning -Simulate).Count |
                Should -Be 0
        }

        It 'does not create a certificate in WhatIf mode' {

            $null = Invoke-TestSigning -Simulate

            Test-Path -LiteralPath $testState.Certificate |
                Should -BeFalse
        }

        It 'does not inspect the agent in WhatIf mode' {

            $null = Invoke-TestSigning -Simulate

            Should -Invoke `
                -CommandName Test-ABCAAgentIdentity `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }
}

Describe 'Test-ABSignedCertificate' -Skip:$IsWindows {

    BeforeEach {

        Initialize-TestSigningState

        Initialize-TestSignedCertificate
    }

    Context 'Valid certificate metadata' {

        It 'accepts a matching real OpenSSH certificate' {

            Invoke-TestCertificateValidation |
                Should -BeTrue
        }

        It 'returns a Boolean result' {

            $result = Invoke-TestCertificateValidation

            $result.GetType().Name | Should -Be 'Boolean'
        }

        It 'does not modify the certificate file' {

            $hashBefore = (
                Get-FileHash -LiteralPath $testState.Certificate
            ).Hash

            $null = Invoke-TestCertificateValidation

            (
                Get-FileHash -LiteralPath $testState.Certificate
            ).Hash | Should -BeExactly $hashBefore
        }
    }

    Context 'Metadata mismatches' {

        It 'rejects an unexpected public key fingerprint' {

            $testState.Result.PublicKeyFingerprint =
                $fixtureCAFingerprint

            { Invoke-TestCertificateValidation } |
                Should -Throw '*public key fingerprint does not match*'
        }

        It 'rejects an unexpected CA fingerprint' {

            $testState.Result.CAFingerprint =
                $fixtureUserFingerprint

            { Invoke-TestCertificateValidation } |
                Should -Throw '*CA fingerprint does not match*'
        }

        It 'rejects an unexpected serial number' {

            $testState.Result.Serial = [long]101

            { Invoke-TestCertificateValidation } |
                Should -Throw '*serial does not match*'
        }

        It 'rejects an unexpected Key ID' {

            $testState.Result.KeyId = 'unexpected-key-id'

            { Invoke-TestCertificateValidation } |
                Should -Throw '*Key ID does not match*'
        }

        It 'rejects an unexpected principal' {

            $testState.Result.Principal = 'team-b'

            { Invoke-TestCertificateValidation } |
                Should -Throw '*principal does not match*'
        }

        It 'rejects a principal with different casing' {

            $testState.Result.Principal = 'Team-A'

            { Invoke-TestCertificateValidation } |
                Should -Throw '*principal does not match*'
        }

        It 'rejects an unexpected validity start' {

            $testState.Result.ValidFromUtc =
                $testState.Result.ValidFromUtc.AddSeconds(1)

            { Invoke-TestCertificateValidation } |
                Should -Throw '*validity interval does not match*'
        }

        It 'rejects an unexpected validity end' {

            $testState.Result.ValidToUtc =
                $testState.Result.ValidToUtc.AddMinutes(1)

            { Invoke-TestCertificateValidation } |
                Should -Throw '*validity interval does not match*'
        }
    }

    Context 'Invalid certificate files' {

        It 'rejects a missing certificate file' {

            $testState.Result.CertificatePath = Join-Path `
                $testState.Root 'missing-cert.pub'

            { Invoke-TestCertificateValidation } |
                Should -Throw
        }

        It 'rejects an empty certificate file' {

            [System.IO.File]::WriteAllText(
                $testState.Certificate,
                ''
            )

            { Invoke-TestCertificateValidation } |
                Should -Throw '*invalid file size*'
        }

        It 'rejects malformed certificate content' {

            [System.IO.File]::WriteAllText(
                $testState.Certificate,
                'invalid certificate'
            )

            { Invoke-TestCertificateValidation } |
                Should -Throw '*inspection failed*'
        }

        It 'rejects an ordinary public key' {

            $testState.Result.CertificatePath =
                $testState.Source

            { Invoke-TestCertificateValidation } |
                Should -Throw
        }

        It 'rejects a symbolic link to a certificate' {

            $linkPath = Join-Path `
                $testState.Root 'linked-cert.pub'

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $testState.Certificate
            )

            $testState.Result.CertificatePath = $linkPath

            { Invoke-TestCertificateValidation } |
                Should -Throw '*regular file*'
        }
    }
}

Describe 'Certificate signing module interface' {

    It 'keeps all signing helpers private' {

        $exportedNames = @(
            Get-Command -Module AccessBroker |
                Select-Object -ExpandProperty Name
        )

        foreach ($functionName in @(
            'Test-ABCAAgentIdentity'
            'Copy-ABSigningPublicKey'
            'Invoke-ABCertificateSigning'
            'Test-ABSignedCertificate'
        )) {

            $exportedNames |
                Should -Not -Contain $functionName
        }
    }
}
