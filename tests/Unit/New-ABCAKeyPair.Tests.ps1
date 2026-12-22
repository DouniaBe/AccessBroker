BeforeAll {
    $projectRoot = Join-Path $PSScriptRoot '../..'

    $manifestPath = Join-Path $projectRoot `
        'src/AccessBroker/AccessBroker.psd1'

    $moduleParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @moduleParams

    $testState = @{
        PrivateMode   = [System.IO.UnixFileMode]384
        DirectoryMode = [System.IO.UnixFileMode]448
        PublicMode    = [System.IO.UnixFileMode]420
    }

    #region Test helpers

    function Invoke-TestCAGeneration {
        param (
            [Parameter(Mandatory)]
            [string]$Path,

            [switch]$Simulate
        )

        $requestParams = @{
            RuntimePath = $Path
            WhatIf      = $Simulate.IsPresent
            Confirm     = $false
            ErrorAction = 'Stop'
        }

        & $module {
            param ($Request)
            New-ABCAKeyPair @Request
        } $requestParams
    }

    function Get-TestCAPath {
        param (
            [Parameter(Mandatory)]
            [string]$Path
        )

        $requestParams = @{
            RuntimePath = $Path
        }

        & $module {
            param ($Request)
            Get-ABRuntimePaths @Request
        } $requestParams
    }

    function Initialize-TestRuntime {
        param (
            [Parameter(Mandatory)]
            [string]$Path
        )

        $requestParams = @{
            RuntimePath = $Path
        }

        & $module {
            param ($Request)
            Initialize-ABRuntime @Request
        } $requestParams
    }

    function Get-TestTemporaryDirectory {
        param (
            [Parameter(Mandatory)]
            [string]$Path
        )

        $paths = Get-TestCAPath -Path $Path

        $childParams = @{
            LiteralPath = $paths.CAPath
            Directory   = $true
            Force       = $true
            Filter      = '.ca-generation-*'
            ErrorAction = 'Stop'
        }

        Get-ChildItem @childParams
    }

    #endregion

    #region Prepare genuine OpenSSH fixtures

    $commandParams = @{
        Name        = 'ssh-keygen'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $realKeygen = Get-Command @commandParams |
        Select-Object -First 1

    $fixtureDirectory = Join-Path $TestDrive 'fixtures'

    $null = [System.IO.Directory]::CreateDirectory(
        $fixtureDirectory,
        $testState.DirectoryMode
    )

    $encryptedFixture = Join-Path $fixtureDirectory 'encrypted_key'
    $unencryptedFixture = Join-Path $fixtureDirectory 'unencrypted_key'
    $differentFixture = Join-Path $fixtureDirectory 'different_key'
    $rsaFixture = Join-Path $fixtureDirectory 'rsa_key'

    # This public test-only value never protects operational keys.
    $fixtureProtection = 'AccessBroker-Test-Only'

    $fixtureDefinitions = @(
        @{
            Path       = $encryptedFixture
            KeyType    = 'ed25519'
            Protection = $fixtureProtection
        }
        @{
            Path       = $unencryptedFixture
            KeyType    = 'ed25519'
            Protection = ''
        }
        @{
            Path       = $differentFixture
            KeyType    = 'ed25519'
            Protection = $fixtureProtection
        }
        @{
            Path       = $rsaFixture
            KeyType    = 'rsa'
            Protection = $fixtureProtection
        }
    )

    foreach ($fixture in $fixtureDefinitions) {
        $keyArguments = @(
            '-q'
            '-t'
            $fixture.KeyType
            '-Z'
            'aes256-ctr'
            '-a'
            '16'
            '-N'
            $fixture.Protection
            '-f'
            $fixture.Path
        )

        $null = & $realKeygen.Source @keyArguments 2>&1

        if ($LASTEXITCODE -ne 0) {
            throw 'Could not generate an OpenSSH test fixture.'
        }
    }

    $fingerprintArguments = @(
        '-l'
        '-E'
        'sha256'
        '-f'
        "$encryptedFixture.pub"
    )

    $fingerprintOutput = & $realKeygen.Source @fingerprintArguments

    if ($LASTEXITCODE -ne 0) {
        throw 'Could not calculate the fixture fingerprint.'
    }

    $testState.ExpectedFingerprint = (
        $fingerprintOutput -split '\s+'
    )[1]

    $testState.EncryptedFixture = $encryptedFixture

    #endregion

    #region Simulated OpenSSH executable

    $fakeKeygen = Join-Path $fixtureDirectory 'fake-keygen'

    $fakeContent = @'
#!/bin/sh
set -eu

# Record native calls to verify execution behavior.
printf '%s\n' "${1:-unknown}" >> "$AB_TEST_CA_TRACE"

# Fingerprint validation uses genuine OpenSSH.
if [ "${1:-}" = "-l" ]; then
    exec "$AB_TEST_REAL_KEYGEN" "$@"
fi

# Simulate interactive public key derivation.
if [ "${1:-}" = "-y" ]; then
    if [ "$#" -ne 3 ]; then
        exit 2
    fi

    if [ "$2" != "-f" ] || [ ! -f "$3" ]; then
        exit 2
    fi

    if ! cmp -s "$3" "$AB_TEST_CA_FIXTURE"; then
        exit 2
    fi

    case "${AB_TEST_CA_MODE:-encrypted}" in
        encrypted|mismatch|publication-conflict)
            cat "$AB_TEST_CA_FIXTURE.pub"
            ;;
        derivation-failure)
            exit 255
            ;;
        malformed-derived)
            printf '%s\n' 'invalid public key response'
            ;;
        wrong-type)
            cat "$AB_TEST_CA_RSA.pub"
            ;;
        *)
            exit 2
            ;;
    esac

    exit 0
fi

# Locate the requested temporary key destination.
destination=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        -f)
            destination="$2"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done

if [ -z "$destination" ]; then
    exit 2
fi

# Copy genuine fixtures instead of prompting for passphrases.
case "${AB_TEST_CA_MODE:-encrypted}" in
    encrypted|derivation-failure|malformed-derived|wrong-type)
        cp "$AB_TEST_CA_FIXTURE" "$destination"
        cp "$AB_TEST_CA_FIXTURE.pub" "$destination.pub"
        ;;
    mismatch)
        cp "$AB_TEST_CA_FIXTURE" "$destination"
        cp "$AB_TEST_CA_DIFFERENT.pub" "$destination.pub"
        ;;
    unencrypted)
        cp "$AB_TEST_CA_UNENCRYPTED" "$destination"
        cp "$AB_TEST_CA_UNENCRYPTED.pub" "$destination.pub"
        ;;
    missing-public)
        cp "$AB_TEST_CA_FIXTURE" "$destination"
        ;;
    failure)
        cp "$AB_TEST_CA_FIXTURE" "$destination"
        exit 1
        ;;
    publication-conflict)
        cp "$AB_TEST_CA_FIXTURE" "$destination"
        cp "$AB_TEST_CA_FIXTURE.pub" "$destination.pub"

        # Inject a destination conflict after the initial
        # existence checks but before key publication.
        ca_directory="$(dirname "$(dirname "$destination")")"
        cp "$AB_TEST_CA_DIFFERENT.pub" "$ca_directory/ca_key.pub"
        ;;
    *)
        exit 2
        ;;
esac
'@

    $fakeParams = @{
        LiteralPath = $fakeKeygen
        Value       = $fakeContent
        Encoding    = 'utf8'
        ErrorAction = 'Stop'
    }

    Set-Content @fakeParams

    [System.IO.File]::SetUnixFileMode(
        $fakeKeygen,
        $testState.DirectoryMode
    )

    $testState.FakeKeygen = $fakeKeygen

    #endregion

    #region Preserve process environment

    $environmentNames = @(
        'AB_TEST_REAL_KEYGEN'
        'AB_TEST_CA_FIXTURE'
        'AB_TEST_CA_UNENCRYPTED'
        'AB_TEST_CA_DIFFERENT'
        'AB_TEST_CA_RSA'
        'AB_TEST_CA_MODE'
        'AB_TEST_CA_TRACE'
    )

    $testState.OriginalEnvironment = @{}

    foreach ($environmentName in $environmentNames) {
        $testState.OriginalEnvironment[$environmentName] = (
            [Environment]::GetEnvironmentVariable(
                $environmentName,
                [EnvironmentVariableTarget]::Process
            )
        )
    }

    $env:AB_TEST_REAL_KEYGEN = $realKeygen.Source
    $env:AB_TEST_CA_FIXTURE = $encryptedFixture
    $env:AB_TEST_CA_UNENCRYPTED = $unencryptedFixture
    $env:AB_TEST_CA_DIFFERENT = $differentFixture
    $env:AB_TEST_CA_RSA = $rsaFixture

    #endregion
}


Describe 'New-ABCAKeyPair' {

    BeforeEach {
        $testState.RuntimePath = Join-Path `
            -Path $TestDrive `
            -ChildPath ([guid]::NewGuid().ToString())

        $testState.TracePath = Join-Path `
            -Path $TestDrive `
            -ChildPath ('trace-{0}.txt' -f [guid]::NewGuid())

        $env:AB_TEST_CA_MODE = 'encrypted'
        $env:AB_TEST_CA_TRACE = $testState.TracePath

        # Prevent real interactive prompts during automated tests.
        Mock Test-ABInteractiveSession `
            -ModuleName AccessBroker `
            -MockWith {
                return $true
            }

        Mock -CommandName Get-Command `
            -ModuleName AccessBroker `
            -ParameterFilter {
                $Name -eq 'ssh-keygen' -and
                $CommandType -eq 'Application'
            } `
            -MockWith {
                [pscustomobject]@{
                    Source = $testState.FakeKeygen
                }
            }
    }


    Context 'Successful CA generation' {

        It 'Creates the CA private key' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $result.PrivateKeyPath |
                Should -BeTrue
        }

        It 'Creates the CA public key' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $result.PublicKeyPath |
                Should -BeTrue
        }

        It 'Returns the correct public key fingerprint' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $result.Fingerprint |
                Should -BeExactly $testState.ExpectedFingerprint
        }

        It 'Returns the Ed25519 key type' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $result.KeyType | Should -BeExactly 'ed25519'
        }

        It 'Reports that the private key is encrypted' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $result.IsEncrypted | Should -BeTrue
        }

        It 'Returns a structured result' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $result | Should -BeOfType ([pscustomobject])

            $result.PSObject.Properties.Name |
                Should -Contain 'PrivateKeyPath'

            $result.PSObject.Properties.Name |
                Should -Contain 'PublicKeyPath'

            $result.PSObject.Properties.Name |
                Should -Contain 'Fingerprint'

            $result.PSObject.Properties.Name |
                Should -Contain 'KeyType'

            $result.PSObject.Properties.Name |
                Should -Contain 'IsEncrypted'
        }

        It 'Removes temporary generation directories' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $temporaryDirectories = @(
                Get-TestTemporaryDirectory `
                    -Path $testState.RuntimePath
            )

            $temporaryDirectories.Count | Should -Be 0
        }
    }


    Context 'Filesystem permissions' {

        It 'Protects the CA private key with mode 0600' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            [System.IO.File]::GetUnixFileMode(
                $result.PrivateKeyPath
            ) | Should -Be $testState.PrivateMode
        }

        It 'Sets the CA public key mode to 0644' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            [System.IO.File]::GetUnixFileMode(
                $result.PublicKeyPath
            ) | Should -Be $testState.PublicMode
        }

        It 'Protects the CA directory with mode 0700' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            [System.IO.File]::GetUnixFileMode(
                $paths.CAPath
            ) | Should -Be $testState.DirectoryMode
        }
    }


    Context 'Existing CA protection' {

        It 'Rejects generation when a CA already exists' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*Overwriting is not allowed*'
        }

        It 'Preserves the existing private key' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $hashParams = @{
                LiteralPath = $result.PrivateKeyPath
                Algorithm   = 'SHA256'
            }

            $originalHash = (Get-FileHash @hashParams).Hash

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            (Get-FileHash @hashParams).Hash |
                Should -BeExactly $originalHash
        }

        It 'Preserves the existing public key' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            $hashParams = @{
                LiteralPath = $result.PublicKeyPath
                Algorithm   = 'SHA256'
            }

            $originalHash = (Get-FileHash @hashParams).Hash

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            (Get-FileHash @hashParams).Hash |
                Should -BeExactly $originalHash
        }

        It 'Rejects an existing private key without a public key' {
            $paths = Initialize-TestRuntime `
                -Path $testState.RuntimePath

            $copyParams = @{
                LiteralPath = $testState.EncryptedFixture
                Destination = $paths.CAPrivateKeyPath
                ErrorAction = 'Stop'
            }

            Copy-Item @copyParams

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*Overwriting is not allowed*'
        }

        It 'Rejects an existing public key without a private key' {
            $paths = Initialize-TestRuntime `
                -Path $testState.RuntimePath

            $copyParams = @{
                LiteralPath = "$($testState.EncryptedFixture).pub"
                Destination = $paths.CAPublicKeyPath
                ErrorAction = 'Stop'
            }

            Copy-Item @copyParams

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*Overwriting is not allowed*'
        }

        It 'Rejects symbolic links at CA key destinations' {
            $paths = Initialize-TestRuntime `
                -Path $testState.RuntimePath

            $null = [System.IO.File]::CreateSymbolicLink(
                $paths.CAPrivateKeyPath,
                $testState.EncryptedFixture
            )

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*symbolic links*'
        }

        It 'Rejects dangling symbolic links' {
            $paths = Initialize-TestRuntime `
                -Path $testState.RuntimePath

            $missingTarget = Join-Path $TestDrive 'missing-target'

            $null = [System.IO.File]::CreateSymbolicLink(
                $paths.CAPrivateKeyPath,
                $missingTarget
            )

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*symbolic links*'
        }
    }


    Context 'Generation failure handling' {

        It 'Rejects an unencrypted private key' {
            $env:AB_TEST_CA_MODE = 'unencrypted'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*protected by a passphrase*'
        }

        It 'Does not publish unencrypted key material' {
            $env:AB_TEST_CA_MODE = 'unencrypted'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $paths.CAPrivateKeyPath |
                Should -BeFalse

            Test-Path -LiteralPath $paths.CAPublicKeyPath |
                Should -BeFalse
        }

        It 'Rejects a missing generated public key' {
            $env:AB_TEST_CA_MODE = 'missing-public'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw
        }

        It 'Rejects a native generation failure' {
            $env:AB_TEST_CA_MODE = 'failure'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*exit code 1*'
        }

        It 'Removes temporary files after generation failure' {
            $env:AB_TEST_CA_MODE = 'failure'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $temporaryDirectories = @(
                Get-TestTemporaryDirectory `
                    -Path $testState.RuntimePath
            )

            $temporaryDirectories.Count | Should -Be 0
        }

        It 'Does not publish keys after generation failure' {
            $env:AB_TEST_CA_MODE = 'failure'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $paths.CAPrivateKeyPath |
                Should -BeFalse

            Test-Path -LiteralPath $paths.CAPublicKeyPath |
                Should -BeFalse
        }
    }


    Context 'Cryptographic key pair validation' {

        It 'Rejects non-matching generated keys' {
            $env:AB_TEST_CA_MODE = 'mismatch'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*private and public keys do not match*'
        }

        It 'Rejects a failed public key derivation' {
            $env:AB_TEST_CA_MODE = 'derivation-failure'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*exit code 255*'
        }

        It 'Rejects malformed derived public key output' {
            $env:AB_TEST_CA_MODE = 'malformed-derived'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*valid Ed25519 public key*'
        }

        It 'Rejects a derived public key with the wrong type' {
            $env:AB_TEST_CA_MODE = 'wrong-type'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*valid Ed25519 public key*'
        }

        It 'Does not publish non-matching keys' {
            $env:AB_TEST_CA_MODE = 'mismatch'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $paths.CAPrivateKeyPath |
                Should -BeFalse

            Test-Path -LiteralPath $paths.CAPublicKeyPath |
                Should -BeFalse
        }

        It 'Does not publish keys after derivation failure' {
            $env:AB_TEST_CA_MODE = 'derivation-failure'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $paths.CAPrivateKeyPath |
                Should -BeFalse

            Test-Path -LiteralPath $paths.CAPublicKeyPath |
                Should -BeFalse
        }

        It 'Removes temporary keys after validation failure' {
            $env:AB_TEST_CA_MODE = 'mismatch'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $temporaryDirectories = @(
                Get-TestTemporaryDirectory `
                    -Path $testState.RuntimePath
            )

            $temporaryDirectories.Count | Should -Be 0
        }
    }


    Context 'Interactive session protection' {

        It 'Checks interactive confirmation before generation' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath

            Should -Invoke `
                -CommandName Test-ABInteractiveSession `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }

        It 'Rejects unavailable or declined interactive confirmation' {
            Mock Test-ABInteractiveSession `
                -ModuleName AccessBroker `
                -MockWith {
                    return $false
                }

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*confirmed interactive passphrase entry*'
        }

        It 'Does not create runtime directories when confirmation is declined' {
            Mock Test-ABInteractiveSession `
                -ModuleName AccessBroker `
                -MockWith {
                    return $false
                }

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*confirmed interactive passphrase entry*'

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Does not invoke OpenSSH when confirmation is declined' {
            Mock Test-ABInteractiveSession `
                -ModuleName AccessBroker `
                -MockWith {
                    return $false
                }

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw '*confirmed interactive passphrase entry*'

            Test-Path -LiteralPath $testState.TracePath |
                Should -BeFalse
        }
    }


    Context 'Partial publication failure' {

        It 'Removes the published private key when public key publication fails' {
            $env:AB_TEST_CA_MODE = 'publication-conflict'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            Test-Path -LiteralPath $paths.CAPrivateKeyPath |
                Should -BeFalse

            Test-Path -LiteralPath $paths.CAPublicKeyPath |
                Should -BeTrue
        }

        It 'Preserves the conflicting public key without overwriting it' {
            $env:AB_TEST_CA_MODE = 'publication-conflict'

            $originalHashParams = @{
                LiteralPath = "$env:AB_TEST_CA_DIFFERENT.pub"
                Algorithm   = 'SHA256'
            }

            $originalHash = (
                Get-FileHash @originalHashParams
            ).Hash

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $paths = Get-TestCAPath `
                -Path $testState.RuntimePath

            $publishedHashParams = @{
                LiteralPath = $paths.CAPublicKeyPath
                Algorithm   = 'SHA256'
            }

            (Get-FileHash @publishedHashParams).Hash |
                Should -BeExactly $originalHash
        }

        It 'Removes temporary files after partial publication failure' {
            $env:AB_TEST_CA_MODE = 'publication-conflict'

            {
                Invoke-TestCAGeneration `
                    -Path $testState.RuntimePath
            } | Should -Throw

            $temporaryDirectories = @(
                Get-TestTemporaryDirectory `
                    -Path $testState.RuntimePath
            )

            $temporaryDirectories.Count | Should -Be 0
        }
    }


    Context 'WhatIf support' {

        It 'Does not create runtime directories with WhatIf' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath `
                -Simulate

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Does not return a generation result with WhatIf' {
            $result = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath `
                -Simulate

            $result | Should -BeNullOrEmpty
        }

        It 'Does not execute native OpenSSH commands with WhatIf' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath `
                -Simulate

            Test-Path -LiteralPath $testState.TracePath |
                Should -BeFalse
        }

        It 'Does not request interactive confirmation with WhatIf' {
            $null = Invoke-TestCAGeneration `
                -Path $testState.RuntimePath `
                -Simulate

            Should -Invoke `
                -CommandName Test-ABInteractiveSession `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }
}


AfterAll {
    if ($null -ne $testState.OriginalEnvironment) {
        foreach ($entry in $testState.OriginalEnvironment.GetEnumerator()) {
            [Environment]::SetEnvironmentVariable(
                $entry.Key,
                $entry.Value,
                [EnvironmentVariableTarget]::Process
            )
        }
    }
}