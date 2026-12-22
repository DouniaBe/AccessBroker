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

    # Keep shared fixture information available to Pester.
    $testState = @{
        DirectoryMode = [System.IO.UnixFileMode]448
    }

    # Inspect the real function before Get-Command is mocked.
    $testState.FunctionMetadata = & $module {
        $commandParams = @{
            Name        = 'Test-ABCAKeyPair'
            ErrorAction = 'Stop'
        }

        Get-Command @commandParams
    }

    function Invoke-TestKeyPairValidation {
        param (
            [Parameter(Mandatory)]
            [string]$PrivatePath,

            [Parameter(Mandatory)]
            [string]$PublicPath
        )

        $requestParams = @{
            PrivateKeyPath = $PrivatePath
            PublicKeyPath  = $PublicPath
            ErrorAction    = 'Stop'
        }

        & $module {
            param ($Request)

            Test-ABCAKeyPair @Request
        } $requestParams
    }

    function New-TestKeyPair {
        [CmdletBinding(SupportsShouldProcess)]
        param (
            [Parameter(Mandatory)]
            [string]$Path,

            [ValidateSet('ed25519', 'rsa')]
            [string]$KeyType = 'ed25519',

            [switch]$Unencrypted
        )

        # Use a public test-only value for disposable fixtures.
        # Operational CA passphrases must never be handled this way.
        $fixtureProtection = if ($Unencrypted) {
            ''
        }
        else {
            'AccessBroker-Test-Only'
        }

        $keyArguments = @(
            '-q'
            '-t'
            $KeyType
            '-Z'
            'aes256-ctr'
            '-a'
            '16'
            '-N'
            $fixtureProtection
            '-f'
            $Path
        )

        # Respect PowerShell's state-changing operation contract.
        if ($PSCmdlet.ShouldProcess($Path, 'Generate test SSH key pair')) {
            $null = & $testState.RealKeygen @keyArguments 2>&1

            if ($LASTEXITCODE -ne 0) {
                throw 'Could not generate the test key pair.'
            }
        }
    }

    #region Prepare real OpenSSH fixtures

    $commandParams = @{
        Name        = 'ssh-keygen'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $realKeygen = Get-Command @commandParams |
        Select-Object -First 1

    $testState.RealKeygen = $realKeygen.Source

    $fixtureDirectory = Join-Path $TestDrive 'fixtures'

    $null = [System.IO.Directory]::CreateDirectory(
        $fixtureDirectory,
        $testState.DirectoryMode
    )

    $testState.PrivateA = Join-Path $fixtureDirectory 'key_a'
    $testState.PublicA = "$($testState.PrivateA).pub"

    $testState.PrivateB = Join-Path $fixtureDirectory 'key_b'
    $testState.PublicB = "$($testState.PrivateB).pub"

    $testState.UnencryptedPrivate = Join-Path `
        $fixtureDirectory 'unencrypted'

    $testState.UnencryptedPublic = (
        "$($testState.UnencryptedPrivate).pub"
    )

    $testState.RSAPrivate = Join-Path $fixtureDirectory 'rsa_key'
    $testState.RSAPublic = "$($testState.RSAPrivate).pub"

    $fixtureParams = @{
        Path    = $testState.PrivateA
        Confirm = $false
        WhatIf  = $false
    }

    New-TestKeyPair @fixtureParams

    $fixtureParams.Path = $testState.PrivateB

    New-TestKeyPair @fixtureParams

    $unencryptedParams = @{
        Path        = $testState.UnencryptedPrivate
        Unencrypted = $true
        Confirm     = $false
        WhatIf      = $false
    }

    New-TestKeyPair @unencryptedParams

    $rsaParams = @{
        Path    = $testState.RSAPrivate
        KeyType = 'rsa'
        Confirm = $false
        WhatIf  = $false
    }

    New-TestKeyPair @rsaParams

    #endregion

    #region Prepare controlled native executable

    $testState.FakeKeygen = Join-Path `
        $fixtureDirectory 'fake-keygen'

    $fakeKeygenContent = @'
#!/bin/sh
set -eu

# Public key fingerprint validation uses real OpenSSH.
if [ "${1:-}" = "-l" ]; then
    exec "$AB_PAIR_REAL_KEYGEN" "$@"
fi

# Reject unexpected arguments instead of silently accepting them.
if [ "$#" -ne 3 ]; then
    exit 2
fi

if [ "$1" != "-y" ] || [ "$2" != "-f" ]; then
    exit 2
fi

# Only known fixture paths may be used for simulated derivation.
case "$3" in
    "$AB_PAIR_PRIVATE_A")
        derived_public="$AB_PAIR_PUBLIC_A"
        ;;
    "$AB_PAIR_PRIVATE_B")
        derived_public="$AB_PAIR_PUBLIC_B"
        ;;
    "$AB_PAIR_PRIVATE_RSA")
        derived_public="$AB_PAIR_PUBLIC_RSA"
        ;;
    *)
        exit 2
        ;;
esac

case "${AB_PAIR_MODE:-matching}" in
    matching)
        cat "$derived_public"
        ;;
    different)
        cat "$AB_PAIR_PUBLIC_B"
        ;;
    wrong-type)
        cat "$AB_PAIR_PUBLIC_RSA"
        ;;
    failure)
        exit 255
        ;;
    malformed)
        printf '%s\n' 'invalid public key response'
        ;;
    empty)
        exit 0
        ;;
    multiple-lines)
        cat "$AB_PAIR_PUBLIC_A"
        cat "$AB_PAIR_PUBLIC_B"
        ;;
    *)
        exit 2
        ;;
esac
'@

    $contentParams = @{
        LiteralPath = $testState.FakeKeygen
        Value       = $fakeKeygenContent
        Encoding    = 'utf8'
        ErrorAction = 'Stop'
    }

    Set-Content @contentParams

    [System.IO.File]::SetUnixFileMode(
        $testState.FakeKeygen,
        $testState.DirectoryMode
    )

    # Preserve process environment variables for test isolation.
    $testState.OriginalEnvironment = @{
        AB_PAIR_REAL_KEYGEN  = $env:AB_PAIR_REAL_KEYGEN
        AB_PAIR_PRIVATE_A    = $env:AB_PAIR_PRIVATE_A
        AB_PAIR_PRIVATE_B    = $env:AB_PAIR_PRIVATE_B
        AB_PAIR_PRIVATE_RSA  = $env:AB_PAIR_PRIVATE_RSA
        AB_PAIR_PUBLIC_A     = $env:AB_PAIR_PUBLIC_A
        AB_PAIR_PUBLIC_B     = $env:AB_PAIR_PUBLIC_B
        AB_PAIR_PUBLIC_RSA   = $env:AB_PAIR_PUBLIC_RSA
        AB_PAIR_MODE         = $env:AB_PAIR_MODE
    }

    $env:AB_PAIR_REAL_KEYGEN = $testState.RealKeygen

    $env:AB_PAIR_PRIVATE_A = $testState.PrivateA
    $env:AB_PAIR_PRIVATE_B = $testState.PrivateB
    $env:AB_PAIR_PRIVATE_RSA = $testState.RSAPrivate

    $env:AB_PAIR_PUBLIC_A = $testState.PublicA
    $env:AB_PAIR_PUBLIC_B = $testState.PublicB
    $env:AB_PAIR_PUBLIC_RSA = $testState.RSAPublic

    #endregion
}

Describe 'Test-ABCAKeyPair' {

    BeforeEach {
        $env:AB_PAIR_MODE = 'matching'

        $testState.CaseDirectory = Join-Path $TestDrive (
            'case-{0}' -f [guid]::NewGuid()
        )

        $null = [System.IO.Directory]::CreateDirectory(
            $testState.CaseDirectory,
            $testState.DirectoryMode
        )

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

    Context 'Matching key material' {

        It 'accepts matching encrypted Ed25519 keys' {
            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicA

            $result | Should -BeTrue
        }

        It 'returns a Boolean result' {
            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicA

            $result | Should -BeOfType [bool]
        }

        It 'accepts a different public key comment' {
            $modifiedPublic = Join-Path `
                $testState.CaseDirectory 'modified.pub'

            $originalContent = Get-Content `
                -LiteralPath $testState.PublicA -Raw

            $keyParts = $originalContent.Trim() -split '\s+'

            $modifiedContent = '{0} {1} {2}' -f (
                $keyParts[0],
                $keyParts[1],
                'Different test comment'
            )

            $contentParams = @{
                LiteralPath = $modifiedPublic
                Value       = $modifiedContent
                Encoding    = 'utf8'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $modifiedPublic

            $result | Should -BeTrue
        }

        It 'accepts a public key without a comment' {
            $modifiedPublic = Join-Path `
                $testState.CaseDirectory 'no-comment.pub'

            $originalContent = Get-Content `
                -LiteralPath $testState.PublicA -Raw

            $keyParts = $originalContent.Trim() -split '\s+'

            $contentParams = @{
                LiteralPath = $modifiedPublic
                Value       = "$($keyParts[0]) $($keyParts[1])"
                Encoding    = 'utf8'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $modifiedPublic

            $result | Should -BeTrue
        }

        It 'derives the correct public key for a second private key' {
            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateB `
                -PublicPath $testState.PublicB

            $result | Should -BeTrue
        }
    }

    Context 'Non-matching key material' {

        It 'returns False for a different public key' {
            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicB

            $result | Should -BeFalse
        }

        It 'returns False for different derived key material' {
            $env:AB_PAIR_MODE = 'different'

            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicA

            $result | Should -BeFalse
        }

        It 'returns False when the second private key is paired with the first public key' {
            $result = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateB `
                -PublicPath $testState.PublicA

            $result | Should -BeFalse
        }
    }

    Context 'Private key validation' {

        It 'rejects an unencrypted private key' {
            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.UnencryptedPrivate `
                    -PublicPath $testState.UnencryptedPublic
            } | Should -Throw `
                -ExpectedMessage '*protected by a passphrase*'
        }

        It 'rejects a missing private key' {
            $missingPath = Join-Path `
                $testState.CaseDirectory 'missing-private'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $missingPath `
                    -PublicPath $testState.PublicA
            } | Should -Throw
        }

        It 'rejects an empty private key file' {
            $emptyPath = Join-Path `
                $testState.CaseDirectory 'empty-private'

            $null = New-Item `
                -Path $emptyPath -ItemType File

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $emptyPath `
                    -PublicPath $testState.PublicA
            } | Should -Throw
        }

        It 'rejects a malformed private key file' {
            $invalidPath = Join-Path `
                $testState.CaseDirectory 'invalid-private'

            $contentParams = @{
                LiteralPath = $invalidPath
                Value       = 'Not an OpenSSH private key'
                Encoding    = 'utf8'
            }

            Set-Content @contentParams

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $invalidPath `
                    -PublicPath $testState.PublicA
            } | Should -Throw
        }

        It 'rejects a private key directory' {
            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.CaseDirectory `
                    -PublicPath $testState.PublicA
            } | Should -Throw
        }

        It 'rejects a symbolic link to a private key' {
            $linkPath = Join-Path `
                $testState.CaseDirectory 'private-link'

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $testState.PrivateA
            )

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $linkPath `
                    -PublicPath $testState.PublicA
            } | Should -Throw
        }
    }

    Context 'Public key validation' {

        It 'rejects a missing public key' {
            $missingPath = Join-Path `
                $testState.CaseDirectory 'missing.pub'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $missingPath
            } | Should -Throw
        }

        It 'rejects an empty public key file' {
            $emptyPath = Join-Path `
                $testState.CaseDirectory 'empty.pub'

            $null = New-Item `
                -Path $emptyPath -ItemType File

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $emptyPath
            } | Should -Throw
        }

        It 'rejects a malformed public key file' {
            $invalidPath = Join-Path `
                $testState.CaseDirectory 'invalid.pub'

            $contentParams = @{
                LiteralPath = $invalidPath
                Value       = 'Invalid public key'
                Encoding    = 'utf8'
            }

            Set-Content @contentParams

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $invalidPath
            } | Should -Throw
        }

        It 'rejects a public key directory' {
            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $testState.CaseDirectory
            } | Should -Throw `
                -ExpectedMessage '*filesystem file*'
        }

        It 'rejects a symbolic link to a public key' {
            $linkPath = Join-Path `
                $testState.CaseDirectory 'public-link.pub'

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $testState.PublicA
            )

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $linkPath
            } | Should -Throw `
                -ExpectedMessage '*Symbolic links*'
        }

        It 'rejects a valid RSA public key' {
            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $testState.RSAPublic
            } | Should -Throw `
                -ExpectedMessage '*Ed25519 public key*'
        }
    }

    Context 'Native OpenSSH failures' {

        It 'rejects a failed native derivation command' {
            $env:AB_PAIR_MODE = 'failure'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $testState.PublicA
            } | Should -Throw `
                -ExpectedMessage '*exit code 255*'
        }

        It 'rejects malformed native output' {
            $env:AB_PAIR_MODE = 'malformed'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $testState.PublicA
            } | Should -Throw `
                -ExpectedMessage '*valid Ed25519 public key*'
        }

        It 'rejects empty native output' {
            $env:AB_PAIR_MODE = 'empty'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $testState.PublicA
            } | Should -Throw `
                -ExpectedMessage '*unexpected public key response*'
        }

        It 'rejects multiple native output lines' {
            $env:AB_PAIR_MODE = 'multiple-lines'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.PrivateA `
                    -PublicPath $testState.PublicA
            } | Should -Throw `
                -ExpectedMessage '*unexpected public key response*'
        }

        It 'rejects a derived RSA public key' {
            $env:AB_PAIR_MODE = 'wrong-type'

            {
                Invoke-TestKeyPairValidation `
                    -PrivatePath $testState.RSAPrivate `
                    -PublicPath $testState.PublicA
            } | Should -Throw `
                -ExpectedMessage '*valid Ed25519 public key*'
        }
    }

    Context 'Read-only validation' {

        It 'does not modify the private key' {
            $hashParams = @{
                LiteralPath = $testState.PrivateA
                Algorithm   = 'SHA256'
                ErrorAction = 'Stop'
            }

            $hashBefore = (Get-FileHash @hashParams).Hash

            $null = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicA

            $hashAfter = (Get-FileHash @hashParams).Hash

            $hashAfter | Should -BeExactly $hashBefore
        }

        It 'does not modify the public key' {
            $hashParams = @{
                LiteralPath = $testState.PublicA
                Algorithm   = 'SHA256'
                ErrorAction = 'Stop'
            }

            $hashBefore = (Get-FileHash @hashParams).Hash

            $null = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicA

            $hashAfter = (Get-FileHash @hashParams).Hash

            $hashAfter | Should -BeExactly $hashBefore
        }

        It 'does not change private key permissions' {
            $modeBefore = [System.IO.File]::GetUnixFileMode(
                $testState.PrivateA
            )

            $null = Invoke-TestKeyPairValidation `
                -PrivatePath $testState.PrivateA `
                -PublicPath $testState.PublicA

            $modeAfter = [System.IO.File]::GetUnixFileMode(
                $testState.PrivateA
            )

            $modeAfter | Should -Be $modeBefore
        }
    }

    Context 'Function interface' {

        It 'does not export the private validation function' {
            $module.ExportedFunctions.ContainsKey(
                'Test-ABCAKeyPair'
            ) | Should -BeFalse
        }

        It 'does not expose a passphrase parameter' {
            $testState.FunctionMetadata.Parameters.ContainsKey(
                'Passphrase'
            ) | Should -BeFalse
        }
    }
}

AfterAll {
    # Restore the original process environment.
    if ($null -ne $testState.OriginalEnvironment) {
        foreach ($entry in $testState.OriginalEnvironment.GetEnumerator()) {
            [System.Environment]::SetEnvironmentVariable(
                $entry.Key,
                $entry.Value,
                [System.EnvironmentVariableTarget]::Process
            )
        }
    }
}