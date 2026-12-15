BeforeAll {
    $projectRoot = Join-Path -Path $PSScriptRoot -ChildPath '../..'

    $manifestPath = Join-Path -Path $projectRoot `
        -ChildPath 'src/AccessBroker/AccessBroker.psd1'

    $moduleParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @moduleParams

    $commandParams = @{
        Name        = 'ssh-keygen'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $sshKeygen = Get-Command @commandParams |
        Select-Object -First 1

    # Generate independent keys for the two test users.
    $aliceKey = Join-Path $TestDrive 'alice_key'
    $bobKey = Join-Path $TestDrive 'bob_key'

    foreach ($keyPath in @($aliceKey, $bobKey)) {
        $keyArguments = @(
            '-q'
            '-t'
            'ed25519'
            '-N'
            ''
            '-f'
            $keyPath
        )

        $null = & $sshKeygen.Source @keyArguments 2>&1

        if ($LASTEXITCODE -ne 0) {
            throw 'Could not generate an SSH test key.'
        }
    }

    $alicePublicKey = "$aliceKey.pub"
    $bobPublicKey = "$bobKey.pub"

    # Obtain reference fingerprints directly from OpenSSH.
    $fingerprints = @{}

    foreach ($publicKey in @($alicePublicKey, $bobPublicKey)) {
        $fingerprintArguments = @(
            '-l'
            '-E'
            'sha256'
            '-f'
            $publicKey
        )

        $referenceOutput = & $sshKeygen.Source @fingerprintArguments

        if ($LASTEXITCODE -ne 0) {
            throw 'Could not calculate a reference fingerprint.'
        }

        $fingerprints[$publicKey] = (
            $referenceOutput -split '\s+'
        )[1]
    }

    $aliceFingerprint = $fingerprints[$alicePublicKey]
    $bobFingerprint = $fingerprints[$bobPublicKey]

    $examplePath = Join-Path -Path $projectRoot `
        -ChildPath 'config/Policy.example.psd1'

    $policyContent = Get-Content -LiteralPath $examplePath -Raw

    # Replace illustrative fingerprints with actual test fingerprints.
    $policyContent = $policyContent.Replace(
        'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        $aliceFingerprint
    ).Replace(
        'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA',
        $bobFingerprint
    )

    $policyPath = Join-Path $TestDrive 'Policy.psd1'

    $contentParams = @{
        LiteralPath = $policyPath
        Value       = $policyContent
        Encoding    = 'utf8'
        ErrorAction = 'Stop'
    }

    Set-Content @contentParams

    function Invoke-TestRequest {
        param (
            [hashtable]$Overrides = @{}
        )

        $requestParams = @{
            PolicyPath      = $policyPath
            UserName        = 'alice'
            PublicKeyPath   = $alicePublicKey
            Group           = 'group-a'
            Principal       = 'team-a'
            ValidityMinutes = 30
        }

        foreach ($name in $Overrides.Keys) {
            $requestParams[$name] = $Overrides[$name]
        }

        & $module {
            param ($Request)

            Test-ABCertificateRequest @Request
        } $requestParams
    }
}

Describe 'Test-ABCertificateRequest' {
    Context 'Authorized requests' {
        It 'authorizes Alice with her correct public key' {
            $result = Invoke-TestRequest

            $result.IsAuthorized | Should -BeTrue
        }

        It 'returns the verified public key fingerprint' {
            $result = Invoke-TestRequest

            $result.PublicKeyFingerprint |
                Should -BeExactly $aliceFingerprint
        }

        It 'returns the authorized request information' {
            $result = Invoke-TestRequest

            $result.UserName | Should -BeExactly 'alice'
            $result.Group | Should -BeExactly 'group-a'
            $result.Principal | Should -BeExactly 'team-a'
            $result.ValidityMinutes | Should -Be 30
            $result.MaxValidityMinutes | Should -Be 60
        }

        It 'returns the authorized account mapping' {
            $result = Invoke-TestRequest

            $result.AuthorizedAccounts.Count | Should -Be 1
            $result.AuthorizedAccounts | Should -Contain 'accessuser'
        }

        It 'allows the exact maximum validity' {
            $result = Invoke-TestRequest -Overrides @{
                ValidityMinutes = 60
            }

            $result.IsAuthorized | Should -BeTrue
            $result.ValidityMinutes | Should -Be 60
        }

        It 'allows the minimum positive validity' {
            $result = Invoke-TestRequest -Overrides @{
                ValidityMinutes = 1
            }

            $result.IsAuthorized | Should -BeTrue
        }

        It 'authorizes Bob with his own permissions and key' {
            $result = Invoke-TestRequest -Overrides @{
                UserName        = 'bob'
                PublicKeyPath   = $bobPublicKey
                Group           = 'group-b'
                Principal       = 'team-b'
                ValidityMinutes = 120
            }

            $result.IsAuthorized | Should -BeTrue
            $result.PublicKeyFingerprint |
                Should -BeExactly $bobFingerprint
        }
    }

    Context 'Requester and key authorization' {
        It 'rejects an unknown requester' {
            {
                Invoke-TestRequest -Overrides @{
                    UserName = 'unknown-user'
                }
            } | Should -Throw -ExpectedMessage '*user is not authorized*'
        }

        It 'rejects an incorrectly capitalized requester' {
            {
                Invoke-TestRequest -Overrides @{
                    UserName = 'Alice'
                }
            } | Should -Throw -ExpectedMessage '*user is not authorized*'
        }

        It 'rejects an invalid requester name' {
            {
                Invoke-TestRequest -Overrides @{
                    UserName = 'invalid user'
                }
            } | Should -Throw -ExpectedMessage '*user name is invalid*'
        }

        It 'rejects a public key belonging to another user' {
            {
                Invoke-TestRequest -Overrides @{
                    PublicKeyPath = $bobPublicKey
                }
            } | Should -Throw -ExpectedMessage '*public key is not authorized*'
        }

        It 'rejects a missing public key file' {
            $missingKey = Join-Path $TestDrive 'missing.pub'

            {
                Invoke-TestRequest -Overrides @{
                    PublicKeyPath = $missingKey
                }
            } | Should -Throw
        }

        It 'rejects a private key instead of a public key' {
            {
                Invoke-TestRequest -Overrides @{
                    PublicKeyPath = $aliceKey
                }
            } | Should -Throw -ExpectedMessage '*single supported OpenSSH public key*'
        }

        It 'rejects a fingerprint with different letter casing' {
            # Use a fixed public-only fixture so the casing test is repeatable.
            # No corresponding private key is needed for fingerprint validation.
            $fixturePath = Join-Path $TestDrive 'case-fixture.pub'

            $fixtureParams = @{
                LiteralPath = $fixturePath
                Value       = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILXCCnqxlIrKJ/vXDF9t+Yzx2oRxOjokmp9uR5Q93y95'
                Encoding    = 'utf8'
                ErrorAction = 'Stop'
            }

            Set-Content @fixtureParams

            $fixtureFingerprint = 'SHA256:hSrrVQBzmFWi6bMviWCUUUn7KTkrGVm2g/vqXG1k+Qc'
            $modifiedFingerprint = 'SHA256:HSrrVQBzmFWi6bMviWCUUUn7KTkrGVm2g/vqXG1k+Qc'

            # Only one non-final Base64 letter changes; both formats are valid.
            $modifiedFingerprint | Should -Be $fixtureFingerprint
            $modifiedFingerprint | Should -Not -BeExactly $fixtureFingerprint

            # First prove the same fixture is authorized with its exact fingerprint.
            $exactPath = Join-Path $TestDrive 'exact-case-policy.psd1'

            $exactParams = @{
                LiteralPath = $exactPath
                Value       = $policyContent.Replace(
                    $aliceFingerprint,
                    $fixtureFingerprint
                )
                Encoding    = 'utf8'
                ErrorAction = 'Stop'
            }

            Set-Content @exactParams

            $result = Invoke-TestRequest -Overrides @{
                PolicyPath    = $exactPath
                PublicKeyPath = $fixturePath
            }

            $result.IsAuthorized | Should -BeTrue
            $result.PublicKeyFingerprint |
                Should -BeExactly $fixtureFingerprint

            $modifiedPath = Join-Path $TestDrive 'case-policy.psd1'

            $modifiedParams = @{
                LiteralPath = $modifiedPath
                Value       = $policyContent.Replace(
                    $aliceFingerprint,
                    $modifiedFingerprint
                )
                Encoding    = 'utf8'
                ErrorAction = 'Stop'
            }

            Set-Content @modifiedParams

            {
                Invoke-TestRequest -Overrides @{
                    PolicyPath    = $modifiedPath
                    PublicKeyPath = $fixturePath
                }
            } | Should -Throw -ExpectedMessage '*public key is not authorized*'
        }
    }

    Context 'Group and principal authorization' {
        It 'rejects an unknown server group' {
            {
                Invoke-TestRequest -Overrides @{
                    Group = 'unknown-group'
                }
            } | Should -Throw -ExpectedMessage '*server group does not exist*'
        }

        It 'rejects an incorrectly capitalized server group' {
            {
                Invoke-TestRequest -Overrides @{
                    Group = 'Group-A'
                }
            } | Should -Throw -ExpectedMessage '*server group does not exist*'
        }

        It 'rejects an unauthorized server group' {
            {
                Invoke-TestRequest -Overrides @{
                    Group     = 'group-b'
                    Principal = 'team-b'
                }
            } | Should -Throw -ExpectedMessage '*combination is not authorized*'
        }

        It 'rejects an unauthorized principal' {
            {
                Invoke-TestRequest -Overrides @{
                    Principal = 'team-b'
                }
            } | Should -Throw -ExpectedMessage '*combination is not authorized*'
        }

        It 'rejects an incorrectly capitalized principal' {
            {
                Invoke-TestRequest -Overrides @{
                    Principal = 'Team-A'
                }
            } | Should -Throw -ExpectedMessage '*combination is not authorized*'
        }

        It 'rejects an invalid principal format' {
            {
                Invoke-TestRequest -Overrides @{
                    Principal = 'team-a,team-b'
                }
            } | Should -Throw -ExpectedMessage '*principal is invalid*'
        }

        It 'rejects an invalid server group format' {
            {
                Invoke-TestRequest -Overrides @{
                    Group = 'invalid group'
                }
            } | Should -Throw -ExpectedMessage '*server group is invalid*'
        }
    }

    Context 'Validity authorization' {
        It 'rejects validity above the authorized maximum' {
            {
                Invoke-TestRequest -Overrides @{
                    ValidityMinutes = 61
                }
            } | Should -Throw -ExpectedMessage '*exceeds the authorized maximum*'
        }

        It 'rejects zero validity' {
            {
                Invoke-TestRequest -Overrides @{
                    ValidityMinutes = 0
                }
            } | Should -Throw -ExpectedMessage '*positive integer*'
        }

        It 'rejects negative validity' {
            {
                Invoke-TestRequest -Overrides @{
                    ValidityMinutes = -30
                }
            } | Should -Throw -ExpectedMessage '*positive integer*'
        }

        It 'rejects fractional validity' {
            {
                Invoke-TestRequest -Overrides @{
                    ValidityMinutes = 30.5
                }
            } | Should -Throw -ExpectedMessage '*positive integer*'
        }

        It 'rejects string validity' {
            {
                Invoke-TestRequest -Overrides @{
                    ValidityMinutes = '30'
                }
            } | Should -Throw -ExpectedMessage '*positive integer*'
        }
    }

    Context 'Invalid policy handling' {
        It 'rejects requests when the policy is missing' {
            $missingPolicy = Join-Path $TestDrive 'missing.psd1'

            {
                Invoke-TestRequest -Overrides @{
                    PolicyPath = $missingPolicy
                }
            } | Should -Throw
        }

        It 'rejects requests when the policy is invalid' {
            $invalidPath = Join-Path $TestDrive 'invalid.psd1'

            $invalidContent = $policyContent.Replace(
                'SchemaVersion = 1',
                'SchemaVersion = 99'
            )

            Set-Content -LiteralPath $invalidPath `
                -Value $invalidContent -Encoding utf8

            {
                Invoke-TestRequest -Overrides @{
                    PolicyPath = $invalidPath
                }
            } | Should -Throw -ExpectedMessage '*schema version*'
        }

        It 'does not modify the policy or public key' {
            $policyHashBefore = (
                Get-FileHash -LiteralPath $policyPath
            ).Hash

            $keyHashBefore = (
                Get-FileHash -LiteralPath $alicePublicKey
            ).Hash

            $null = Invoke-TestRequest

            $policyHashAfter = (
                Get-FileHash -LiteralPath $policyPath
            ).Hash

            $keyHashAfter = (
                Get-FileHash -LiteralPath $alicePublicKey
            ).Hash

            $policyHashAfter | Should -BeExactly $policyHashBefore
            $keyHashAfter | Should -BeExactly $keyHashBefore
        }
    }
}