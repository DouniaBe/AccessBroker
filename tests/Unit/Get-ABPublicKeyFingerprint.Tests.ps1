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

    # Generate isolated test keys instead of using real user keys.
    $privateKeyPath = Join-Path $TestDrive 'test_key'
    $secondKeyPath = Join-Path $TestDrive 'second_key'

    foreach ($keyPath in @($privateKeyPath, $secondKeyPath)) {
        $keyArguments = @(
            '-q'
            '-t'
            'ed25519'
            '-N'
            ''
            '-C'
            'AccessBroker temporary test key'
            '-f'
            $keyPath
        )

        $null = & $sshKeygen.Source @keyArguments 2>&1

        if ($LASTEXITCODE -ne 0) {
            throw 'Could not generate the temporary SSH test key.'
        }
    }

    $publicKeyPath = "$privateKeyPath.pub"

    $publicKeyContent = Get-Content `
        -LiteralPath $publicKeyPath -Raw

    $referenceArguments = @(
        '-l'
        '-E'
        'sha256'
        '-f'
        $publicKeyPath
    )

    $referenceOutput = & $sshKeygen.Source @referenceArguments

    if ($LASTEXITCODE -ne 0) {
        throw 'Could not calculate the reference fingerprint.'
    }

    # Keep shared fixture data together across Pester test scopes.
    $testState = @{
        Module              = $module
        PrivateKeyPath      = $privateKeyPath
        PublicKeyPath       = $publicKeyPath
        SecondPublicKeyPath = "$secondKeyPath.pub"
        PublicKeyContent    = $publicKeyContent
        ExpectedFingerprint = ($referenceOutput -split '\s+')[1]
    }

    if ($null -eq $testState.Module) {
        throw 'The AccessBroker test module could not be loaded.'
    }

    function Invoke-FingerprintCalculation {
        param (
            [Parameter(Mandatory)]
            [string]$Path
        )

        & $testState.Module {
            param ($FilePath)

            Get-ABPublicKeyFingerprint -PublicKeyPath $FilePath
        } $Path
    }

    function New-TestKeyFile {
        [CmdletBinding(SupportsShouldProcess)]
        [OutputType([string])]
        param (
            [Parameter(Mandatory)]
            [AllowEmptyString()]
            [string]$Content
        )

        $fileName = '{0}.pub' -f [guid]::NewGuid()
        $filePath = Join-Path $TestDrive $fileName

        $contentParams = @{
            LiteralPath = $filePath
            Value       = $Content
            Encoding    = 'utf8'
            NoNewline   = $true
            ErrorAction = 'Stop'
        }

        if ($PSCmdlet.ShouldProcess($filePath, 'Create test key file')) {
            Set-Content @contentParams

            return $filePath
        }
    }
}

Describe 'Get-ABPublicKeyFingerprint' {
    Context 'Valid public keys' {
        It 'calculates the expected OpenSSH SHA256 fingerprint' {
            $result = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $result | Should -BeExactly $testState.ExpectedFingerprint
        }

        It 'returns a string' {
            $result = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $result | Should -BeOfType [string]
        }

        It 'returns only a SHA256 fingerprint' {
            $result = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $result | Should -Match `
                '\ASHA256:[A-Za-z0-9+/]{43}\z'
        }

        It 'returns the same fingerprint on repeated calls' {
            $firstResult = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $secondResult = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $firstResult | Should -BeExactly $secondResult
        }

        It 'returns different fingerprints for different keys' {
            $firstResult = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $secondResult = Invoke-FingerprintCalculation `
                -Path $testState.SecondPublicKeyPath

            $firstResult | Should -Not -BeExactly $secondResult
        }

        It 'ignores changes to the public key comment' {
            $keyParts = $testState.PublicKeyContent.Trim() -split '\s+', 3

            $modifiedContent = '{0} {1} Modified comment' -f (
                $keyParts[0],
                $keyParts[1]
            )

            $path = New-TestKeyFile -Content $modifiedContent

            $result = Invoke-FingerprintCalculation -Path $path

            $result | Should -BeExactly $testState.ExpectedFingerprint
        }

        It 'accepts a public key without a comment' {
            $keyParts = $testState.PublicKeyContent.Trim() -split '\s+', 3

            $modifiedContent = '{0} {1}' -f (
                $keyParts[0],
                $keyParts[1]
            )

            $path = New-TestKeyFile -Content $modifiedContent

            $result = Invoke-FingerprintCalculation -Path $path

            $result | Should -BeExactly $testState.ExpectedFingerprint
        }

        It 'supports paths containing spaces' {
            $path = Join-Path $TestDrive 'public key with spaces.pub'

            Copy-Item -LiteralPath $testState.PublicKeyPath `
                -Destination $path

            $result = Invoke-FingerprintCalculation -Path $path

            $result | Should -BeExactly $testState.ExpectedFingerprint
        }

        It 'does not modify the public key file' {
            $beforeHash = (
                Get-FileHash -LiteralPath $testState.PublicKeyPath
            ).Hash

            $null = Invoke-FingerprintCalculation `
                -Path $testState.PublicKeyPath

            $afterHash = (
                Get-FileHash -LiteralPath $testState.PublicKeyPath
            ).Hash

            $afterHash | Should -BeExactly $beforeHash
        }
    }

    Context 'Invalid public key files' {
        It 'rejects a missing file' {
            $path = Join-Path $TestDrive 'missing.pub'

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw
        }

        It 'rejects a directory instead of a file' {
            $path = Join-Path $TestDrive 'directory.pub'

            New-Item -Path $path -ItemType Directory |
                Out-Null

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*filesystem file*'
        }

        It 'rejects an empty file' {
            $path = Join-Path $TestDrive 'empty.pub'

            New-Item -Path $path -ItemType File |
                Out-Null

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*empty*'
        }

        It 'rejects a file containing ordinary text' {
            $path = New-TestKeyFile -Content 'Not an SSH key'

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*single supported OpenSSH public key*'
        }

        It 'rejects a private key' {
            {
                Invoke-FingerprintCalculation -Path $testState.PrivateKeyPath
            } | Should -Throw `
                -ExpectedMessage '*single supported OpenSSH public key*'
        }

        It 'rejects multiple public keys in one file' {
            $content = $testState.PublicKeyContent.Trim() + "`n" +
                $testState.PublicKeyContent.Trim()

            $path = New-TestKeyFile -Content $content

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*single supported OpenSSH public key*'
        }

        It 'rejects a certificate key type' {
            $content = $testState.PublicKeyContent.Replace(
                'ssh-ed25519 ',
                'ssh-ed25519-cert-v01@openssh.com '
            )

            $path = New-TestKeyFile -Content $content

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*single supported OpenSSH public key*'
        }

        It 'rejects malformed key data through OpenSSH' {
            $path = New-TestKeyFile `
                -Content 'ssh-ed25519 AAAA invalid-key'

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*OpenSSH could not calculate*'
        }

        It 'rejects an unsupported key type' {
            $content = $testState.PublicKeyContent.Replace(
                'ssh-ed25519 ',
                'unsupported-key-type '
            )

            $path = New-TestKeyFile -Content $content

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*single supported OpenSSH public key*'
        }

        It 'rejects an unexpectedly large file' {
            $path = New-TestKeyFile -Content ('A' * 65537)

            { Invoke-FingerprintCalculation -Path $path } |
                Should -Throw -ExpectedMessage '*size limit*'
        }
    }
}