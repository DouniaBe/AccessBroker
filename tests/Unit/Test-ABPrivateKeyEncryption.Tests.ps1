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

    # Generate isolated test keys instead of using the real CA.
    $encryptedKey = Join-Path $TestDrive 'encrypted_key'
    $unencryptedKey = Join-Path $TestDrive 'unencrypted_key'

    # This passphrase is intentionally public test data.
    # Never use this approach for an operational CA passphrase.
    $encryptedArguments = @(
        '-q'
        '-t'
        'ed25519'
        '-Z'
        'aes256-ctr'
        '-a'
        '16'
        '-N'
        'AccessBroker-Test-Only'
        '-f'
        $encryptedKey
    )

    $null = & $sshKeygen.Source @encryptedArguments 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw 'Could not generate an encrypted test key.'
    }

    $unencryptedArguments = @(
        '-q'
        '-t'
        'ed25519'
        '-N'
        ''
        '-f'
        $unencryptedKey
    )

    $null = & $sshKeygen.Source @unencryptedArguments 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw 'Could not generate an unencrypted test key.'
    }

    function Invoke-EncryptionCheck {
        param (
            [Parameter(Mandatory)]
            [string]$Path
        )

        # Test the private function without exporting it.
        & $module {
            param ($FilePath)

            Test-ABPrivateKeyEncryption -PrivateKeyPath $FilePath
        } $Path
    }

    function New-TestPrivateKeyFile {
        [CmdletBinding(SupportsShouldProcess)]
        [OutputType([string])]
        param (
            [Parameter(Mandatory)]
            [AllowEmptyString()]
            [string]$Content
        )

        $fileName = '{0}.key' -f [guid]::NewGuid()
        $filePath = Join-Path $TestDrive $fileName

        $contentParams = @{
            LiteralPath = $filePath
            Value       = $Content
            Encoding    = 'utf8'
            ErrorAction = 'Stop'
        }

        if (
            $PSCmdlet.ShouldProcess(
                $filePath,
                'Write test private key fixture'
            )
        ) {
            Set-Content @contentParams

            return $filePath
        }
    }

    function Get-TestKeyHeaderContent {
        [CmdletBinding()]
        [OutputType([string])]
        param (
            [Parameter(Mandatory)]
            [byte[]]$Bytes
        )

        # Construct synthetic headers to test malformed input
        # without modifying or exposing real private keys.
        $base64 = [Convert]::ToBase64String($Bytes)

        $content = @"
-----BEGIN OPENSSH PRIVATE KEY-----
$base64
-----END OPENSSH PRIVATE KEY-----
"@

        return $content
    }
}

Describe 'Test-ABPrivateKeyEncryption' {
    Context 'Encryption detection' {
        It 'recognizes an encrypted OpenSSH private key' {
            $result = Invoke-EncryptionCheck -Path $encryptedKey

            $result | Should -BeTrue
        }

        It 'recognizes an unencrypted OpenSSH private key' {
            $result = Invoke-EncryptionCheck -Path $unencryptedKey

            $result | Should -BeFalse
        }

        It 'returns a Boolean for an encrypted key' {
            $result = Invoke-EncryptionCheck -Path $encryptedKey

            $result | Should -BeOfType [bool]
        }

        It 'returns a Boolean for an unencrypted key' {
            $result = Invoke-EncryptionCheck -Path $unencryptedKey

            $result | Should -BeOfType [bool]
        }

        It 'returns consistent results for repeated checks' {
            $firstResult = Invoke-EncryptionCheck -Path $encryptedKey
            $secondResult = Invoke-EncryptionCheck -Path $encryptedKey

            $firstResult | Should -Be $secondResult
        }

        It 'supports private key paths containing spaces' {
            $path = Join-Path $TestDrive 'encrypted key with spaces'

            $copyParams = @{
                LiteralPath = $encryptedKey
                Destination = $path
                ErrorAction = 'Stop'
            }

            Copy-Item @copyParams

            Invoke-EncryptionCheck -Path $path |
                Should -BeTrue
        }
    }

    Context 'File validation' {
        It 'rejects a missing private key file' {
            $path = Join-Path $TestDrive 'missing.key'

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw
        }

        It 'rejects a directory instead of a private key' {
            {
                Invoke-EncryptionCheck -Path $TestDrive
            } | Should -Throw -ExpectedMessage '*filesystem file*'
        }

        It 'rejects an empty private key file' {
            $path = Join-Path $TestDrive 'empty.key'

            $fileParams = @{
                Path        = $path
                ItemType    = 'File'
                ErrorAction = 'Stop'
            }

            New-Item @fileParams | Out-Null

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*invalid size*'
        }

        It 'rejects an oversized private key file' {
            $path = New-TestPrivateKeyFile -Confirm:$false -Content ('A' * 65537)

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*invalid size*'
        }

        It 'rejects a public key instead of a private key' {
            $path = "$encryptedKey.pub"

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*OpenSSH private key format*'
        }

        It 'rejects a plain text file' {
            $path = New-TestPrivateKeyFile -Confirm:$false -Content 'Not an SSH key'

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*OpenSSH private key format*'
        }

        It 'rejects a symbolic link to a private key' {
            $linkPath = Join-Path $TestDrive 'linked_key'

            $linkParams = @{
                Path        = $linkPath
                ItemType    = 'SymbolicLink'
                Target      = $encryptedKey
                ErrorAction = 'Stop'
            }

            New-Item @linkParams | Out-Null

            {
                Invoke-EncryptionCheck -Path $linkPath
            } | Should -Throw -ExpectedMessage '*Symbolic links*'
        }
    }

    Context 'OpenSSH header validation' {
        It 'rejects invalid Base64 encoding' {
            $content = @'
-----BEGIN OPENSSH PRIVATE KEY-----
AAAAA
-----END OPENSSH PRIVATE KEY-----
'@

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*encoding is invalid*'
        }

        It 'rejects an incomplete OpenSSH header' {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes('short')

            $content = Get-TestKeyHeaderContent -Bytes $bytes

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*header is incomplete*'
        }

        It 'rejects an invalid OpenSSH magic value' {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes(
                "invalid-key-v1`0"
            )

            $content = Get-TestKeyHeaderContent -Bytes $bytes

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*header is invalid*'
        }

        It 'rejects missing encryption metadata' {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes(
                "openssh-key-v1`0"
            )

            $content = Get-TestKeyHeaderContent -Bytes $bytes

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*encryption header is incomplete*'
        }

        It 'rejects a zero-length encryption field' {
            $magic = [System.Text.Encoding]::ASCII.GetBytes(
                "openssh-key-v1`0"
            )

            $bytes = [byte[]]($magic + @(0, 0, 0, 0))

            $content = Get-TestKeyHeaderContent -Bytes $bytes

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*invalid length*'
        }

        It 'rejects a field length exceeding the available bytes' {
            $magic = [System.Text.Encoding]::ASCII.GetBytes(
                "openssh-key-v1`0"
            )

            $bytes = [byte[]]($magic + @(0, 0, 0, 10, 65))

            $content = Get-TestKeyHeaderContent -Bytes $bytes

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*invalid length*'
        }

        It 'rejects an unsupported encryption format' {
            $magic = [System.Text.Encoding]::ASCII.GetBytes(
                "openssh-key-v1`0"
            )

            $cipher = [System.Text.Encoding]::ASCII.GetBytes(
                'unsupported'
            )

            $kdf = [System.Text.Encoding]::ASCII.GetBytes(
                'bcrypt'
            )

            $bytes = [byte[]](
                $magic +
                @(0, 0, 0, $cipher.Length) +
                $cipher +
                @(0, 0, 0, $kdf.Length) +
                $kdf
            )

            $content = Get-TestKeyHeaderContent -Bytes $bytes

            $path = New-TestPrivateKeyFile -Confirm:$false -Content $content

            {
                Invoke-EncryptionCheck -Path $path
            } | Should -Throw -ExpectedMessage '*unsupported encryption format*'
        }
    }

    Context 'Read-only behavior' {
        It 'does not modify the encrypted private key' {
            $hashBefore = (
                Get-FileHash -LiteralPath $encryptedKey
            ).Hash

            $null = Invoke-EncryptionCheck -Path $encryptedKey

            $hashAfter = (
                Get-FileHash -LiteralPath $encryptedKey
            ).Hash

            $hashAfter | Should -BeExactly $hashBefore
        }

        It 'does not modify the unencrypted private key' {
            $hashBefore = (
                Get-FileHash -LiteralPath $unencryptedKey
            ).Hash

            $null = Invoke-EncryptionCheck -Path $unencryptedKey

            $hashAfter = (
                Get-FileHash -LiteralPath $unencryptedKey
            ).Hash

            $hashAfter | Should -BeExactly $hashBefore
        }
    }
}