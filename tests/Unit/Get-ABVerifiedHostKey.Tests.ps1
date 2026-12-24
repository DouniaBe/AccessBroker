BeforeAll {

    $privatePath = Join-Path `
        -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')

    . (Join-Path $privatePath 'Get-ABPublicKeyFingerprint.ps1')

    . (Join-Path $privatePath 'Assert-ABTransportServer.ps1')
    . (Join-Path $privatePath 'Get-ABVerifiedHostKey.ps1')

    # Use a public test key without any operational credentials.
    # No corresponding private key is required by these tests.

    $script:abHostKeyData =
        'AAAAC3NzaC1lZDI1NTE5AAAAIJVRXk318SdPGZnEQR8Ikkuet0uCS2p3XrPLoqwkFvTF'

    $script:abTrustedFingerprint =
        'SHA256:g/at5NnA0kB9LYEc4Hg3LI03dzlD10YeSaHQElIlFZ8'

    $script:abKeyscanCommand = Get-Command `
        -Name 'ssh-keyscan' `
        -CommandType Application `
        -ErrorAction Stop |
        Select-Object -First 1

}

Describe 'Get-ABVerifiedHostKey' {

    BeforeEach {

        $script:abTestServer = [pscustomobject]@{
            Host = 'server-a.example.invalid'
            Port = 22
        }

        $script:abScanResponse = [pscustomobject]@{

            Success        = $true
            ExitCode       = 0

            StandardOutput = (
                '{0} ssh-ed25519 {1}' -f (
                    $script:abTestServer.Host,
                    $script:abHostKeyData
                )
            ) + "`n"

            StandardError  = ''
            TimedOut       = $false
            DurationMs     = 25

        }

        $script:abFingerprintResponse =
            $script:abTrustedFingerprint

        $script:abFingerprintFailure = $false

        $script:abTemporaryKeyPath = $null

        $script:abTemporaryDirectoryPath = $null

        $script:abTemporaryKeyContent = $null

        $script:abTemporaryDirectoryMode = $null

        $script:abScanArguments = @()

        $script:abScanExecutable = $null

        $script:abScanTimeout = $null

        Mock Invoke-ABNativeProcess {

            $script:abScanArguments = @($ArgumentList)

            $script:abScanExecutable = $FilePath

            $script:abScanTimeout = $TimeoutSeconds

            return $script:abScanResponse

        }

        Mock Get-ABPublicKeyFingerprint {

            $script:abTemporaryKeyPath = $PublicKeyPath

            $script:abTemporaryDirectoryPath =
                [System.IO.Path]::GetDirectoryName(
                    $PublicKeyPath
                )

            $script:abTemporaryKeyContent =
                [System.IO.File]::ReadAllText(
                    $PublicKeyPath
                )

            if ($IsLinux -or $IsMacOS) {

                $script:abTemporaryDirectoryMode =
                    [System.IO.File]::GetUnixFileMode(
                        $script:abTemporaryDirectoryPath
                    )

            }

            if ($script:abFingerprintFailure) {

                throw 'Simulated public key validation failure.'

            }

            return $script:abFingerprintResponse

        }

    }

    Context 'Successful host key verification' {

        It 'Should return a single structured verification result' {

            $verificationParams = @{
                Server = $script:abTestServer

                ExpectedFingerprint =
                    $script:abTrustedFingerprint
            }

            $results = @(
                Get-ABVerifiedHostKey @verificationParams
            )

            $results.Count | Should -Be 1

            $result = $results[0]

            $result | Should -BeOfType [pscustomobject]

            $result.Verified | Should -BeTrue

            $result.Host |
                Should -BeExactly $script:abTestServer.Host

            $result.Port | Should -Be 22

            $result.KeyType |
                Should -BeExactly 'ssh-ed25519'

            $result.Fingerprint |
                Should -BeExactly $script:abTrustedFingerprint

            $expectedEntry = '{0} ssh-ed25519 {1}' -f (
                $script:abTestServer.Host,
                $script:abHostKeyData
            )

            $result.KnownHostsEntry |
                Should -BeExactly $expectedEntry

        }

        It 'Should return only the expected result properties' {

            $result = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $expectedProperties = @(
                'Host'
                'Port'
                'KeyType'
                'Fingerprint'
                'KnownHostsEntry'
                'Verified'
            )

            $actualProperties = @(
                $result.PSObject.Properties.Name
            )

            $actualProperties.Count |
                Should -Be $expectedProperties.Count

            foreach ($propertyName in $expectedProperties) {

                $actualProperties |
                    Should -Contain $propertyName

            }

        }

        It 'Should retrieve and validate the host key exactly once' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 1 `
                -Exactly `
                -Scope It

        }

        It 'Should ignore informational comments and empty lines' {

            $validRecord = $script:abScanResponse.StandardOutput

            $script:abScanResponse.StandardOutput = (
                "# SSH banner`n`n" +
                $validRecord +
                "`n# Scan completed`n"
            )

            $result = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $result.Verified | Should -BeTrue

            $result.KnownHostsEntry |
                Should -Not -Match '#'

        }

        It 'Should accept CRLF line endings' {

            $script:abScanResponse.StandardOutput =
                $script:abScanResponse.StandardOutput.Replace(
                    "`n",
                    "`r`n"
                )

            $result = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $result.Verified | Should -BeTrue

        }

        It 'Should tolerate diagnostic stderr when the scan succeeds' {

            $script:abScanResponse.StandardError =
                'Informational SSH diagnostic'

            $result = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $result.Verified | Should -BeTrue

            $result.KnownHostsEntry |
                Should -Not -Match 'Informational'

        }

        It 'Should reconstruct the entry using the requested host' {

            $script:abScanResponse.StandardOutput =
                'SERVER-A.EXAMPLE.INVALID ssh-ed25519 {0}' -f (
                    $script:abHostKeyData
                )

            $result = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $result.KnownHostsEntry |
                Should -BeExactly (
                    'server-a.example.invalid ssh-ed25519 {0}' -f (
                        $script:abHostKeyData
                    )
                )

        }

    }

    Context 'Native process execution' {

        It 'Should use the discovered ssh-keyscan application' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $script:abScanExecutable |
                Should -BeExactly $script:abKeyscanCommand.Source

        }

        It 'Should pass each scan argument separately' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $expectedArguments = @(
                '-T'
                '15'
                '-p'
                '22'
                '-t'
                'ed25519'
                '--'
                'server-a.example.invalid'
            )

            $script:abScanArguments.Count |
                Should -Be $expectedArguments.Count

            for (
                $index = 0
                $index -lt $expectedArguments.Count
                $index++
            ) {

                $script:abScanArguments[$index] |
                    Should -BeExactly $expectedArguments[$index]

            }

        }

        It 'Should use the default process timeout' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $script:abScanTimeout | Should -Be 15

        }

        It 'Should apply a custom timeout to both execution layers' {

            $verificationParams = @{
                Server = $script:abTestServer

                ExpectedFingerprint =
                    $script:abTrustedFingerprint

                TimeoutSeconds = 25
            }

            $null = Get-ABVerifiedHostKey @verificationParams

            $script:abScanTimeout | Should -Be 25

            $script:abScanArguments[0] |
                Should -BeExactly '-T'

            $script:abScanArguments[1] |
                Should -BeExactly '25'

        }

        It 'Should reject a timed out scan' {

            $script:abScanResponse.TimedOut = $true

            $script:abScanResponse.Success = $false

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*timed out*'

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject an unsuccessful scan' {

            $script:abScanResponse.Success = $false

            $script:abScanResponse.ExitCode = 1

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*could not retrieve*'

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a nonzero exit code despite a success flag' {

            $script:abScanResponse.Success = $true

            $script:abScanResponse.ExitCode = 1

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*could not retrieve*'

        }

        It 'Should not expose raw process diagnostics on failure' {

            $script:abScanResponse.Success = $false

            $script:abScanResponse.ExitCode = 1

            $script:abScanResponse.StandardError =
                'Sensitive diagnostic test marker'

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage (
                'OpenSSH could not retrieve the server host key.'
            )

        }

        It 'Should reject a missing ssh-keyscan application' {

            Mock Get-Command {

                throw 'Simulated missing ssh-keyscan application.'

            } -ParameterFilter {

                $Name -contains 'ssh-keyscan'

            }

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*missing ssh-keyscan*'

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Server object validation' {

        It 'Should reject a missing Host property' {

            $server = [pscustomobject]@{
                Port = 22
            }

            {

                Get-ABVerifiedHostKey `
                    -Server $server `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage "*property 'Host'*"

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a missing Port property' {

            $server = [pscustomobject]@{
                Host = 'server-a.example.invalid'
            }

            {

                Get-ABVerifiedHostKey `
                    -Server $server `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage "*property 'Port'*"

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject invalid host: <Label>' -ForEach @(

            @{
                Label = 'null host'
                HostValue = $null
            }

            @{
                Label = 'empty host'
                HostValue = ''
            }

            @{
                Label = 'whitespace'
                HostValue = '   '
            }

            @{
                Label = 'numeric object'
                HostValue = 123
            }

            @{
                Label = 'command option'
                HostValue = '-f'
            }

            @{
                Label = 'user prefix'
                HostValue = 'admin@server.example.invalid'
            }

            @{
                Label = 'SSH URI'
                HostValue = 'ssh://server.example.invalid'
            }

            @{
                Label = 'embedded space'
                HostValue = 'server example.invalid'
            }

            @{
                Label = 'shell separator'
                HostValue = 'server;other'
            }

            @{
                Label = 'multiple destinations'
                HostValue = 'server-a,server-b'
            }

            @{
                Label = 'wildcard'
                HostValue = '*.example.invalid'
            }

            @{
                Label = 'embedded newline'
                HostValue = "server`nother"
            }

            @{
                Label = 'malformed IPv6'
                HostValue = '2001:::1'
            }

            @{
                Label = 'IPv6 scope identifier'
                HostValue = 'fe80::1%en0'
            }

            @{
                Label = 'bracketed IPv6'
                HostValue = '[2001:db8::1]'
            }

        ) {

            $server = [pscustomobject]@{
                Host = $HostValue
                Port = 22
            }

            {

                Get-ABVerifiedHostKey `
                    -Server $server `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject invalid port: <Label>' -ForEach @(

            @{
                Label = 'null'
                PortValue = $null
            }

            @{
                Label = 'zero'
                PortValue = 0
            }

            @{
                Label = 'negative'
                PortValue = -1
            }

            @{
                Label = 'above maximum'
                PortValue = 65536
            }

            @{
                Label = 'string'
                PortValue = '22'
            }

            @{
                Label = 'Int64'
                PortValue = [long]22
            }

            @{
                Label = 'floating point'
                PortValue = 22.5
            }

            @{
                Label = 'Boolean'
                PortValue = $true
            }

        ) {

            $server = [pscustomobject]@{
                Host = 'server-a.example.invalid'
                Port = $PortValue
            }

            {

                Get-ABVerifiedHostKey `
                    -Server $server `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*port must be an integer*'

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Fingerprint input validation' {

        It 'Should reject invalid expected fingerprint: <Label>' -ForEach @(

            @{
                Label = 'empty fingerprint'
                FingerprintValue = ''
            }

            @{
                Label = 'whitespace'
                FingerprintValue = '   '
            }

            @{
                Label = 'missing SHA256 prefix'
                FingerprintValue = ('A' * 43)
            }

            @{
                Label = 'incorrect prefix casing'
                FingerprintValue = (
                    'sha256:' + ('A' * 43)
                )
            }

            @{
                Label = 'MD5 fingerprint'
                FingerprintValue = 'MD5:00:11:22:33'
            }

            @{
                Label = 'too short'
                FingerprintValue = (
                    'SHA256:' + ('A' * 42)
                )
            }

            @{
                Label = 'too long'
                FingerprintValue = (
                    'SHA256:' + ('A' * 44)
                )
            }

            @{
                Label = 'padding character'
                FingerprintValue = (
                    'SHA256:' + ('A' * 42) + '='
                )
            }

            @{
                Label = 'invalid Base64 character'
                FingerprintValue = (
                    'SHA256:' + ('A' * 41) + '!A'
                )
            }

            @{
                Label = 'non-canonical final character'
                FingerprintValue = (
                    'SHA256:' + ('A' * 42) + 'B'
                )
            }

            @{
                Label = 'leading whitespace'
                FingerprintValue = (
                    ' SHA256:' + ('A' * 43)
                )
            }

            @{
                Label = 'trailing newline'
                FingerprintValue = (
                    'SHA256:' + ('A' * 43) + "`n"
                )
            }

        ) {

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $FingerprintValue

            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject an unsupported key algorithm' {

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint `
                    -KeyType 'dsa'

            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject invalid timeout <TimeoutValue>' -ForEach @(

            @{ TimeoutValue = 0 }
            @{ TimeoutValue = -1 }
            @{ TimeoutValue = 61 }

        ) {

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint `
                    -TimeoutSeconds $TimeoutValue

            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'SSH endpoint formatting' {

        It 'Should support destination <Label>' -ForEach @(

            @{
                Label = 'IPv4 on standard port'
                ServerHost = '192.0.2.10'
                ServerPort = 22
                HostIdentifier = '192.0.2.10'
            }

            @{
                Label = 'DNS on custom port'
                ServerHost = 'server-a.example.invalid'
                ServerPort = 2222
                HostIdentifier = '[server-a.example.invalid]:2222'
            }

            @{
                Label = 'IPv4 on custom port'
                ServerHost = '192.0.2.10'
                ServerPort = 2222
                HostIdentifier = '[192.0.2.10]:2222'
            }

            @{
                Label = 'IPv6 on standard port'
                ServerHost = '2001:db8::10'
                ServerPort = 22
                HostIdentifier = '2001:db8::10'
            }

            @{
                Label = 'IPv6 on custom port'
                ServerHost = '2001:db8::10'
                ServerPort = 2222
                HostIdentifier = '[2001:db8::10]:2222'
            }

            @{
                Label = 'minimum port'
                ServerHost = 'server-a.example.invalid'
                ServerPort = 1
                HostIdentifier = '[server-a.example.invalid]:1'
            }

            @{
                Label = 'maximum port'
                ServerHost = 'server-a.example.invalid'
                ServerPort = 65535
                HostIdentifier = '[server-a.example.invalid]:65535'
            }

        ) {

            $server = [pscustomobject]@{
                Host = $ServerHost
                Port = $ServerPort
            }

            $expectedEntry = '{0} ssh-ed25519 {1}' -f (
                $HostIdentifier,
                $script:abHostKeyData
            )

            $script:abScanResponse.StandardOutput =
                $expectedEntry

            $result = Get-ABVerifiedHostKey `
                -Server $server `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $result.Verified | Should -BeTrue

            $result.Host | Should -BeExactly $ServerHost

            $result.Port | Should -Be $ServerPort

            $result.KnownHostsEntry |
                Should -BeExactly $expectedEntry

            $script:abScanArguments[3] |
                Should -BeExactly ([string]$ServerPort)

            $script:abScanArguments[7] |
                Should -BeExactly $ServerHost

        }

    }

    Context 'Host key algorithm selection' {

        It 'Should support requested algorithm <RequestedType>' -ForEach @(

            @{
                RequestedType = 'rsa'
                ReturnedType = 'ssh-rsa'
                NativeType = 'rsa'
            }

            @{
                RequestedType = 'ecdsa'
                ReturnedType = 'ecdsa-sha2-nistp256'
                NativeType = 'ecdsa'
            }

            @{
                RequestedType = 'ecdsa'
                ReturnedType = 'ecdsa-sha2-nistp384'
                NativeType = 'ecdsa'
            }

            @{
                RequestedType = 'ecdsa'
                ReturnedType = 'ecdsa-sha2-nistp521'
                NativeType = 'ecdsa'
            }

            @{
                RequestedType = 'ED25519'
                ReturnedType = 'ssh-ed25519'
                NativeType = 'ed25519'
            }

        ) {

            # These synthetic key records test algorithm routing.
            # Cryptographic validation is mocked in this context.

            $script:abScanResponse.StandardOutput =
                '{0} {1} AQIDBA==' -f (
                    $script:abTestServer.Host,
                    $ReturnedType
                )

            $verificationParams = @{
                Server = $script:abTestServer

                ExpectedFingerprint =
                    $script:abTrustedFingerprint

                KeyType = $RequestedType
            }

            $result = Get-ABVerifiedHostKey @verificationParams

            $result.Verified | Should -BeTrue

            $result.KeyType |
                Should -BeExactly $ReturnedType

            $script:abScanArguments[5] |
                Should -BeExactly $NativeType

        }

        It 'Should reject a different algorithm than requested' {

            $script:abScanResponse.StandardOutput =
                'server-a.example.invalid ssh-rsa AQIDBA=='

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint `
                    -KeyType 'ed25519'

            } | Should -Throw -ExpectedMessage '*requested algorithm*'

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Host key response validation' {

        It 'Should reject missing or malformed response: <Label>' -ForEach @(

            @{
                Label = 'null output'
                ResponseValue = $null
                ExpectedMessage = '*returned no host key*'
            }

            @{
                Label = 'empty output'
                ResponseValue = ''
                ExpectedMessage = '*returned no host key*'
            }

            @{
                Label = 'whitespace output'
                ResponseValue = '   '
                ExpectedMessage = '*returned no host key*'
            }

            @{
                Label = 'numeric output'
                ResponseValue = 123
                ExpectedMessage = '*returned no host key*'
            }

            @{
                Label = 'comments only'
                ResponseValue = "# SSH banner`n"
                ExpectedMessage = '*exactly one host key record*'
            }

            @{
                Label = 'oversized output'
                ResponseValue = ('A' * 65537)
                ExpectedMessage = '*supported size limit*'
            }

            @{
                Label = 'missing key data'
                ResponseValue = (
                    'server-a.example.invalid ssh-ed25519'
                )
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'missing host'
                ResponseValue = 'ssh-ed25519 AQIDBA=='
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'unsupported algorithm'
                ResponseValue = (
                    'server-a.example.invalid ssh-dss AQIDBA=='
                )
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'host certificate'
                ResponseValue = (
                    'server-a.example.invalid ' +
                    'ssh-ed25519-cert-v01@openssh.com AQIDBA=='
                )
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'additional unexpected field'
                ResponseValue = (
                    'server-a.example.invalid ' +
                    'ssh-ed25519 AQIDBA== extra'
                )
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'revocation marker'
                ResponseValue = (
                    '@revoked server-a.example.invalid ' +
                    'ssh-ed25519 AQIDBA=='
                )
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'invalid Base64 alphabet'
                ResponseValue = (
                    'server-a.example.invalid ssh-ed25519 !!!!'
                )
                ExpectedMessage = '*invalid host key record*'
            }

            @{
                Label = 'invalid Base64 length'
                ResponseValue = (
                    'server-a.example.invalid ssh-ed25519 A'
                )
                ExpectedMessage = '*invalid Base64 data*'
            }

            @{
                Label = 'non-canonical Base64'
                ResponseValue = (
                    'server-a.example.invalid ssh-ed25519 AB=='
                )
                ExpectedMessage = '*non-canonical Base64 data*'
            }

            @{
                Label = 'wrong destination'
                ResponseValue = (
                    'server-b.example.invalid ssh-ed25519 AQIDBA=='
                )
                ExpectedMessage = '*requested destination*'
            }

            @{
                Label = 'wrong port'
                ResponseValue = (
                    '[server-a.example.invalid]:2222 ' +
                    'ssh-ed25519 AQIDBA=='
                )
                ExpectedMessage = '*requested destination*'
            }

            @{
                Label = 'multiple host identifiers'
                ResponseValue = (
                    'server-a.example.invalid,server-b.example.invalid ' +
                    'ssh-ed25519 AQIDBA=='
                )
                ExpectedMessage = '*requested destination*'
            }

            @{
                Label = 'wildcard host identifier'
                ResponseValue = (
                    '*.example.invalid ssh-ed25519 AQIDBA=='
                )
                ExpectedMessage = '*requested destination*'
            }

        ) {

            $script:abScanResponse.StandardOutput =
                $ResponseValue

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage $ExpectedMessage

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject multiple distinct host key records' {

            $firstRecord =
                $script:abScanResponse.StandardOutput

            $secondRecord =
                'server-a.example.invalid ssh-ed25519 AQIDBA=='

            $script:abScanResponse.StandardOutput =
                $firstRecord + $secondRecord

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*exactly one host key record*'

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject duplicate host key records' {

            $script:abScanResponse.StandardOutput =
                $script:abScanResponse.StandardOutput * 2

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*exactly one host key record*'

        }

        It 'Should reject an unexpected standard port response' {

            $server = [pscustomobject]@{
                Host = 'server-a.example.invalid'
                Port = 2222
            }

            {

                Get-ABVerifiedHostKey `
                    -Server $server `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*requested destination*'

            Should -Invoke `
                -CommandName Get-ABPublicKeyFingerprint `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Trusted fingerprint verification' {

        It 'Should reject a different valid fingerprint' {

            $script:abFingerprintResponse =
                'SHA256:' + ('A' * 43)

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*does not match the trusted fingerprint*'

        }

        It 'Should compare fingerprints case-sensitively' {

            $differentFingerprint =
                'SHA256:G/at5NnA0kB9LYEc4Hg3LI03dzlD10YeSaHQElIlFZ8'

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $differentFingerprint

            } | Should -Throw -ExpectedMessage '*does not match the trusted fingerprint*'

        }

        It 'Should reject invalid calculated fingerprint: <Label>' -ForEach @(

            @{
                Label = 'null'
                FingerprintValue = $null
            }

            @{
                Label = 'empty'
                FingerprintValue = ''
            }

            @{
                Label = 'numeric'
                FingerprintValue = 123
            }

            @{
                Label = 'malformed'
                FingerprintValue = 'invalid-fingerprint'
            }

            @{
                Label = 'non-canonical'
                FingerprintValue = (
                    'SHA256:' + ('A' * 42) + 'B'
                )
            }

        ) {

            $script:abFingerprintResponse =
                $FingerprintValue

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage '*invalid SHA256 fingerprint*'

        }

        It 'Should propagate public key validation failures' {

            $script:abFingerprintFailure = $true

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw -ExpectedMessage (
                '*public key validation failure*'
            )

        }

    }

    Context 'Temporary file handling' {

        It 'Should provide only public key content to the fingerprint helper' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $expectedContent = (
                'ssh-ed25519 {0}' -f $script:abHostKeyData
            ) + "`n"

            $script:abTemporaryKeyContent |
                Should -BeExactly $expectedContent

            $script:abTemporaryKeyContent |
                Should -Not -Match 'server-a.example.invalid'

        }

        It 'Should use an isolated temporary directory' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $directoryName = [System.IO.Path]::GetFileName(
                $script:abTemporaryDirectoryPath
            )

            $directoryName |
                Should -Match '^AccessBrokerHostKey-'

            [System.IO.Path]::GetFileName(
                $script:abTemporaryKeyPath
            ) | Should -BeExactly 'host.pub'

        }

        It 'Should restrict temporary directory permissions on Unix' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            if ($IsLinux -or $IsMacOS) {

                $expectedMode =
                    [System.IO.UnixFileMode]::UserRead -bor
                    [System.IO.UnixFileMode]::UserWrite -bor
                    [System.IO.UnixFileMode]::UserExecute

                $script:abTemporaryDirectoryMode |
                    Should -Be $expectedMode

            }
            else {

                $script:abTemporaryDirectoryMode |
                    Should -BeNullOrEmpty

            }

        }

        It 'Should remove the temporary public key after success' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $script:abTemporaryKeyPath |
                Should -Not -BeNullOrEmpty

            [System.IO.File]::Exists(
                $script:abTemporaryKeyPath
            ) | Should -BeFalse

        }

        It 'Should remove the temporary directory after success' {

            $null = Get-ABVerifiedHostKey `
                -Server $script:abTestServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

            $script:abTemporaryDirectoryPath |
                Should -Not -BeNullOrEmpty

            [System.IO.Directory]::Exists(
                $script:abTemporaryDirectoryPath
            ) | Should -BeFalse

        }

        It 'Should remove temporary files after a fingerprint mismatch' {

            $script:abFingerprintResponse =
                'SHA256:' + ('A' * 43)

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw

            $script:abTemporaryKeyPath |
                Should -Not -BeNullOrEmpty

            [System.IO.File]::Exists(
                $script:abTemporaryKeyPath
            ) | Should -BeFalse

            [System.IO.Directory]::Exists(
                $script:abTemporaryDirectoryPath
            ) | Should -BeFalse

        }

        It 'Should remove temporary files when fingerprint validation throws' {

            $script:abFingerprintFailure = $true

            {

                Get-ABVerifiedHostKey `
                    -Server $script:abTestServer `
                    -ExpectedFingerprint $script:abTrustedFingerprint

            } | Should -Throw

            $script:abTemporaryKeyPath |
                Should -Not -BeNullOrEmpty

            [System.IO.File]::Exists(
                $script:abTemporaryKeyPath
            ) | Should -BeFalse

            [System.IO.Directory]::Exists(
                $script:abTemporaryDirectoryPath
            ) | Should -BeFalse

        }

        It 'Should use a unique temporary directory for each invocation' {

            $verificationParams = @{
                Server = $script:abTestServer

                ExpectedFingerprint =
                    $script:abTrustedFingerprint
            }

            $null = Get-ABVerifiedHostKey @verificationParams

            $firstDirectory =
                $script:abTemporaryDirectoryPath

            $null = Get-ABVerifiedHostKey @verificationParams

            $secondDirectory =
                $script:abTemporaryDirectoryPath

            $firstDirectory |
                Should -Not -BeExactly $secondDirectory

            [System.IO.Directory]::Exists(
                $firstDirectory
            ) | Should -BeFalse

            [System.IO.Directory]::Exists(
                $secondDirectory
            ) | Should -BeFalse

        }

    }

}

Describe 'Get-ABVerifiedHostKey public key validation' {

    BeforeEach {

        $script:abValidationServer = [pscustomobject]@{
            Host = 'server-a.example.invalid'
            Port = 22
        }

        $script:abValidationResponse =
            'server-a.example.invalid ssh-ed25519 {0}' -f (
                $script:abHostKeyData
            )

        # Mock only network retrieval in this Describe block.
        # The real public key fingerprint helper is executed.

        Mock Invoke-ABNativeProcess {

            [pscustomobject]@{

                Success        = $true
                ExitCode       = 0
                StandardOutput = $script:abValidationResponse
                StandardError  = ''
                TimedOut       = $false
                DurationMs     = 10

            }

        }

    }

    It 'Should verify a real OpenSSH public key against its fingerprint' {

        $verificationParams = @{
            Server = $script:abValidationServer

            ExpectedFingerprint =
                $script:abTrustedFingerprint
        }

        $result = Get-ABVerifiedHostKey @verificationParams

        $result.Verified | Should -BeTrue

        $result.Fingerprint |
            Should -BeExactly $script:abTrustedFingerprint

        $result.KeyType |
            Should -BeExactly 'ssh-ed25519'

        $result.KnownHostsEntry |
            Should -BeExactly $script:abValidationResponse

    }

    It 'Should reject valid Base64 that does not contain a valid SSH key' {

        $script:abValidationResponse =
            'server-a.example.invalid ssh-ed25519 AQIDBA=='

        {

            Get-ABVerifiedHostKey `
                -Server $script:abValidationServer `
                -ExpectedFingerprint $script:abTrustedFingerprint

        } | Should -Throw

    }

    It 'Should reject a real public key with a different trusted fingerprint' {

        $differentFingerprint =
            'SHA256:' + ('A' * 43)

        {

            Get-ABVerifiedHostKey `
                -Server $script:abValidationServer `
                -ExpectedFingerprint $differentFingerprint

        } | Should -Throw -ExpectedMessage (
            '*does not match the trusted fingerprint*'
        )

    }

}