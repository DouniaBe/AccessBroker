BeforeAll {

    $script:abTrustPrivatePath = Join-Path `
        -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $script:abTrustPrivatePath 'Get-ABRuntimePaths.ps1')

    . (Join-Path $script:abTrustPrivatePath 'Initialize-ABRuntime.ps1')

    . (Join-Path $script:abTrustPrivatePath 'Assert-ABTransportServer.ps1')
    . (Join-Path $script:abTrustPrivatePath 'Get-ABVerifiedHostKey.ps1')

    . (Join-Path $script:abTrustPrivatePath 'Register-ABHostKey.ps1')

    # Public test fixture. No operational key or corresponding
    # private key is required.

    $script:abTrustKeyData =
        'AAAAC3NzaC1lZDI1NTE5AAAAIJVRXk318SdPGZnEQR8Ikkuet0uCS2p3XrPLoqwkFvTF'

    $script:abTrustFingerprint =
        'SHA256:g/at5NnA0kB9LYEc4Hg3LI03dzlD10YeSaHQElIlFZ8'

    $script:abTrustFileMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    $script:abTrustDirectoryMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::UserExecute
    )

    function Get-ABHostTrustTestResult {

        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param (

            [Parameter()]
            [string]$ServerHost = 'server-a.example.invalid',

            [Parameter()]
            [int]$Port = 22,

            [Parameter()]
            [string]$KeyType = 'ssh-ed25519',

            [Parameter()]
            [string]$KeyData = $script:abTrustKeyData,

            [Parameter()]
            [string]$Fingerprint = $script:abTrustFingerprint

        )

        $hostIdentifier = if ($Port -eq 22) {

            $ServerHost

        }
        else {

            '[{0}]:{1}' -f $ServerHost, $Port

        }

        return [pscustomobject]@{

            Host        = $ServerHost
            Port        = $Port
            KeyType     = $KeyType
            Fingerprint = $Fingerprint

            KnownHostsEntry = '{0} {1} {2}' -f (
                $hostIdentifier,
                $KeyType,
                $KeyData
            )

            Verified = $true

        }

    }

    function Set-ABHostTrustTestFile {

        [CmdletBinding(SupportsShouldProcess)]
        param (

            [Parameter(Mandatory)]
            [ValidateNotNullOrEmpty()]
            [string]$FilePath,

            [Parameter(Mandatory)]
            [AllowEmptyString()]
            [string]$Content

        )

        if (
            $PSCmdlet.ShouldProcess(
                $FilePath,
                'Write isolated host trust test fixture'
            )
        ) {

            $encoding = [System.Text.UTF8Encoding]::new(
                $false
            )

            [System.IO.File]::WriteAllText(
                $FilePath,
                $Content,
                $encoding
            )

            [System.IO.File]::SetUnixFileMode(
                $FilePath,
                $script:abTrustFileMode
            )

        }

    }

}

Describe 'Register-ABHostKey' {

    BeforeEach {

        # Every test receives its own isolated runtime directory.

        $runtimeName = 'runtime-{0}' -f [guid]::NewGuid()

        $runtimePath = Join-Path `
            -Path $TestDrive `
            -ChildPath $runtimeName

        $script:abTrustPaths = Initialize-ABRuntime `
            -RuntimePath $runtimePath

        $script:abTrustLockPath = Join-Path `
            -Path $script:abTrustPaths.SSHPath `
            -ChildPath 'known_hosts.lock'

        $script:abTrustServer = [pscustomobject]@{
            Host = 'server-a.example.invalid'
            Port = 22
        }

        $script:abTrustParams = @{

            Server = $script:abTrustServer

            ExpectedFingerprint =
                $script:abTrustFingerprint

            RuntimePath =
                $script:abTrustPaths.RootPath

            KeyType            = 'ed25519'
            TimeoutSeconds     = 15
            LockTimeoutSeconds = 2
            Confirm            = $false

        }

        $script:abTrustVerifiedKey =
            Get-ABHostTrustTestResult

        $script:abTrustVerificationFailure = $false

        Mock Get-ABVerifiedHostKey {

            if ($script:abTrustVerificationFailure) {

                throw 'Simulated host key verification failure.'

            }

            return $script:abTrustVerifiedKey

        }

    }

    Context 'Successful host key registration' {

        It 'Should register a verified host key in a new trust file' {

            $result = Register-ABHostKey @abTrustParams

            $result | Should -BeOfType [pscustomobject]

            $result.Status |
                Should -BeExactly 'Registered'

            $result.Verified | Should -BeTrue

            $result.Changed | Should -BeTrue

            $result.Host |
                Should -BeExactly $script:abTrustServer.Host

            $result.Port | Should -Be 22

            $result.KeyType |
                Should -BeExactly 'ssh-ed25519'

            $result.Fingerprint |
                Should -BeExactly $script:abTrustFingerprint

            $result.KnownHostsPath |
                Should -BeExactly $script:abTrustPaths.KnownHostsPath

            Test-Path `
                -LiteralPath $script:abTrustPaths.KnownHostsPath `
                -PathType Leaf |
                Should -BeTrue

            $actualContent = [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            )

            $expectedContent =
                $script:abTrustVerifiedKey.KnownHostsEntry + "`n"

            $actualContent |
                Should -BeExactly $expectedContent

        }

        It 'Should return exactly the documented result properties' {

            $result = Register-ABHostKey @abTrustParams

            $expectedProperties = @(
                'Host'
                'Port'
                'KeyType'
                'Fingerprint'
                'KnownHostsPath'
                'Verified'
                'Changed'
                'Status'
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

        It 'Should verify the host key exactly once' {

            $null = Register-ABHostKey @abTrustParams

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 1 `
                -Exactly `
                -Scope It

        }

        It 'Should pass the configured verification parameters' {

            $script:abTrustParams.TimeoutSeconds = 25

            $null = Register-ABHostKey @abTrustParams

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Server.Host -eq 'server-a.example.invalid' -and
                    $Server.Port -eq 22 -and
                    $ExpectedFingerprint -ceq
                        $script:abTrustFingerprint -and
                    $KeyType -eq 'ed25519' -and
                    $TimeoutSeconds -eq 25

                }

        }

        It 'Should create the trust file with 0600 permissions' {

            $null = Register-ABHostKey @abTrustParams

            $actualMode = [System.IO.File]::GetUnixFileMode(
                $script:abTrustPaths.KnownHostsPath
            )

            $actualMode |
                Should -Be $script:abTrustFileMode

        }

        It 'Should create a persistent lock with 0600 permissions' {

            $null = Register-ABHostKey @abTrustParams

            Test-Path `
                -LiteralPath $script:abTrustLockPath `
                -PathType Leaf |
                Should -BeTrue

            $actualMode = [System.IO.File]::GetUnixFileMode(
                $script:abTrustLockPath
            )

            $actualMode |
                Should -Be $script:abTrustFileMode

        }

        It 'Should preserve existing unrelated host key entries' {

            $otherKey = Get-ABHostTrustTestResult `
                -ServerHost 'server-b.example.invalid'

            $existingContent =
                $otherKey.KnownHostsEntry + "`n"

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $existingContent `
                -Confirm:$false

            $result = Register-ABHostKey @abTrustParams

            $result.Changed | Should -BeTrue

            $expectedContent = (
                $existingContent +
                $script:abTrustVerifiedKey.KnownHostsEntry +
                "`n"
            )

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $expectedContent

        }

        It 'Should preserve comments and blank lines' {

            $existingContent = "# AccessBroker test entries`n`n"

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $existingContent `
                -Confirm:$false

            $null = Register-ABHostKey @abTrustParams

            $expectedContent = (
                $existingContent +
                $script:abTrustVerifiedKey.KnownHostsEntry +
                "`n"
            )

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $expectedContent

        }

        It 'Should append a newline when the existing file has none' {

            $otherKey = Get-ABHostTrustTestResult `
                -ServerHost 'server-b.example.invalid'

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $otherKey.KnownHostsEntry `
                -Confirm:$false

            $null = Register-ABHostKey @abTrustParams

            $expectedContent = (
                $otherKey.KnownHostsEntry +
                "`n" +
                $script:abTrustVerifiedKey.KnownHostsEntry +
                "`n"
            )

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $expectedContent

        }

        It 'Should register a key in an existing empty trust file' {

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content '' `
                -Confirm:$false

            $result = Register-ABHostKey @abTrustParams

            $result.Status |
                Should -BeExactly 'Registered'

            $result.Changed | Should -BeTrue

        }

        It 'Should not create temporary files that remain after success' {

            $null = Register-ABHostKey @abTrustParams

            $temporaryFiles = @(

                Get-ChildItem `
                    -LiteralPath $script:abTrustPaths.SSHPath `
                    -Filter 'known_hosts.*.tmp' `
                    -Force

            )

            $temporaryFiles.Count | Should -Be 0

        }

        It 'Should write the trust file without a UTF-8 BOM' {

            $null = Register-ABHostKey @abTrustParams

            $actualBytes = [System.IO.File]::ReadAllBytes(
                $script:abTrustPaths.KnownHostsPath
            )

            $firstBytes = (
                $actualBytes[0..2] -join ','
            )

            $firstBytes |
                Should -Not -BeExactly '239,187,191'

        }

    }

    Context 'Registration idempotency' {

        It 'Should report an identical registration as Unchanged' {

            $firstResult = Register-ABHostKey @abTrustParams

            $secondResult = Register-ABHostKey @abTrustParams

            $firstResult.Status |
                Should -BeExactly 'Registered'

            $secondResult.Status |
                Should -BeExactly 'Unchanged'

            $secondResult.Verified | Should -BeTrue

            $secondResult.Changed | Should -BeFalse

        }

        It 'Should not duplicate an existing host key' {

            $null = Register-ABHostKey @abTrustParams

            $null = Register-ABHostKey @abTrustParams

            $records = @(

                Get-Content `
                    -LiteralPath $script:abTrustPaths.KnownHostsPath

            )

            $records.Count |
                Should -Be 1

            $records[0] |
                Should -BeExactly (
                    $script:abTrustVerifiedKey.KnownHostsEntry
                )

        }

        It 'Should preserve exact bytes for an unchanged registration' {

            $null = Register-ABHostKey @abTrustParams

            $beforeBytes = [Convert]::ToBase64String(
                [System.IO.File]::ReadAllBytes(
                    $script:abTrustPaths.KnownHostsPath
                )
            )

            $null = Register-ABHostKey @abTrustParams

            $afterBytes = [Convert]::ToBase64String(
                [System.IO.File]::ReadAllBytes(
                    $script:abTrustPaths.KnownHostsPath
                )
            )

            $afterBytes |
                Should -BeExactly $beforeBytes

        }

        It 'Should preserve the last write time for an unchanged entry' {

            $null = Register-ABHostKey @abTrustParams

            $beforeTime =
                [System.IO.File]::GetLastWriteTimeUtc(
                    $script:abTrustPaths.KnownHostsPath
                )

            $null = Register-ABHostKey @abTrustParams

            $afterTime =
                [System.IO.File]::GetLastWriteTimeUtc(
                    $script:abTrustPaths.KnownHostsPath
                )

            $afterTime |
                Should -Be $beforeTime

        }

        It 'Should recognize an identical hostname with different casing' {

            $existingKey = Get-ABHostTrustTestResult `
                -ServerHost 'SERVER-A.EXAMPLE.INVALID'

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $existingKey.KnownHostsEntry `
                -Confirm:$false

            $result = Register-ABHostKey @abTrustParams

            $result.Status |
                Should -BeExactly 'Unchanged'

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $existingKey.KnownHostsEntry

        }

        It 'Should verify the current host key before reporting Unchanged' {

            $null = Register-ABHostKey @abTrustParams

            $null = Register-ABHostKey @abTrustParams

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 2 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Host key conflicts' {

        It 'Should reject a different key for an existing endpoint' {

            $conflictingKey = Get-ABHostTrustTestResult `
                -KeyData 'AQIDBA=='

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $conflictingKey.KnownHostsEntry `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*conflicting host key*'

        }

        It 'Should reject a different algorithm for an existing endpoint' {

            $conflictingKey = Get-ABHostTrustTestResult `
                -KeyType 'ssh-rsa' `
                -KeyData 'AQIDBA=='

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $conflictingKey.KnownHostsEntry `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*conflicting host key*'

        }

        It 'Should preserve the original file when a key conflict occurs' {

            $conflictingKey = Get-ABHostTrustTestResult `
                -KeyData 'AQIDBA=='

            $originalContent = (
                $conflictingKey.KnownHostsEntry + "`n"
            )

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $originalContent `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $originalContent

        }

        It 'Should reject duplicate identical endpoint records' {

            $entry =
                $script:abTrustVerifiedKey.KnownHostsEntry

            $duplicateContent =
                "$entry`n$entry`n"

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $duplicateContent `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*duplicate endpoint records*'

        }

        It 'Should reject duplicate unrelated endpoint records' {

            $otherKey = Get-ABHostTrustTestResult `
                -ServerHost 'server-b.example.invalid'

            $entry = $otherKey.KnownHostsEntry

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content "$entry`n$entry`n" `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*duplicate endpoint records*'

        }

        It 'Should reject an alternate hostname representation' {

            $alternateKey = Get-ABHostTrustTestResult `
                -ServerHost 'server-a.example.invalid.'

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $alternateKey.KnownHostsEntry `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*alternate host identifier*'

        }

        It 'Should preserve the existing registration after verification failure' {

            $null = Register-ABHostKey @abTrustParams

            $originalContent = [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            )

            $script:abTrustVerificationFailure = $true

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*verification failure*'

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $originalContent

        }

    }

    Context 'Endpoint registration' {

        It 'Should support endpoint <Label>' -ForEach @(

            @{
                Label = 'IPv4'
                ServerHost = '192.0.2.10'
                ServerPort = 22
                ExpectedEndpoint = '192.0.2.10'
            }

            @{
                Label = 'custom DNS port'
                ServerHost = 'server-a.example.invalid'
                ServerPort = 2222
                ExpectedEndpoint = '[server-a.example.invalid]:2222'
            }

            @{
                Label = 'IPv4 custom port'
                ServerHost = '192.0.2.10'
                ServerPort = 2222
                ExpectedEndpoint = '[192.0.2.10]:2222'
            }

            @{
                Label = 'IPv6'
                ServerHost = '2001:db8::10'
                ServerPort = 22
                ExpectedEndpoint = '2001:db8::10'
            }

            @{
                Label = 'IPv6 custom port'
                ServerHost = '2001:db8::10'
                ServerPort = 2222
                ExpectedEndpoint = '[2001:db8::10]:2222'
            }

        ) {

            $script:abTrustParams.Server = [pscustomobject]@{
                Host = $ServerHost
                Port = $ServerPort
            }

            $script:abTrustVerifiedKey =
                Get-ABHostTrustTestResult `
                    -ServerHost $ServerHost `
                    -Port $ServerPort

            $result = Register-ABHostKey @abTrustParams

            $result.Status |
                Should -BeExactly 'Registered'

            $result.Host |
                Should -BeExactly $ServerHost

            $result.Port |
                Should -Be $ServerPort

            $expectedContent = (
                '{0} ssh-ed25519 {1}' -f (
                    $ExpectedEndpoint,
                    $script:abTrustKeyData
                )
            ) + "`n"

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $expectedContent

        }

        It 'Should allow separate registrations for different ports' {

            $null = Register-ABHostKey @abTrustParams

            $script:abTrustParams.Server = [pscustomobject]@{
                Host = 'server-a.example.invalid'
                Port = 2222
            }

            $script:abTrustVerifiedKey =
                Get-ABHostTrustTestResult -Port 2222

            $result = Register-ABHostKey @abTrustParams

            $result.Status |
                Should -BeExactly 'Registered'

            $records = @(

                Get-Content `
                    -LiteralPath $script:abTrustPaths.KnownHostsPath

            )

            $records.Count |
                Should -Be 2

        }

        It 'Should reject equivalent IPv6 addresses with alternate formatting' {

            $existingKey = Get-ABHostTrustTestResult `
                -ServerHost '2001:0db8:0:0:0:0:0:10'

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $existingKey.KnownHostsEntry `
                -Confirm:$false

            $script:abTrustParams.Server = [pscustomobject]@{
                Host = '2001:db8::10'
                Port = 22
            }

            $script:abTrustVerifiedKey =
                Get-ABHostTrustTestResult `
                    -ServerHost '2001:db8::10'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*alternate host identifier*'

        }

        It 'Should reject equivalent IPv4-mapped IPv6 endpoints' {

            $existingKey = Get-ABHostTrustTestResult `
                -ServerHost '::ffff:192.0.2.10'

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $existingKey.KnownHostsEntry `
                -Confirm:$false

            $script:abTrustParams.Server = [pscustomobject]@{
                Host = '192.0.2.10'
                Port = 22
            }

            $script:abTrustVerifiedKey =
                Get-ABHostTrustTestResult `
                    -ServerHost '192.0.2.10'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*alternate host identifier*'

        }

    }

    Context 'Verified host key contract' {

        It 'Should reject a failed host key verification' {

            $script:abTrustVerificationFailure = $true

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*verification failure*'

            Test-Path `
                -LiteralPath $script:abTrustPaths.KnownHostsPath |
                Should -BeFalse

            Test-Path `
                -LiteralPath $script:abTrustLockPath |
                Should -BeFalse

        }

        It 'Should reject a missing verification result' {

            $script:abTrustVerifiedKey = $null

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*requires a verified host key*'

            Test-Path `
                -LiteralPath $script:abTrustPaths.KnownHostsPath |
                Should -BeFalse

        }

        It 'Should reject an unverified result' {

            $script:abTrustVerifiedKey.Verified = $false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*requires a verified host key*'

            Test-Path `
                -LiteralPath $script:abTrustPaths.KnownHostsPath |
                Should -BeFalse

        }

        It 'Should reject a non-Boolean verification flag' {

            $script:abTrustVerifiedKey.Verified = 'true'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*requires a verified host key*'

        }

        It 'Should reject an inconsistent verified fingerprint' {

            $script:abTrustVerifiedKey.Fingerprint =
                'SHA256:' + ('A' * 43)

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*fingerprint is inconsistent*'

        }

        It 'Should reject an inconsistent verified hostname' {

            $script:abTrustVerifiedKey.Host =
                'server-b.example.invalid'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*destination is inconsistent*'

        }

        It 'Should reject an inconsistent verified port' {

            $script:abTrustVerifiedKey.Port = 2222

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*destination is inconsistent*'

        }

        It 'Should reject an invalid returned trust entry' {

            $script:abTrustVerifiedKey.KnownHostsEntry =
                'invalid-host-key-entry'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*invalid known_hosts entry*'

        }

        It 'Should reject a returned entry belonging to another host' {

            $script:abTrustVerifiedKey.KnownHostsEntry =
                'server-b.example.invalid ssh-ed25519 {0}' -f (
                    $script:abTrustKeyData
                )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*invalid known_hosts entry*'

        }

        It 'Should reject an inconsistent returned key algorithm' {

            $script:abTrustVerifiedKey.KeyType = 'ssh-rsa'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*invalid known_hosts entry*'

        }

    }

    Context 'Runtime directory security' {

        It 'Should reject an uninitialized runtime directory' {

            $script:abTrustParams.RuntimePath =
                Join-Path $TestDrive 'missing-runtime'

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*initialized first*'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a missing SSH runtime directory' {

            [System.IO.Directory]::Delete(
                $script:abTrustPaths.SSHPath
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*initialized first*'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject insecure directory permissions: <PathProperty>' -ForEach @(

            @{ PathProperty = 'RootPath' }

            @{ PathProperty = 'SSHPath' }

        ) {

            $directoryPath =
                $script:abTrustPaths.$PathProperty

            $insecureMode = (
                $script:abTrustDirectoryMode -bor
                [System.IO.UnixFileMode]::GroupRead
            )

            [System.IO.File]::SetUnixFileMode(
                $directoryPath,
                $insecureMode
            )

            try {

                {

                    Register-ABHostKey @abTrustParams

                } | Should -Throw -ExpectedMessage '*0700 permissions*'

                Should -Invoke `
                    -CommandName Get-ABVerifiedHostKey `
                    -Times 0 `
                    -Exactly `
                    -Scope It

            }
            finally {

                [System.IO.File]::SetUnixFileMode(
                    $directoryPath,
                    $script:abTrustDirectoryMode
                )

            }

        }

        It 'Should reject a symbolic runtime root' {

            $linkedRoot = Join-Path `
                -Path $TestDrive `
                -ChildPath (
                    'linked-root-{0}' -f [guid]::NewGuid()
                )

            $null = [System.IO.Directory]::CreateSymbolicLink(
                $linkedRoot,
                $script:abTrustPaths.RootPath
            )

            $script:abTrustParams.RuntimePath =
                $linkedRoot

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*symbolic links*'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a symbolic SSH runtime directory' {

            $targetDirectory = Join-Path `
                -Path $script:abTrustPaths.RootPath `
                -ChildPath 'external-ssh'

            $null = [System.IO.Directory]::CreateDirectory(
                $targetDirectory,
                $script:abTrustDirectoryMode
            )

            [System.IO.Directory]::Delete(
                $script:abTrustPaths.SSHPath
            )

            $null = [System.IO.Directory]::CreateSymbolicLink(
                $script:abTrustPaths.SSHPath,
                $targetDirectory
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*symbolic links*'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Host trust file security' {

        It 'Should reject insecure file permissions: <Target>' -ForEach @(

            @{ Target = 'known_hosts' }

            @{ Target = 'known_hosts.lock' }

        ) {

            $filePath = Join-Path `
                -Path $script:abTrustPaths.SSHPath `
                -ChildPath $Target

            Set-ABHostTrustTestFile `
                -FilePath $filePath `
                -Content '' `
                -Confirm:$false

            $insecureMode = (
                $script:abTrustFileMode -bor
                [System.IO.UnixFileMode]::GroupRead
            )

            [System.IO.File]::SetUnixFileMode(
                $filePath,
                $insecureMode
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*0600 permissions*'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

            [System.IO.File]::GetUnixFileMode(
                $filePath
            ) | Should -Be $insecureMode

        }

        It 'Should reject a directory in place of <Target>' -ForEach @(

            @{ Target = 'known_hosts' }

            @{ Target = 'known_hosts.lock' }

        ) {

            $filePath = Join-Path `
                -Path $script:abTrustPaths.SSHPath `
                -ChildPath $Target

            $null = [System.IO.Directory]::CreateDirectory(
                $filePath,
                $script:abTrustDirectoryMode
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*regular files*'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a symbolic link at <Target>' -ForEach @(

            @{ Target = 'known_hosts' }

            @{ Target = 'known_hosts.lock' }

        ) {

            $targetPath = Join-Path `
                -Path $script:abTrustPaths.RootPath `
                -ChildPath 'protected-target.txt'

            Set-ABHostTrustTestFile `
                -FilePath $targetPath `
                -Content 'Original protected content' `
                -Confirm:$false

            $linkPath = Join-Path `
                -Path $script:abTrustPaths.SSHPath `
                -ChildPath $Target

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $targetPath
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*symbolic links*'

            [System.IO.File]::ReadAllText(
                $targetPath
            ) | Should -BeExactly 'Original protected content'

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a dangling symbolic link at <Target>' -ForEach @(

            @{ Target = 'known_hosts' }

            @{ Target = 'known_hosts.lock' }

        ) {

            $missingTarget = Join-Path `
                -Path $script:abTrustPaths.RootPath `
                -ChildPath 'missing-target.txt'

            $linkPath = Join-Path `
                -Path $script:abTrustPaths.SSHPath `
                -ChildPath $Target

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $missingTarget
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*symbolic links*'

            Test-Path -LiteralPath $missingTarget |
                Should -BeFalse

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a named pipe at <Target>' -ForEach @(

            @{ Target = 'known_hosts' }

            @{ Target = 'known_hosts.lock' }

        ) {

            $pipePath = Join-Path `
                -Path $script:abTrustPaths.SSHPath `
                -ChildPath $Target

            $mkfifoCommand = Get-Command `
                -Name 'mkfifo' `
                -CommandType Application `
                -ErrorAction Stop |
                Select-Object -First 1

            $PSNativeCommandUseErrorActionPreference = $false

            $null = & $mkfifoCommand.Source '-m' '600' $pipePath

            if ($LASTEXITCODE -ne 0) {

                throw 'Could not create the isolated named pipe fixture.'

            }

            try {

                {

                    Register-ABHostKey @abTrustParams

                } | Should -Throw -ExpectedMessage '*regular files*'

                Should -Invoke `
                    -CommandName Get-ABVerifiedHostKey `
                    -Times 0 `
                    -Exactly `
                    -Scope It

            }
            finally {

                [System.IO.File]::Delete($pipePath)

            }

        }

    }

    Context 'Existing trust file validation' {

        It 'Should reject malformed existing record: <Label>' -ForEach @(

            @{
                Label = 'missing key data'
                Record = 'server-b.example.invalid ssh-ed25519'
            }

            @{
                Label = 'unsupported algorithm'
                Record = 'server-b.example.invalid ssh-dss AQIDBA=='
            }

            @{
                Label = 'wildcard host'
                Record = '*.example.invalid ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'multiple hosts'
                Record = 'server-b,server-c ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'hashed host'
                Record = '|1|YWJj|ZGVm ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'revocation marker'
                Record = '@revoked server-b.example.invalid ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'certificate authority marker'
                Record = '@cert-authority server-b.example.invalid ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'invalid port'
                Record = '[server-b.example.invalid]:65536 ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'zero port'
                Record = '[server-b.example.invalid]:0 ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'bracketed default port'
                Record = '[server-b.example.invalid]:22 ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'malformed IPv6'
                Record = '2001:::1 ssh-ed25519 AQIDBA=='
            }

            @{
                Label = 'invalid Base64'
                Record = 'server-b.example.invalid ssh-ed25519 A'
            }

            @{
                Label = 'non-canonical Base64'
                Record = 'server-b.example.invalid ssh-ed25519 AB=='
            }

            @{
                Label = 'additional unexpected field'
                Record = 'server-b.example.invalid ssh-ed25519 AQIDBA== extra'
            }

            @{
                Label = 'NUL character'
                Record = "server-b.example.invalid ssh-ed25519 AQIDBA==`0"
            }

        ) {

            $originalContent = $Record + "`n"

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $originalContent `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $originalContent

        }

        It 'Should reject an oversized trust file' {

            $originalContent = (
                'A' * 1048577
            )

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $originalContent `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw -ExpectedMessage '*supported size limit*'

            (Get-Item `
                -LiteralPath $script:abTrustPaths.KnownHostsPath
            ).Length | Should -Be 1048577

        }

        It 'Should reject invalid UTF-8 without changing the existing file' {

            [byte[]]$invalidBytes = @(
                0xC3
                0x28
            )

            [System.IO.File]::WriteAllBytes(
                $script:abTrustPaths.KnownHostsPath,
                $invalidBytes
            )

            [System.IO.File]::SetUnixFileMode(
                $script:abTrustPaths.KnownHostsPath,
                $script:abTrustFileMode
            )

            $beforeBytes = [Convert]::ToBase64String(
                $invalidBytes
            )

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw

            [Convert]::ToBase64String(
                [System.IO.File]::ReadAllBytes(
                    $script:abTrustPaths.KnownHostsPath
                )
            ) | Should -BeExactly $beforeBytes

        }

    }

    Context 'Exclusive lock handling' {

        It 'Should release the lock after successful registration' {

            $null = Register-ABHostKey @abTrustParams

            $lockStream = $null

            try {

                $lockStream = [System.IO.FileStream]::new(

                    $script:abTrustLockPath,

                    [System.IO.FileMode]::Open,

                    [System.IO.FileAccess]::ReadWrite,

                    [System.IO.FileShare]::None

                )

                $lockStream |
                    Should -Not -BeNullOrEmpty

            }
            finally {

                if ($null -ne $lockStream) {

                    $lockStream.Dispose()

                }

            }

        }

        It 'Should time out when another writer holds the lock' {

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustLockPath `
                -Content '' `
                -Confirm:$false

            $lockStream = [System.IO.FileStream]::new(

                $script:abTrustLockPath,

                [System.IO.FileMode]::Open,

                [System.IO.FileAccess]::ReadWrite,

                [System.IO.FileShare]::None

            )

            $script:abTrustParams.LockTimeoutSeconds = 1

            try {

                {

                    Register-ABHostKey @abTrustParams

                } | Should -Throw -ExpectedMessage '*configured timeout*'

                Test-Path `
                    -LiteralPath $script:abTrustPaths.KnownHostsPath |
                    Should -BeFalse

            }
            finally {

                $lockStream.Dispose()

            }

        }

        It 'Should allow registration after a held lock is released' {

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustLockPath `
                -Content '' `
                -Confirm:$false

            $lockStream = [System.IO.FileStream]::new(

                $script:abTrustLockPath,

                [System.IO.FileMode]::Open,

                [System.IO.FileAccess]::ReadWrite,

                [System.IO.FileShare]::None

            )

            $lockStream.Dispose()

            $result = Register-ABHostKey @abTrustParams

            $result.Status |
                Should -BeExactly 'Registered'

        }

        It 'Should release the lock after a conflicting registration' {

            $conflictingKey = Get-ABHostTrustTestResult `
                -KeyData 'AQIDBA=='

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $conflictingKey.KnownHostsEntry `
                -Confirm:$false

            {

                Register-ABHostKey @abTrustParams

            } | Should -Throw

            $lockStream = $null

            try {

                $lockStream = [System.IO.FileStream]::new(

                    $script:abTrustLockPath,

                    [System.IO.FileMode]::Open,

                    [System.IO.FileAccess]::ReadWrite,

                    [System.IO.FileShare]::None

                )

                $lockStream |
                    Should -Not -BeNullOrEmpty

            }
            finally {

                if ($null -ne $lockStream) {

                    $lockStream.Dispose()

                }

            }

        }

        It 'Should preserve the persistent lock after multiple transactions' {

            $null = Register-ABHostKey @abTrustParams

            $null = Register-ABHostKey @abTrustParams

            Test-Path `
                -LiteralPath $script:abTrustLockPath `
                -PathType Leaf |
                Should -BeTrue

        }

    }

    Context 'ShouldProcess support' {

        It 'Should not retrieve a host key when WhatIf is supplied' {

            $null = Register-ABHostKey `
                @abTrustParams `
                -WhatIf

            Should -Invoke `
                -CommandName Get-ABVerifiedHostKey `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should not create trust or lock files under WhatIf' {

            $null = Register-ABHostKey `
                @abTrustParams `
                -WhatIf

            Test-Path `
                -LiteralPath $script:abTrustPaths.KnownHostsPath |
                Should -BeFalse

            Test-Path `
                -LiteralPath $script:abTrustLockPath |
                Should -BeFalse

        }

        It 'Should preserve an existing trust file under WhatIf' {

            $originalContent =
                '# Existing trust file'

            Set-ABHostTrustTestFile `
                -FilePath $script:abTrustPaths.KnownHostsPath `
                -Content $originalContent `
                -Confirm:$false

            $null = Register-ABHostKey `
                @abTrustParams `
                -WhatIf

            [System.IO.File]::ReadAllText(
                $script:abTrustPaths.KnownHostsPath
            ) | Should -BeExactly $originalContent

            Test-Path `
                -LiteralPath $script:abTrustLockPath |
                Should -BeFalse

        }

        It 'Should expose WhatIf and Confirm parameters' {

            $command = Get-Command `
                -Name 'Register-ABHostKey' `
                -CommandType Function

            $command.Parameters.Keys |
                Should -Contain 'WhatIf'

            $command.Parameters.Keys |
                Should -Contain 'Confirm'

        }

    }

}

Describe 'Register-ABHostKey concurrent registration' {

    It 'Should preserve registrations submitted by four parallel workers' {

        $runtimePath = Join-Path `
            -Path $TestDrive `
            -ChildPath (
                'parallel-runtime-{0}' -f [guid]::NewGuid()
            )

        $runtimePaths = Initialize-ABRuntime `
            -RuntimePath $runtimePath

        $workerPrivatePath =
            $script:abTrustPrivatePath

        $fixtureKeyData =
            $script:abTrustKeyData

        $fixtureFingerprint =
            $script:abTrustFingerprint

        $serverNames = @(
            'server-1.example.invalid'
            'server-2.example.invalid'
            'server-3.example.invalid'
            'server-4.example.invalid'
        )

        # Pester mocks are not shared across worker runspaces.
        # Each worker receives an isolated verification stub.
        # The real registration and filesystem logic is used.

        $results = @(

            $serverNames | ForEach-Object -Parallel {

                $privatePath = $using:workerPrivatePath

                $testKeyData = $using:fixtureKeyData

                $trustedFingerprint =
                    $using:fixtureFingerprint

                $workerRuntimePath = $using:runtimePath

                . (Join-Path $privatePath 'Get-ABRuntimePaths.ps1')

                . (Join-Path $privatePath 'Register-ABHostKey.ps1')

                function Get-ABVerifiedHostKey {

                    [CmdletBinding()]
                    param (

                        [Parameter(Mandatory)]
                        [pscustomobject]$Server,

                        [Parameter(Mandatory)]
                        [string]$ExpectedFingerprint,

                        [Parameter()]
                        [string]$KeyType,

                        [Parameter()]
                        [int]$TimeoutSeconds

                    )

                    if (
                        $KeyType -ne 'ed25519' -or
                        $TimeoutSeconds -lt 1 -or
                        $ExpectedFingerprint -cne $trustedFingerprint
                    ) {

                        throw 'Unexpected parallel verification parameters.'

                    }

                    return [pscustomobject]@{

                        Host        = $Server.Host
                        Port        = $Server.Port
                        KeyType     = 'ssh-ed25519'
                        Fingerprint = $trustedFingerprint

                        KnownHostsEntry =
                            '{0} ssh-ed25519 {1}' -f (
                                $Server.Host,
                                $testKeyData
                            )

                        Verified = $true

                    }

                }

                $server = [pscustomobject]@{
                    Host = $_
                    Port = 22
                }

                $registrationParams = @{

                    Server = $server

                    ExpectedFingerprint =
                        $trustedFingerprint

                    RuntimePath = $workerRuntimePath

                    LockTimeoutSeconds = 10

                    Confirm = $false

                    ErrorAction = 'Stop'

                }

                try {

                    Register-ABHostKey @registrationParams

                }
                catch {

                    [pscustomobject]@{

                        Host   = $server.Host
                        Status = 'Failed'
                        Error  = $_.Exception.Message

                    }

                }

            } -ThrottleLimit 4

        )

        $failedResults = @(

            $results |
                Where-Object Status -ne 'Registered'

        )

        if ($failedResults.Count -gt 0) {

            $failureMessages = @(

                $failedResults |

                    ForEach-Object {

                        '{0}: {1}' -f $_.Host, $_.Error

                    }

            )

            throw (
                'Parallel registration failed: ' +
                ($failureMessages -join '; ')
            )

        }

        $results.Count |
            Should -Be $serverNames.Count

        $records = @(

            Get-Content `
                -LiteralPath $runtimePaths.KnownHostsPath

        )

        $records.Count |
            Should -Be $serverNames.Count

        foreach ($serverName in $serverNames) {

            $expectedEntry = '{0} ssh-ed25519 {1}' -f (
                $serverName,
                $fixtureKeyData
            )

            $records |
                Should -Contain $expectedEntry

        }

        $uniqueRecords = @(
            $records | Sort-Object -Unique
        )

        $uniqueRecords.Count |
            Should -Be $serverNames.Count

        $temporaryFiles = @(

            Get-ChildItem `
                -LiteralPath $runtimePaths.SSHPath `
                -Filter 'known_hosts.*.tmp' `
                -Force

        )

        $temporaryFiles.Count |
            Should -Be 0

    }

}