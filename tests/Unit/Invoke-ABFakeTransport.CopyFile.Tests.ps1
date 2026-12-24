BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')
    . (Join-Path $privatePath 'Invoke-ABOpenSsh.ps1')
    . (Join-Path $privatePath 'Invoke-ABFakeTransport.ps1')
}

Describe 'Invoke-ABFakeTransport CopyFile' {

    BeforeEach {

        $script:transferParams = @{

            Server = [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 2222
                AdminUser = 'abadmin'

                KeyPath = Join-Path $TestDrive `
                    'nonexistent-admin-key'

                Group = 'group-a'
            }

            Action = 'CopyFile'

            LocalPath = Join-Path $TestDrive `
                'nonexistent-deployment-file.txt'

            RemotePath = (
                'accessbroker-stage-0123456789abcdef0123456789abcdef.txt'
            )

            TimeoutSeconds        = 30
            ConnectTimeoutSeconds = 10
        }

        Mock Invoke-ABNativeProcess {

            throw 'Fake transport must not execute native processes.'
        }

        Mock Invoke-ABOpenSsh {

            throw 'Fake transport must not invoke real OpenSSH transport.'
        }
    }

    AfterEach {

        # Every simulated scenario must remain isolated
        # from real native processes and network operations.

        Should -Invoke Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke Invoke-ABOpenSsh `
            -Times 0 `
            -Exactly `
            -Scope It
    }

    Context 'Successful simulated transfer' {

        It 'Should return a successful structured result' {

            $params = $script:transferParams

            $result = Invoke-ABFakeTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Host | Should -Be $params.Server.Host
            $result.Port | Should -Be 2222
            $result.Action | Should -Be 'CopyFile'

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
            $result.TimedOut | Should -BeFalse
            $result.DurationMs | Should -Be 25

            $result.StandardOutput | Should -Be ''
            $result.StandardError | Should -Be ''
        }

        It 'Should not require an actual local deployment file' {

            $params = $script:transferParams

            Test-Path -LiteralPath $params.LocalPath |
                Should -BeFalse

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue

            Test-Path -LiteralPath $params.LocalPath |
                Should -BeFalse
        }

        It 'Should not require an actual SSH identity file' {

            $params = $script:transferParams

            Test-Path -LiteralPath $params.Server.KeyPath |
                Should -BeFalse

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue

            Test-Path -LiteralPath $params.Server.KeyPath |
                Should -BeFalse
        }

        It 'Should support simulated platform <PlatformName>' -ForEach @(

            @{ PlatformName = 'Ubuntu' }
            @{ PlatformName = 'AlmaLinux' }

        ) {

            $params = $script:transferParams

            $params.Platform = $PlatformName

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue
            $result.Action | Should -Be 'CopyFile'
        }

        It 'Should preserve an IPv6 destination' {

            $params = $script:transferParams

            $params.Server.Host = '2001:db8::10'

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue
            $result.Host | Should -Be '2001:db8::10'
        }

        It 'Should support deployment extension <Extension>' -ForEach @(

            @{ Extension = 'pub' }
            @{ Extension = 'conf' }
            @{ Extension = 'principals' }
            @{ Extension = 'txt' }

        ) {

            $params = $script:transferParams

            $params.RemotePath = (
                'accessbroker-stage-0123456789abcdef0123456789abcdef.{0}' -f
                $Extension
            )

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue
        }

        It 'Should return consistent responses for repeated requests' {

            $params = $script:transferParams

            $firstResult = Invoke-ABFakeTransport @params

            $secondResult = Invoke-ABFakeTransport @params

            ($firstResult | ConvertTo-Json -Compress) |
                Should -Be (
                    $secondResult | ConvertTo-Json -Compress
                )
        }
    }

    Context 'Action-specific parameters' {

        It 'Should reject a missing LocalPath' {

            $params = $script:transferParams

            $params.Remove('LocalPath')

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*requires both LocalPath and RemotePath*'
        }

        It 'Should reject a missing RemotePath' {

            $params = $script:transferParams

            $params.Remove('RemotePath')

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*requires both LocalPath and RemotePath*'
        }

        It 'Should reject transfer parameters for action <RemoteAction>' -ForEach @(

            @{ RemoteAction = 'TestConnection' }
            @{ RemoteAction = 'GetPlatform' }

        ) {

            $params = $script:transferParams

            $params.Action = $RemoteAction

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*only supported by CopyFile*'
        }
    }

    Context 'Local source path validation' {

        It 'Should reject a relative simulated source path' {

            $params = $script:transferParams

            $params.LocalPath = './deployment.txt'

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*absolute file system path*'
        }

        It 'Should reject control characters in a source path' {

            $params = $script:transferParams

            $params.LocalPath = (
                $params.LocalPath + "`ninvalid"
            )

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*unsupported control characters*'
        }
    }

    Context 'Remote destination validation' {

        It 'Should reject an unsafe destination: <Case>' -ForEach @(

            @{
                Case = 'absolute path'
                Destination = '/etc/ssh/sshd_config'
            }

            @{
                Case = 'directory traversal'
                Destination = '../../sshd_config'
            }

            @{
                Case = 'home expansion'
                Destination = '~/.ssh/authorized_keys'
            }

            @{
                Case = 'missing staging identifier'
                Destination = 'accessbroker-stage-test.txt'
            }

            @{
                Case = 'unsupported extension'
                Destination = 'accessbroker-stage-0123456789abcdef0123456789abcdef.sh'
            }

            @{
                Case = 'shell command separator'
                Destination = 'file.txt;id'
            }

            @{
                Case = 'wildcard'
                Destination = '*.txt'
            }

            @{
                Case = 'remote host prefix'
                Destination = 'otherhost:file.txt'
            }

            @{
                Case = 'remote option'
                Destination = '-v'
            }

            @{
                Case = 'newline'
                Destination = "file.txt`nother"
            }

        ) {

            $params = $script:transferParams

            $params.RemotePath = $Destination

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*valid temporary deployment filename*'
        }
    }

    Context 'Simulated failure scenarios' {

        It 'Should simulate <FailureScenario> without native execution' -ForEach @(

            @{
                FailureScenario = 'ConnectionFailure'
                ExpectedCode = 255
                ExpectedError = '*Connection refused*'
            }

            @{
                FailureScenario = 'AuthenticationFailure'
                ExpectedCode = 255
                ExpectedError = '*Permission denied (publickey).*'
            }

            @{
                FailureScenario = 'HostKeyFailure'
                ExpectedCode = 255
                ExpectedError = '*Host key verification failed*'
            }

            @{
                FailureScenario = 'ChangedHostKey'
                ExpectedCode = 255
                ExpectedError = '*REMOTE HOST IDENTIFICATION HAS CHANGED*'
            }

            @{
                FailureScenario = 'RemoteCommandFailure'
                ExpectedCode = 1
                ExpectedError = '*SCP file transfer failed*'
            }

        ) {

            $params = $script:transferParams

            $params.Scenario = $FailureScenario

            $result = Invoke-ABFakeTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be 'CopyFile'
            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be $ExpectedCode

            $result.StandardError |
                Should -BeLike $ExpectedError

            $result.StandardOutput | Should -Be ''
            $result.TimedOut | Should -BeFalse
        }

        It 'Should simulate a file transfer timeout' {

            $params = $script:transferParams

            $params.Scenario = 'Timeout'

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty

            $result.StandardError |
                Should -Be 'SCP process execution timed out.'

            $result.DurationMs | Should -Be 30000
        }

        It 'Should report a connection or process timeout' {

            $params = $script:transferParams

            $params.Scenario = 'Timeout'
            $params.TimeoutSeconds = 5
            $params.ConnectTimeoutSeconds = 10

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty

            $result.StandardError |
                Should -Be 'SSH connection or SCP process execution timed out.'

            $result.DurationMs | Should -Be 5000
        }
    }
}