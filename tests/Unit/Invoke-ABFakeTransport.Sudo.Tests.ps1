BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')
    . (Join-Path $privatePath 'Invoke-ABOpenSsh.ps1')
    . (Join-Path $privatePath 'Invoke-ABFakeTransport.ps1')
}

Describe 'Invoke-ABFakeTransport sudo actions' {

    BeforeEach {

        $script:sudoParams = @{

            Server = [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 2222
                AdminUser = 'administrator'

                KeyPath = Join-Path `
                    $TestDrive `
                    'nonexistent-admin-key'

                Group = 'group-a'
            }

            Action                = 'ValidateSudo'
            TimeoutSeconds        = 30
            ConnectTimeoutSeconds = 10
        }

        Mock Invoke-ABNativeProcess {

            throw 'Fake sudo actions must not execute native processes.'
        }

        Mock Invoke-ABOpenSsh {

            throw 'Fake sudo actions must not invoke OpenSSH.'
        }
    }

    AfterEach {

        Should -Invoke Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke Invoke-ABOpenSsh `
            -Times 0 `
            -Exactly `
            -Scope It
    }

    Context 'Simulated sudo policy listings' {

        It 'Should return a restricted policy for <PlatformName>' -ForEach @(

            @{
                PlatformName = 'Ubuntu'
                PasswordRule = '(ALL : ALL) ALL'
            }

            @{
                PlatformName = 'AlmaLinux'
                PasswordRule = '(ALL) ALL'
            }

        ) {

            $params = $script:sudoParams

            $params.Action = 'GetSudoPolicy'

            $params.Platform = $PlatformName

            $result = Invoke-ABFakeTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be 'GetSudoPolicy'
            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -Match ([regex]::Escape($PasswordRule))

            $result.StandardOutput |
                Should -Match (
                    [regex]::Escape(
                        '(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate'
                    )
                )

            $result.StandardOutput |
                Should -Not -Match 'NOPASSWD:\s*ALL'
        }

        It 'Should simulate unrestricted passwordless sudo permissions' {

            $params = $script:sudoParams

            $params.Action = 'GetSudoPolicy'

            $params.Scenario = 'SudoPolicyTooBroad'

            $result = Invoke-ABFakeTransport @params

            # The query succeeds even though its policy
            # content must be rejected by orchestration.

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -Match 'NOPASSWD:\s*ALL'
        }
    }

    Context 'Simulated authorized validation' {

        It 'Should return a successful SSH configuration validation' {

            $params = $script:sudoParams

            $result = Invoke-ABFakeTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be 'ValidateSudo'

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -Be 'SSH configuration is valid.'

            $result.TimedOut | Should -BeFalse
        }

        It 'Should preserve a validation command failure' {

            $params = $script:sudoParams

            $params.Scenario = 'RemoteCommandFailure'

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1

            $result.StandardError |
                Should -Be 'Remote command execution failed.'
        }

        It 'Should not require an actual SSH identity file' {

            $params = $script:sudoParams

            Test-Path -LiteralPath $params.Server.KeyPath |
                Should -BeFalse

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue

            Test-Path -LiteralPath $params.Server.KeyPath |
                Should -BeFalse
        }
    }

    Context 'Simulated restricted sudo probes' {

        It 'Should refuse <ProbeAction> under the default policy' -ForEach @(

            @{ ProbeAction = 'ProbeSudoDenied' }
            @{ ProbeAction = 'ProbeSudoInvalidArguments' }

        ) {

            $params = $script:sudoParams

            $params.Action = $ProbeAction

            $result = Invoke-ABFakeTransport @params

            $result.Action | Should -Be $ProbeAction
            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1

            $result.StandardOutput | Should -Be ''

            $result.StandardError |
                Should -Be 'sudo: a password is required'

            $result.TimedOut | Should -BeFalse
        }

        It 'Should simulate an unexpectedly allowed probe: <ProbeAction>' -ForEach @(

            @{ ProbeAction = 'ProbeSudoDenied' }
            @{ ProbeAction = 'ProbeSudoInvalidArguments' }

        ) {

            $params = $script:sudoParams

            $params.Action = $ProbeAction

            $params.Scenario = 'SudoProbeAllowed'

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -Not -BeNullOrEmpty
        }

        It 'Should distinguish a remote command failure from a sudo refusal' {

            $params = $script:sudoParams

            $params.Action = 'ProbeSudoDenied'

            $params.Scenario = 'RemoteCommandFailure'

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1

            $result.StandardError |
                Should -Be 'Remote command execution failed.'

            $result.StandardError |
                Should -Not -Match 'password is required'
        }
    }

    Context 'Simulated transport failures' {

        It 'Should preserve the transport failure <FailureScenario>' -ForEach @(

            @{
                FailureScenario = 'ConnectionFailure'
                ExpectedError = '*Connection refused*'
            }

            @{
                FailureScenario = 'AuthenticationFailure'
                ExpectedError = '*Permission denied (publickey).*'
            }

            @{
                FailureScenario = 'HostKeyFailure'
                ExpectedError = '*Host key verification failed*'
            }

            @{
                FailureScenario = 'ChangedHostKey'
                ExpectedError = '*REMOTE HOST IDENTIFICATION HAS CHANGED*'
            }

        ) {

            $params = $script:sudoParams

            $params.Scenario = $FailureScenario

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -BeLike $ExpectedError
        }

        It 'Should simulate a sudo process timeout' {

            $params = $script:sudoParams

            $params.Scenario = 'Timeout'

            $params.TimeoutSeconds = 5

            $result = Invoke-ABFakeTransport @params

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty
            $result.DurationMs | Should -Be 5000
        }
    }

    Context 'Scenario and action validation' {

        It 'Should reject a scenario incompatible with action <RemoteAction>' -ForEach @(

            @{
                RemoteAction = 'TestConnection'
                InvalidScenario = 'SudoPolicyTooBroad'

                ExpectedError = (
                    '*only supported by GetSudoPolicy*'
                )
            }

            @{
                RemoteAction = 'ValidateSudo'
                InvalidScenario = 'SudoPolicyTooBroad'

                ExpectedError = (
                    '*only supported by GetSudoPolicy*'
                )
            }

            @{
                RemoteAction = 'ValidateSudo'
                InvalidScenario = 'SudoProbeAllowed'

                ExpectedError = (
                    '*only supported by sudo rejection probes*'
                )
            }

            @{
                RemoteAction = 'GetSudoPolicy'
                InvalidScenario = 'SudoProbeAllowed'

                ExpectedError = (
                    '*only supported by sudo rejection probes*'
                )
            }

        ) {

            $params = $script:sudoParams

            $params.Action = $RemoteAction

            $params.Scenario = $InvalidScenario

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw $ExpectedError
        }

        It 'Should reject an unsupported arbitrary action' {

            $params = $script:sudoParams

            $params.Action = 'RunRootShell'

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw
        }

        It 'Should reject deployment paths for sudo actions' {

            $params = $script:sudoParams

            $params.LocalPath = Join-Path `
                $TestDrive `
                'deployment.txt'

            {
                Invoke-ABFakeTransport @params
            } | Should -Throw '*only supported by CopyFile*'
        }
    }
}