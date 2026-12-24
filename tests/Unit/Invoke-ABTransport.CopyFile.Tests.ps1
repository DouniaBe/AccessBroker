BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')
    . (Join-Path $privatePath 'Invoke-ABOpenSsh.ps1')
    . (Join-Path $privatePath 'Invoke-ABFakeTransport.ps1')
    . (Join-Path $privatePath 'Invoke-ABTransport.ps1')
}

Describe 'Invoke-ABTransport CopyFile' {

    BeforeEach {

        $script:transportParams = @{

            Server = [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 2222
                AdminUser = 'abadmin'

                KeyPath = Join-Path $TestDrive `
                    'nonexistent-admin-key'

                Group = 'group-a'
            }

            Action    = 'CopyFile'
            Transport = 'Fake'

            LocalPath = Join-Path $TestDrive `
                'nonexistent-deployment-file.txt'

            RemotePath = (
                'accessbroker-stage-0123456789abcdef0123456789abcdef.txt'
            )

            TimeoutSeconds        = 30
            ConnectTimeoutSeconds = 10
        }

        Mock Invoke-ABNativeProcess {

            throw 'Transport unit tests must not execute native processes.'
        }
    }

    AfterEach {

        Should -Invoke Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It
    }

    Context 'Transport selection and parameter forwarding' {

        BeforeEach {

            Mock Invoke-ABOpenSsh {

                [pscustomobject]@{
                    Transport      = 'OpenSsh'
                    Host           = $Server.Host
                    Port           = $Server.Port
                    Action         = $Action
                    Success        = $true
                    ExitCode       = 0
                    StandardOutput = ''
                    StandardError  = ''
                    TimedOut       = $false
                    DurationMs     = 45
                }
            }

            Mock Invoke-ABFakeTransport {

                [pscustomobject]@{
                    Transport      = 'Fake'
                    Host           = $Server.Host
                    Port           = $Server.Port
                    Action         = $Action
                    Success        = $true
                    ExitCode       = 0
                    StandardOutput = ''
                    StandardError  = ''
                    TimedOut       = $false
                    DurationMs     = 25
                }
            }
        }

        It 'Should delegate CopyFile to the selected OpenSSH transport' {

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Action | Should -Be 'CopyFile'
            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should delegate CopyFile to the selected Fake transport' {

            $params = $script:transportParams

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be 'CopyFile'
            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should forward all file transfer parameters to OpenSSH' {

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $params.TimeoutSeconds = 45
            $params.ConnectTimeoutSeconds = 15

            $null = Invoke-ABTransport @params

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'CopyFile' -and

                    $Server.Host -eq
                        $script:transportParams.Server.Host -and

                    $Server.Port -eq 2222 -and

                    $LocalPath -eq
                        $script:transportParams.LocalPath -and

                    $RemotePath -eq
                        $script:transportParams.RemotePath -and

                    $KnownHostsPath -eq
                        $script:transportParams.KnownHostsPath -and

                    $TimeoutSeconds -eq 45 -and

                    $ConnectTimeoutSeconds -eq 15
                }
        }

        It 'Should forward all file transfer parameters to Fake transport' {

            $params = $script:transportParams

            $params.Scenario = 'RemoteCommandFailure'
            $params.Platform = 'AlmaLinux'

            $params.TimeoutSeconds = 25
            $params.ConnectTimeoutSeconds = 5

            $null = Invoke-ABTransport @params

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'CopyFile' -and

                    $Server.Host -eq
                        $script:transportParams.Server.Host -and

                    $LocalPath -eq
                        $script:transportParams.LocalPath -and

                    $RemotePath -eq
                        $script:transportParams.RemotePath -and

                    $Scenario -eq 'RemoteCommandFailure' -and

                    $Platform -eq 'AlmaLinux' -and

                    $TimeoutSeconds -eq 25 -and

                    $ConnectTimeoutSeconds -eq 5
                }
        }

        It 'Should preserve the selected transport result' {

            $params = $script:transportParams

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Host | Should -Be $params.Server.Host
            $result.Port | Should -Be 2222
            $result.Action | Should -Be 'CopyFile'
            $result.ExitCode | Should -Be 0
            $result.Success | Should -BeTrue
            $result.TimedOut | Should -BeFalse
            $result.StandardOutput | Should -Be ''
            $result.StandardError | Should -Be ''
            $result.DurationMs | Should -Be 25
        }

        It 'Should preserve a real transfer failure without using Fake transport' {

            Mock Invoke-ABOpenSsh {

                [pscustomobject]@{
                    Transport      = 'OpenSsh'
                    Host           = $Server.Host
                    Port           = $Server.Port
                    Action         = $Action
                    Success        = $false
                    ExitCode       = 255
                    StandardOutput = ''
                    StandardError  = 'Host key verification failed.'
                    TimedOut       = $false
                    DurationMs     = 50
                }
            }

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -Be 'Host key verification failed.'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should propagate an OpenSSH exception without using Fake transport' {

            Mock Invoke-ABOpenSsh {

                throw 'Simulated OpenSSH execution failure.'
            }

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*Simulated OpenSSH execution failure*'

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'Parameter validation' {

        BeforeEach {

            Mock Invoke-ABOpenSsh {

                throw 'Invalid parameters must not reach OpenSSH.'
            }

            Mock Invoke-ABFakeTransport {

                throw 'Invalid parameters must not reach Fake transport.'
            }
        }

        AfterEach {

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject a missing LocalPath' {

            $params = $script:transportParams

            $params.Remove('LocalPath')

            {
                Invoke-ABTransport @params
            } | Should -Throw '*requires both LocalPath and RemotePath*'
        }

        It 'Should reject a missing RemotePath' {

            $params = $script:transportParams

            $params.Remove('RemotePath')

            {
                Invoke-ABTransport @params
            } | Should -Throw '*requires both LocalPath and RemotePath*'
        }

        It 'Should reject transfer parameters for action <RemoteAction>' -ForEach @(

            @{ RemoteAction = 'TestConnection' }
            @{ RemoteAction = 'GetPlatform' }

        ) {

            $params = $script:transportParams

            $params.Action = $RemoteAction

            {
                Invoke-ABTransport @params
            } | Should -Throw '*only supported by CopyFile*'
        }

        It 'Should require a trusted hosts file for real transfers' {

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*KnownHostsPath is required for OpenSsh transport*'
        }

        It 'Should reject a predefined scenario for real transfers' {

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $params.Scenario = 'Success'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*Scenario is only supported by Fake transport*'
        }

        It 'Should reject a simulated platform for real transfers' {

            $params = $script:transportParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $params.Platform = 'Ubuntu'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*Platform is only supported by Fake transport*'
        }

        It 'Should reject a known hosts file for Fake transfers' {

            $params = $script:transportParams

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*KnownHostsPath is only supported by OpenSsh transport*'
        }
    }

    Context 'Integrated Fake transport' {

        BeforeEach {

            Mock Invoke-ABOpenSsh {

                throw 'Fake transport must not reach OpenSSH.'
            }
        }

        AfterEach {

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should execute a simulated transfer through the actual Fake adapter' {

            $params = $script:transportParams

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be 'CopyFile'
            $result.Success | Should -BeTrue

            Test-Path -LiteralPath $params.LocalPath |
                Should -BeFalse
        }

        It 'Should preserve the simulated failure <FailureScenario>' -ForEach @(

            @{
                FailureScenario = 'ConnectionFailure'
                ExpectedCode = 255
            }

            @{
                FailureScenario = 'AuthenticationFailure'
                ExpectedCode = 255
            }

            @{
                FailureScenario = 'HostKeyFailure'
                ExpectedCode = 255
            }

            @{
                FailureScenario = 'ChangedHostKey'
                ExpectedCode = 255
            }

            @{
                FailureScenario = 'RemoteCommandFailure'
                ExpectedCode = 1
            }

        ) {

            $params = $script:transportParams

            $params.Scenario = $FailureScenario

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be 'CopyFile'
            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be $ExpectedCode

            $result.StandardError |
                Should -Not -BeNullOrEmpty
        }

        It 'Should preserve the simulated timeout result' {

            $params = $script:transportParams

            $params.Scenario = 'Timeout'

            $params.TimeoutSeconds = 5

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty
            $result.DurationMs | Should -Be 5000
        }

        It 'Should propagate destination validation failures from the adapter' {

            $params = $script:transportParams

            $params.RemotePath = '../../sshd_config'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*valid temporary deployment filename*'
        }

        It 'Should propagate local path validation failures from the adapter' {

            $params = $script:transportParams

            $params.LocalPath = './deployment.txt'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*absolute file system path*'
        }
    }
}