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

Describe 'Invoke-ABTransport sudo actions' {

    BeforeEach {

        $script:sudoParams = @{

            Server = [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 2222
                AdminUser = 'abadmin'

                KeyPath = Join-Path `
                    $TestDrive `
                    'nonexistent-admin-key'

                Group = 'group-a'
            }

            Action                = 'ValidateSudo'
            Transport             = 'Fake'
            TimeoutSeconds        = 30
            ConnectTimeoutSeconds = 10
        }

        Mock Invoke-ABNativeProcess {

            throw 'Unit tests must not execute native processes.'
        }
    }

    AfterEach {

        Should -Invoke Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It
    }

    Context 'Certificate login and cleanup simulation' {

        It 'Should simulate certificate authentication' {

            $params = $script:sudoParams.Clone()
            $params.Action = 'TestCertificateLogin'
            $params.CertificatePath = '/tmp/validation-cert.pub'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue
            $result.Transport | Should -BeExactly 'Fake'
        }

        It 'Should reject certificate login without a certificate' {

            $params = $script:sudoParams.Clone()
            $params.Action = 'TestCertificateLogin'

            { Invoke-ABTransport @params } |
                Should -Throw '*CertificatePath*'
        }

        It 'Should reject certificate login through a recovery connection' {

            $params = $script:sudoParams.Clone()
            $params.Action = 'TestCertificateLogin'
            $params.CertificatePath = '/tmp/validation-cert.pub'
            $params.ControlPath = '/tmp/ab-0123456789abcdef0123456789abcdef/control'

            { Invoke-ABTransport @params } |
                Should -Throw '*ControlPath*'
        }

        It 'Should simulate removal of deployment staging files' {

            $params = $script:sudoParams.Clone()
            $params.Action = 'RemoveDeploymentFiles'
            $params.DeploymentId = '0123456789abcdef0123456789abcdef'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue
        }
    }

    Context 'Recovery connection simulation' {

        It 'Should simulate <ActionName>' -ForEach @(
            @{
                ActionName = 'StartRecoveryConnection'
                ExpectedOutput = 'AB_RECOVERY_STARTED'
            }
            @{
                ActionName = 'CheckRecoveryConnection'
                ExpectedOutput = 'AB_RECOVERY_READY'
            }
            @{
                ActionName = 'CloseRecoveryConnection'
                ExpectedOutput = 'AB_RECOVERY_CLOSED'
            }
        ) {

            $params = $script:sudoParams.Clone()
            $params.Action = $ActionName
            $params.ControlPath = '/tmp/ab-0123456789abcdef0123456789abcdef/control'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue
            $result.Transport | Should -BeExactly 'Fake'
            $result.StandardOutput | Should -BeExactly $ExpectedOutput
        }

        It 'Should reject missing or invalid control paths: <Case>' -ForEach @(
            @{
                Case = 'Missing socket'
                SocketPath = $null
            }
            @{
                Case = 'Arbitrary socket'
                SocketPath = '/tmp/other-socket'
            }
            @{
                Case = 'Relative socket'
                SocketPath = './control'
            }
        ) {

            $params = $script:sudoParams.Clone()
            $params.Action = 'StartRecoveryConnection'

            if ($null -ne $SocketPath) {
                $params.ControlPath = $SocketPath
            }

            { Invoke-ABTransport @params } |
                Should -Throw '*ControlPath*'

            $params.Remove('Transport')

            { Invoke-ABFakeTransport @params } |
                Should -Throw '*ControlPath*'
        }
    }

    Context 'Deployment action forwarding' {

        It 'Should simulate <ActionName> successfully' -ForEach @(
            @{
                ActionName = 'PrepareDeployment'
                ExpectedOutput = 'AB_PREPARED'
            }
            @{
                ActionName = 'ApplyDeployment'
                ExpectedOutput = "AB_CONFIGURATION_VALIDATED`nAB_RELOAD_SUCCEEDED"
            }
            @{
                ActionName = 'RollbackDeployment'
                ExpectedOutput = 'AB_ROLLBACK_SUCCEEDED'
            }
            @{
                ActionName = 'CompleteDeployment'
                ExpectedOutput = 'AB_COMPLETED'
            }
        ) {
            $params = $script:sudoParams.Clone()
            $params.Action = $ActionName
            $params.DeploymentId = '0123456789abcdef0123456789abcdef'

            $result = Invoke-ABTransport @params

            $result.Transport | Should -BeExactly 'Fake'
            $result.Action | Should -BeExactly $ActionName
            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
            $result.StandardOutput | Should -BeExactly $ExpectedOutput
        }

        It 'Should forward the deployment identifier to OpenSSH' {

            Mock Invoke-ABOpenSsh {
                [pscustomobject]@{
                    Success = $true
                }
            }

            $params = $script:sudoParams.Clone()
            $params.Transport = 'OpenSsh'
            $params.Action = 'PrepareDeployment'
            $params.DeploymentId = '0123456789abcdef0123456789abcdef'
            $params.KnownHostsPath = Join-Path $TestDrive 'known_hosts'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $Action -eq 'PrepareDeployment' -and
                    $DeploymentId -ceq '0123456789abcdef0123456789abcdef'
                }
        }

        It 'Should reject invalid identifiers in both simulation layers: <Case>' -ForEach @(
            @{
                Case = 'Missing identifier'
                Identifier = $null
                ActionName = 'PrepareDeployment'
            }
            @{
                Case = 'Invalid length'
                Identifier = 'abc'
                ActionName = 'ApplyDeployment'
            }
            @{
                Case = 'Uppercase identifier'
                Identifier = '0123456789ABCDEF0123456789ABCDEF'
                ActionName = 'RollbackDeployment'
            }
            @{
                Case = 'Invalid characters'
                Identifier = 'invalid;id'
                ActionName = 'CompleteDeployment'
            }
            @{
                Case = 'Unexpected identifier'
                Identifier = '0123456789abcdef0123456789abcdef'
                ActionName = 'ValidateSudo'
            }
        ) {
            $params = $script:sudoParams.Clone()
            $params.Action = $ActionName

            if ($null -ne $Identifier) {
                $params.DeploymentId = $Identifier
            }

            { Invoke-ABTransport @params } |
                Should -Throw '*DeploymentId*'

            $params.Remove('Transport')

            { Invoke-ABFakeTransport @params } |
                Should -Throw '*DeploymentId*'
        }

        It 'Should propagate a simulated deployment failure' {

            $params = $script:sudoParams.Clone()
            $params.Action = 'ApplyDeployment'
            $params.DeploymentId = '0123456789abcdef0123456789abcdef'
            $params.Scenario = 'RemoteCommandFailure'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Not -Be 0
        }
    }

    Context 'Transport selection and forwarding' {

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

        It 'Should delegate <RemoteAction> to OpenSSH' -ForEach @(

            @{ RemoteAction = 'GetSudoPolicy' }
            @{ RemoteAction = 'ValidateSudo' }
            @{ RemoteAction = 'ProbeSudoDenied' }
            @{ RemoteAction = 'ProbeSudoInvalidArguments' }

        ) {

            $params = $script:sudoParams

            $params.Action = $RemoteAction

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Action | Should -Be $RemoteAction

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq $script:sudoParams.Action -and

                    $KnownHostsPath -eq
                        $script:sudoParams.KnownHostsPath
                }

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should delegate <RemoteAction> to Fake transport' -ForEach @(

            @{ RemoteAction = 'GetSudoPolicy' }
            @{ RemoteAction = 'ValidateSudo' }
            @{ RemoteAction = 'ProbeSudoDenied' }
            @{ RemoteAction = 'ProbeSudoInvalidArguments' }

        ) {

            $params = $script:sudoParams

            $params.Action = $RemoteAction

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'Fake'
            $result.Action | Should -Be $RemoteAction

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq $script:sudoParams.Action
                }

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should forward configured sudo timeouts' {

            $params = $script:sudoParams

            $params.TimeoutSeconds = 45

            $params.ConnectTimeoutSeconds = 15

            $null = Invoke-ABTransport @params

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 45 -and

                    $ConnectTimeoutSeconds -eq 15
                }
        }

        It 'Should forward the new sudo policy scenario' {

            $params = $script:sudoParams

            $params.Action = 'GetSudoPolicy'

            $params.Scenario = 'SudoPolicyTooBroad'

            $params.Platform = 'AlmaLinux'

            $null = Invoke-ABTransport @params

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'GetSudoPolicy' -and

                    $Scenario -eq 'SudoPolicyTooBroad' -and

                    $Platform -eq 'AlmaLinux'
                }
        }

        It 'Should preserve a real sudo refusal without falling back to Fake' {

            Mock Invoke-ABOpenSsh {

                [pscustomobject]@{
                    Transport      = 'OpenSsh'
                    Host           = $Server.Host
                    Port           = $Server.Port
                    Action         = $Action
                    Success        = $false
                    ExitCode       = 1
                    StandardOutput = ''

                    StandardError = (
                        'sudo: a password is required'
                    )

                    TimedOut   = $false
                    DurationMs = 30
                }
            }

            $params = $script:sudoParams

            $params.Action = 'ProbeSudoDenied'

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            $result = Invoke-ABTransport @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1

            $result.StandardError |
                Should -Be 'sudo: a password is required'

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should preserve an exception without switching transport' {

            Mock Invoke-ABOpenSsh {

                throw 'Simulated SSH execution failure.'
            }

            $params = $script:sudoParams

            $params.Transport = 'OpenSsh'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*Simulated SSH execution failure*'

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

        It 'Should reject real sudo execution without known hosts' {

            $params = $script:sudoParams

            $params.Transport = 'OpenSsh'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*KnownHostsPath is required for OpenSsh transport*'
        }

        It 'Should reject simulation scenario <InvalidScenario> for real sudo execution' -ForEach @(

            @{ InvalidScenario = 'Success' }
            @{ InvalidScenario = 'SudoPolicyTooBroad' }
            @{ InvalidScenario = 'SudoProbeAllowed' }

        ) {

            $params = $script:sudoParams

            $params.Transport = 'OpenSsh'

            $params.Action = 'GetSudoPolicy'

            $params.Scenario = $InvalidScenario

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*Scenario is only supported by Fake transport*'
        }

        It 'Should reject a simulated platform for real sudo execution' {

            $params = $script:sudoParams

            $params.Transport = 'OpenSsh'

            $params.Platform = 'Ubuntu'

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*Platform is only supported by Fake transport*'
        }

        It 'Should reject a known hosts file for Fake sudo execution' {

            $params = $script:sudoParams

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'known_hosts'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*KnownHostsPath is only supported by OpenSsh transport*'
        }

        It 'Should reject file transfer parameters for sudo actions' {

            $params = $script:sudoParams

            $params.LocalPath = Join-Path `
                $TestDrive `
                'deployment.txt'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*only supported by CopyFile*'
        }

        It 'Should reject arbitrary privileged actions' {

            $params = $script:sudoParams

            $params.Action = 'RunRootShell'

            {
                Invoke-ABTransport @params
            } | Should -Throw
        }
    }

    Context 'Integrated Fake sudo transport' {

        BeforeEach {

            Mock Invoke-ABOpenSsh {

                throw 'Simulated sudo checks must not reach OpenSSH.'
            }
        }

        AfterEach {

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should return a simulated restricted sudo policy' {

            $params = $script:sudoParams

            $params.Action = 'GetSudoPolicy'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -Match (
                    [regex]::Escape(
                        'NOPASSWD: /usr/local/sbin/accessbroker-deploy validate'
                    )
                )
        }

        It 'Should return a simulated broad sudo policy' {

            $params = $script:sudoParams

            $params.Action = 'GetSudoPolicy'

            $params.Scenario = 'SudoPolicyTooBroad'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -Match 'NOPASSWD:\s*ALL'
        }

        It 'Should preserve successful sudo validation' {

            $params = $script:sudoParams

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -Be 'SSH configuration is valid.'
        }

        It 'Should preserve an expected refusal for <ProbeAction>' -ForEach @(

            @{ ProbeAction = 'ProbeSudoDenied' }
            @{ ProbeAction = 'ProbeSudoInvalidArguments' }

        ) {

            $params = $script:sudoParams

            $params.Action = $ProbeAction

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1

            $result.StandardError |
                Should -Be 'sudo: a password is required'
        }

        It 'Should preserve an unexpectedly allowed probe' {

            $params = $script:sudoParams

            $params.Action = 'ProbeSudoDenied'

            $params.Scenario = 'SudoProbeAllowed'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
        }

        It 'Should propagate an incompatible simulation scenario' {

            $params = $script:sudoParams

            $params.Scenario = 'SudoPolicyTooBroad'

            {
                Invoke-ABTransport @params
            } | Should -Throw '*only supported by GetSudoPolicy*'
        }

        It 'Should preserve a simulated process timeout' {

            $params = $script:sudoParams

            $params.Scenario = 'Timeout'

            $result = Invoke-ABTransport @params

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty
        }
    }
}