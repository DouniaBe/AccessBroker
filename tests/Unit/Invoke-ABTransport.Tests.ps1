Describe 'Invoke-ABTransport' {

    BeforeAll {
        . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
        . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


        $privatePath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/Private'

        . (Join-Path -Path $privatePath `
            -ChildPath 'Invoke-ABNativeProcess.ps1')

        . (Join-Path -Path $privatePath `
            -ChildPath 'Invoke-ABOpenSsh.ps1')

        . (Join-Path -Path $privatePath `
            -ChildPath 'Invoke-ABFakeTransport.ps1')

        . (Join-Path -Path $privatePath `
            -ChildPath 'Invoke-ABTransport.ps1')

        function Invoke-ABTransportTest {

            param (

                [string]$Transport = 'Fake',

                [hashtable]$Options = @{}

            )

            $invokeParams = @{
                Server    = $script:abDispatchServer
                Action    = 'TestConnection'
                Transport = $Transport
            }

            foreach ($optionName in $Options.Keys) {

                $invokeParams[$optionName] = $Options[$optionName]

            }

            Invoke-ABTransport @invokeParams

        }

    }

    BeforeEach {

        $script:abDispatchKnownHostsPath = Join-Path `
            -Path $TestDrive `
            -ChildPath 'known_hosts'

        $identityPath = Join-Path `
            -Path $TestDrive `
            -ChildPath 'admin_key'

        $script:abDispatchServer = [pscustomobject]@{

            Host      = 'server-a.example.invalid'
            Port      = 22
            AdminUser = 'abadmin'
            KeyPath   = $identityPath
            Group     = 'group-a'

        }

        $script:abDispatchRealResult = [pscustomobject]@{

            Transport      = 'OpenSsh'
            Host           = 'server-a.example.invalid'
            Port           = 22
            Action         = 'TestConnection'
            Success        = $true
            ExitCode       = 0
            StandardOutput = 'Real transport mock'
            StandardError  = ''
            TimedOut       = $false
            DurationMs     = 125

        }

        $script:abDispatchFakeResult = [pscustomobject]@{

            Transport      = 'Fake'
            Host           = 'server-a.example.invalid'
            Port           = 22
            Action         = 'TestConnection'
            Success        = $true
            ExitCode       = 0
            StandardOutput = 'Fake transport mock'
            StandardError  = ''
            TimedOut       = $false
            DurationMs     = 25

        }

        Mock Invoke-ABOpenSsh {

            return $script:abDispatchRealResult

        }

        Mock Invoke-ABFakeTransport {

            return $script:abDispatchFakeResult

        }

        Mock Invoke-ABNativeProcess {

            throw 'The dispatcher must not start native processes.'

        }

    }

    Context 'Transport selection' {

        It 'Should require explicit transport selection' {

            $command = Get-Command -Name Invoke-ABTransport `
                -CommandType Function

            $parameterAttributes = @(

                $command.Parameters['Transport'].Attributes |
                    Where-Object {

                        $_ -is [System.Management.Automation.ParameterAttribute]

                    }

            )

            $mandatoryAttributes = @(

                $parameterAttributes |
                    Where-Object Mandatory -eq $true

            )

            ($mandatoryAttributes.Count -gt 0) | Should -BeTrue

        }

        It 'Should delegate OpenSsh requests to the real transport' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $result = Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options

            $result.Transport | Should -BeExactly 'OpenSsh'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should delegate Fake requests to the simulated transport' {

            $result = Invoke-ABTransportTest -Transport 'Fake'

            $result.Transport | Should -BeExactly 'Fake'

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should not start native processes directly' {

            Invoke-ABTransportTest -Transport 'Fake' | Out-Null

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Common parameter forwarding' {

        It 'Should forward the server object to OpenSsh transport' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Server.Host -eq $script:abDispatchServer.Host -and
                    $Server.Port -eq $script:abDispatchServer.Port -and
                    $Server.AdminUser -eq
                        $script:abDispatchServer.AdminUser -and
                    $Server.KeyPath -eq
                        $script:abDispatchServer.KeyPath -and
                    $Server.Group -eq $script:abDispatchServer.Group

                }

        }

        It 'Should forward the server object to Fake transport' {

            Invoke-ABTransportTest | Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Server.Host -eq $script:abDispatchServer.Host -and
                    $Server.Port -eq $script:abDispatchServer.Port -and
                    $Server.AdminUser -eq
                        $script:abDispatchServer.AdminUser -and
                    $Server.KeyPath -eq
                        $script:abDispatchServer.KeyPath -and
                    $Server.Group -eq $script:abDispatchServer.Group

                }

        }

        It 'Should forward action <ActionName> to OpenSsh' -ForEach @(

            @{ ActionName = 'TestConnection' }
            @{ ActionName = 'GetPlatform' }

        ) {

            $script:abDispatchExpectedAction = $ActionName

            $options = @{
                Action         = $ActionName
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -ceq $script:abDispatchExpectedAction

                }

        }

        It 'Should forward action <ActionName> to Fake' -ForEach @(

            @{ ActionName = 'TestConnection' }
            @{ ActionName = 'GetPlatform' }

        ) {

            $script:abDispatchExpectedAction = $ActionName

            Invoke-ABTransportTest `
                -Options @{ Action = $ActionName } |
                Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -ceq $script:abDispatchExpectedAction

                }

        }

        It 'Should forward default timeout values to OpenSsh' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 30 -and
                    $ConnectTimeoutSeconds -eq 10

                }

        }

        It 'Should forward default timeout values to Fake' {

            Invoke-ABTransportTest | Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 30 -and
                    $ConnectTimeoutSeconds -eq 10

                }

        }

        It 'Should forward custom timeout values to OpenSsh' {

            $options = @{
                KnownHostsPath        = $script:abDispatchKnownHostsPath
                TimeoutSeconds        = 45
                ConnectTimeoutSeconds = 15
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 45 -and
                    $ConnectTimeoutSeconds -eq 15

                }

        }

        It 'Should forward custom timeout values to Fake' {

            $options = @{
                TimeoutSeconds        = 60
                ConnectTimeoutSeconds = 20
            }

            Invoke-ABTransportTest `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 60 -and
                    $ConnectTimeoutSeconds -eq 20

                }

        }

    }

    Context 'OpenSsh-specific parameters' {

        It 'Should forward the known hosts file' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $KnownHostsPath -ceq
                        $script:abDispatchKnownHostsPath

                }

        }

        It 'Should reject OpenSsh without a known hosts path' {

            {

                Invoke-ABTransportTest -Transport 'OpenSsh'

            } | Should -Throw '*KnownHostsPath is required*'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a whitespace known hosts path' {

            {

                Invoke-ABTransportTest `
                    -Transport 'OpenSsh' `
                    -Options @{ KnownHostsPath = '   ' }

            } | Should -Throw '*KnownHostsPath is required*'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject scenario <ScenarioName> for OpenSsh' -ForEach @(

            @{ ScenarioName = 'Success' }
            @{ ScenarioName = 'ConnectionFailure' }
            @{ ScenarioName = 'AuthenticationFailure' }
            @{ ScenarioName = 'HostKeyFailure' }
            @{ ScenarioName = 'ChangedHostKey' }
            @{ ScenarioName = 'RemoteCommandFailure' }
            @{ ScenarioName = 'Timeout' }

        ) {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
                Scenario       = $ScenarioName
            }

            {

                Invoke-ABTransportTest `
                    -Transport 'OpenSsh' `
                    -Options $options

            } | Should -Throw '*Scenario is only supported by Fake*'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject simulated platform <PlatformName> for OpenSsh' -ForEach @(

            @{ PlatformName = 'Ubuntu' }
            @{ PlatformName = 'AlmaLinux' }

        ) {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
                Platform       = $PlatformName
            }

            {

                Invoke-ABTransportTest `
                    -Transport 'OpenSsh' `
                    -Options $options

            } | Should -Throw '*Platform is only supported by Fake*'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Fake-specific parameters' {

        It 'Should forward default simulation options' {

            Invoke-ABTransportTest | Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Scenario -ceq 'Success' -and
                    $Platform -ceq 'Ubuntu'

                }

        }

        It 'Should forward scenario <ScenarioName> to Fake' -ForEach @(

            @{ ScenarioName = 'Success' }
            @{ ScenarioName = 'ConnectionFailure' }
            @{ ScenarioName = 'AuthenticationFailure' }
            @{ ScenarioName = 'HostKeyFailure' }
            @{ ScenarioName = 'ChangedHostKey' }
            @{ ScenarioName = 'RemoteCommandFailure' }
            @{ ScenarioName = 'Timeout' }

        ) {

            $script:abDispatchExpectedScenario = $ScenarioName

            Invoke-ABTransportTest `
                -Options @{ Scenario = $ScenarioName } |
                Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Scenario -ceq $script:abDispatchExpectedScenario

                }

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should forward platform <PlatformName> to Fake' -ForEach @(

            @{ PlatformName = 'Ubuntu' }
            @{ PlatformName = 'AlmaLinux' }

        ) {

            $script:abDispatchExpectedPlatform = $PlatformName

            $options = @{
                Action   = 'GetPlatform'
                Platform = $PlatformName
            }

            Invoke-ABTransportTest `
                -Options $options |
                Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -ceq 'GetPlatform' -and
                    $Platform -ceq $script:abDispatchExpectedPlatform

                }

        }

        It 'Should reject a known hosts path for Fake transport' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            {

                Invoke-ABTransportTest `
                    -Transport 'Fake' `
                    -Options $options

            } | Should -Throw '*KnownHostsPath is only supported by OpenSsh*'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Dispatcher parameter validation' {

        It 'Should reject invalid input: <CaseName>' -ForEach @(

            @{
                CaseName = 'unsupported transport'
                TestOptions = @{
                    Transport = 'Unsupported'
                }
            }

            @{
                CaseName = 'empty transport'
                TestOptions = @{
                    Transport = ''
                }
            }

            @{
                CaseName = 'unsupported action'
                TestOptions = @{
                    Action = 'UnsupportedAction'
                }
            }

            @{
                CaseName = 'empty action'
                TestOptions = @{
                    Action = ''
                }
            }

            @{
                CaseName = 'arbitrary remote command'
                TestOptions = @{
                    Action = 'true; echo unexpected'
                }
            }

            @{
                CaseName = 'unsupported scenario'
                TestOptions = @{
                    Scenario = 'UnsupportedScenario'
                }
            }

            @{
                CaseName = 'unsupported platform'
                TestOptions = @{
                    Platform = 'UnsupportedPlatform'
                }
            }

            @{
                CaseName = 'zero process timeout'
                TestOptions = @{
                    TimeoutSeconds = 0
                }
            }

            @{
                CaseName = 'negative process timeout'
                TestOptions = @{
                    TimeoutSeconds = -1
                }
            }

            @{
                CaseName = 'excessive process timeout'
                TestOptions = @{
                    TimeoutSeconds = 601
                }
            }

            @{
                CaseName = 'zero connection timeout'
                TestOptions = @{
                    ConnectTimeoutSeconds = 0
                }
            }

            @{
                CaseName = 'negative connection timeout'
                TestOptions = @{
                    ConnectTimeoutSeconds = -1
                }
            }

            @{
                CaseName = 'excessive connection timeout'
                TestOptions = @{
                    ConnectTimeoutSeconds = 61
                }
            }

            @{
                CaseName = 'null server'
                TestOptions = @{
                    Server = $null
                }
            }

        ) {

            {

                Invoke-ABTransportTest -Options $TestOptions

            } | Should -Throw

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Transport result preservation' {

        It 'Should return a single structured OpenSsh result' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $result = @(

                Invoke-ABTransportTest `
                    -Transport 'OpenSsh' `
                    -Options $options

            )

            $result.Count | Should -Be 1

            $result[0] | Should -BeOfType ([pscustomobject])

        }

        It 'Should return a single structured Fake result' {

            $result = @(Invoke-ABTransportTest)

            $result.Count | Should -Be 1

            $result[0] | Should -BeOfType ([pscustomobject])

        }

        It 'Should preserve the complete OpenSsh result' {

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $result = Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options

            $expectedJson = $script:abDispatchRealResult |
                ConvertTo-Json -Compress

            $actualJson = $result |
                ConvertTo-Json -Compress

            $actualJson | Should -BeExactly $expectedJson

        }

        It 'Should preserve the complete Fake result' {

            $result = Invoke-ABTransportTest

            $expectedJson = $script:abDispatchFakeResult |
                ConvertTo-Json -Compress

            $actualJson = $result |
                ConvertTo-Json -Compress

            $actualJson | Should -BeExactly $expectedJson

        }

        It 'Should not modify the supplied server object' {

            $originalServer = $script:abDispatchServer |
                ConvertTo-Json -Compress

            Invoke-ABTransportTest | Out-Null

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options |
                Out-Null

            $currentServer = $script:abDispatchServer |
                ConvertTo-Json -Compress

            $currentServer | Should -BeExactly $originalServer

        }

    }

    Context 'Failure handling without automatic fallback' {

        It 'Should preserve an OpenSsh failure without switching to Fake' {

            $script:abDispatchRealResult.Success = $false

            $script:abDispatchRealResult.ExitCode = 255

            $script:abDispatchRealResult.StandardError = (
                'Permission denied (publickey).'
            )

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $result = Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options

            $result.Transport | Should -BeExactly 'OpenSsh'

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -Match 'Permission denied'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve a real host verification failure' {

            $script:abDispatchRealResult.Success = $false

            $script:abDispatchRealResult.ExitCode = 255

            $script:abDispatchRealResult.StandardError = (
                'Host key verification failed.'
            )

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $result = Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options

            $result.Success | Should -BeFalse

            $result.StandardError |
                Should -Match 'Host key verification failed'

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve an OpenSsh timeout without fallback' {

            $script:abDispatchRealResult.Success = $false

            $script:abDispatchRealResult.ExitCode = $null

            $script:abDispatchRealResult.TimedOut = $true

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $result = Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options

            $result.Success | Should -BeFalse

            $result.TimedOut | Should -BeTrue

            ($null -eq $result.ExitCode) | Should -BeTrue

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve a Fake failure without switching to OpenSsh' {

            $script:abDispatchFakeResult.Success = $false

            $script:abDispatchFakeResult.ExitCode = 255

            $script:abDispatchFakeResult.StandardError = (
                'Connection refused'
            )

            $result = Invoke-ABTransportTest `
                -Options @{ Scenario = 'ConnectionFailure' }

            $result.Transport | Should -BeExactly 'Fake'

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be 255

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should propagate an OpenSsh terminating error' {

            Mock Invoke-ABOpenSsh {

                throw 'Real transport execution failed.'

            }

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            {

                Invoke-ABTransportTest `
                    -Transport 'OpenSsh' `
                    -Options $options

            } | Should -Throw '*Real transport execution failed*'

            Should -Invoke Invoke-ABFakeTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should propagate a Fake terminating error' {

            Mock Invoke-ABFakeTransport {

                throw 'Simulated transport execution failed.'

            }

            {

                Invoke-ABTransportTest

            } | Should -Throw '*Simulated transport execution failed*'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Transport selection isolation' {

        It 'Should independently route consecutive transport requests' {

            $firstResult = Invoke-ABTransportTest `
                -Transport 'Fake'

            $options = @{
                KnownHostsPath = $script:abDispatchKnownHostsPath
            }

            $secondResult = Invoke-ABTransportTest `
                -Transport 'OpenSsh' `
                -Options $options

            $thirdResult = Invoke-ABTransportTest `
                -Transport 'Fake'

            $firstResult.Transport | Should -BeExactly 'Fake'

            $secondResult.Transport | Should -BeExactly 'OpenSsh'

            $thirdResult.Transport | Should -BeExactly 'Fake'

            Should -Invoke Invoke-ABOpenSsh `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABFakeTransport `
                -Times 2 `
                -Exactly `
                -Scope It

        }

        It 'Should not retry a failed transport automatically' {

            $script:abDispatchFakeResult.Success = $false

            $script:abDispatchFakeResult.ExitCode = 255

            Invoke-ABTransportTest | Out-Null

            Should -Invoke Invoke-ABFakeTransport `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

}