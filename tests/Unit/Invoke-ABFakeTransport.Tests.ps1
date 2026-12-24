Describe 'Invoke-ABFakeTransport' {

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

        function Invoke-ABFakeTransportTest {

            param (

                [string]$Action = 'TestConnection',

                [string]$Scenario = 'Success',

                [string]$Platform = 'Ubuntu',

                [int]$TimeoutSeconds = 30,

                [int]$ConnectTimeoutSeconds = 10

            )

            $invokeParams = @{
                Server                = $script:abFakeServer
                Action                = $Action
                Scenario              = $Scenario
                Platform              = $Platform
                TimeoutSeconds        = $TimeoutSeconds
                ConnectTimeoutSeconds = $ConnectTimeoutSeconds
            }

            Invoke-ABFakeTransport @invokeParams

        }

    }

    BeforeEach {

        # Use a nonexistent identity file to verify that the
        # simulated transport does not require SSH credentials.

        $script:abFakeKeyPath = Join-Path -Path $TestDrive `
            -ChildPath ('missing-key-' + [guid]::NewGuid().ToString())

        $script:abFakeServer = [pscustomobject]@{

            Host      = 'server-a.example.invalid'
            Port      = 22
            AdminUser = 'abadmin'
            KeyPath   = $script:abFakeKeyPath
            Group     = 'group-a'

        }

        # Prevent accidental use of the real transport.

        Mock Invoke-ABOpenSsh {

            throw 'Real SSH transport must not be called.'

        }

        Mock Invoke-ABNativeProcess {

            throw 'Native processes must not be started.'

        }

    }

    Context 'Successful execution and result structure' {

        It 'Should return a single structured result' {

            $result = @(Invoke-ABFakeTransportTest)

            $result.Count | Should -Be 1

            $result[0] | Should -BeOfType ([pscustomobject])

        }

        It 'Should identify the fake transport' {

            $result = Invoke-ABFakeTransportTest

            $result.Transport | Should -BeExactly 'Fake'

        }

        It 'Should return the requested server information' {

            $result = Invoke-ABFakeTransportTest

            $result.Host |
                Should -BeExactly 'server-a.example.invalid'

            $result.Port | Should -Be 22

            $result.Action | Should -BeExactly 'TestConnection'

        }

        It 'Should simulate successful execution by default' {

            $result = Invoke-ABFakeTransportTest

            $result.Success | Should -BeTrue

            $result.ExitCode | Should -Be 0

            $result.TimedOut | Should -BeFalse

            $result.StandardError | Should -BeExactly ''

            $result.DurationMs | Should -Be 25

        }

        It 'Should return no output for a successful connection test' {

            $result = Invoke-ABFakeTransportTest `
                -Action 'TestConnection'

            $result.StandardOutput | Should -BeExactly ''

        }

        It 'Should expose the expected transport result properties' {

            $expectedProperties = @(

                'Transport'
                'Host'
                'Port'
                'Action'
                'Success'
                'ExitCode'
                'StandardOutput'
                'StandardError'
                'TimedOut'
                'DurationMs'

            )

            $result = Invoke-ABFakeTransportTest

            $propertyNames = @(
                $result.PSObject.Properties.Name
            )

            ($propertyNames -join ',') |
                Should -BeExactly ($expectedProperties -join ',')

        }

        It 'Should preserve the expected result property types' {

            $result = Invoke-ABFakeTransportTest

            $result.Transport | Should -BeOfType ([string])

            $result.Host | Should -BeOfType ([string])

            $result.Port | Should -BeOfType ([int])

            $result.Action | Should -BeOfType ([string])

            $result.Success | Should -BeOfType ([bool])

            $result.ExitCode | Should -BeOfType ([int])

            $result.StandardOutput | Should -BeOfType ([string])

            $result.StandardError | Should -BeOfType ([string])

            $result.TimedOut | Should -BeOfType ([bool])

            $result.DurationMs | Should -BeOfType ([int])

        }

        It 'Should preserve a custom server port' {

            $script:abFakeServer.Port = 2222

            $result = Invoke-ABFakeTransportTest

            $result.Port | Should -Be 2222

            $result.Success | Should -BeTrue

        }

    }

    Context 'Simulated platform detection' {

        It 'Should return Ubuntu platform information by default' {

            $result = Invoke-ABFakeTransportTest `
                -Action 'GetPlatform'

            $result.Success | Should -BeTrue

            $result.Action | Should -BeExactly 'GetPlatform'

            $result.StandardOutput |
                Should -Match '(?m)^ID=ubuntu\r?$'

            $result.StandardOutput |
                Should -Match 'VERSION_ID="24.04"'

        }

        It 'Should return AlmaLinux platform information' {

            $invokeParams = @{
                Action   = 'GetPlatform'
                Platform = 'AlmaLinux'
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -Match '(?m)^ID=almalinux\r?$'

            $result.StandardOutput |
                Should -Match 'VERSION_ID="9"'

        }

        It 'Should accept both supported platform values' -ForEach @(

            @{ PlatformName = 'Ubuntu' }
            @{ PlatformName = 'AlmaLinux' }

        ) {

            $result = Invoke-ABFakeTransportTest `
                -Platform $PlatformName

            $result.Success | Should -BeTrue

            $result.StandardOutput | Should -BeExactly ''

        }

        It 'Should not expose platform information on failure' {

            $invokeParams = @{
                Action   = 'GetPlatform'
                Platform = 'Ubuntu'
                Scenario = 'AuthenticationFailure'
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.Success | Should -BeFalse

            $result.StandardOutput | Should -BeExactly ''

        }

    }

    Context 'Predefined failure scenarios' {

        It 'Should simulate <ScenarioName> correctly' -ForEach @(

            @{
                ScenarioName     = 'ConnectionFailure'
                ExpectedExitCode = 255
                ExpectedError    = 'Connection refused'
                ExpectedDuration = 50
            }

            @{
                ScenarioName     = 'AuthenticationFailure'
                ExpectedExitCode = 255
                ExpectedError    = 'Permission denied \(publickey\)'
                ExpectedDuration = 75
            }

            @{
                ScenarioName     = 'HostKeyFailure'
                ExpectedExitCode = 255
                ExpectedError    = 'Host key verification failed'
                ExpectedDuration = 50
            }

            @{
                ScenarioName     = 'ChangedHostKey'
                ExpectedExitCode = 255
                ExpectedError    = 'REMOTE HOST IDENTIFICATION HAS CHANGED'
                ExpectedDuration = 50
            }

            @{
                ScenarioName     = 'RemoteCommandFailure'
                ExpectedExitCode = 1
                ExpectedError    = 'Remote command execution failed'
                ExpectedDuration = 100
            }

        ) {

            $result = Invoke-ABFakeTransportTest `
                -Scenario $ScenarioName

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be $ExpectedExitCode

            $result.StandardError | Should -Match $ExpectedError

            $result.StandardOutput | Should -BeExactly ''

            $result.TimedOut | Should -BeFalse

            $result.DurationMs | Should -Be $ExpectedDuration

        }

        It 'Should identify the destination in a connection failure' {

            $script:abFakeServer.Host = 'server-b.example.invalid'

            $script:abFakeServer.Port = 2222

            $result = Invoke-ABFakeTransportTest `
                -Scenario 'ConnectionFailure'

            $result.StandardError |
                Should -Match 'server-b\.example\.invalid'

            $result.StandardError |
                Should -Match 'port 2222'

        }

        It 'Should identify the administrative user in an authentication failure' {

            $script:abFakeServer.AdminUser = 'deployment-admin'

            $result = Invoke-ABFakeTransportTest `
                -Scenario 'AuthenticationFailure'

            $result.StandardError |
                Should -Match 'deployment-admin@server-a\.example\.invalid'

        }

        It 'Should preserve the requested action during failure' {

            $invokeParams = @{
                Action   = 'GetPlatform'
                Scenario = 'RemoteCommandFailure'
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.Action | Should -BeExactly 'GetPlatform'

            $result.Success | Should -BeFalse

        }

    }

    Context 'Simulated timeout handling' {

        It 'Should simulate a timeout without an exit code' {

            $result = Invoke-ABFakeTransportTest `
                -Scenario 'Timeout'

            $result.Success | Should -BeFalse

            $result.TimedOut | Should -BeTrue

            ($null -eq $result.ExitCode) | Should -BeTrue

            $result.StandardError | Should -Match 'timed out'

            $result.StandardOutput | Should -BeExactly ''

        }

        It 'Should represent a timeout of <Seconds> seconds' -ForEach @(

            @{ Seconds = 1 }
            @{ Seconds = 10 }
            @{ Seconds = 30 }
            @{ Seconds = 600 }

        ) {

            $invokeParams = @{
                Scenario       = 'Timeout'
                TimeoutSeconds = $Seconds
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.DurationMs | Should -Be ($Seconds * 1000)

            $result.TimedOut | Should -BeTrue

        }

        It 'Should identify a simulated process timeout' {

            $invokeParams = @{
                Scenario              = 'Timeout'
                TimeoutSeconds        = 30
                ConnectTimeoutSeconds = 10
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.StandardError |
                Should -BeExactly 'SSH process execution timed out.'

        }

        It 'Should handle equal connection and process timeout limits' {

            $invokeParams = @{
                Scenario              = 'Timeout'
                TimeoutSeconds        = 10
                ConnectTimeoutSeconds = 10
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.StandardError | Should -BeExactly (
                'SSH connection or process execution timed out.'
            )

        }

        It 'Should limit the connection timeout to the process timeout' {

            $invokeParams = @{
                Scenario              = 'Timeout'
                TimeoutSeconds        = 5
                ConnectTimeoutSeconds = 15
            }

            $result = Invoke-ABFakeTransportTest @invokeParams

            $result.DurationMs | Should -Be 5000

            $result.StandardError |
                Should -Match 'connection or process'

        }

        It 'Should reject an invalid process timeout of <Seconds>' -ForEach @(

            @{ Seconds = -1 }
            @{ Seconds = 0 }
            @{ Seconds = 601 }

        ) {

            {

                Invoke-ABFakeTransportTest `
                    -TimeoutSeconds $Seconds

            } | Should -Throw

        }

        It 'Should reject an invalid connection timeout of <Seconds>' -ForEach @(

            @{ Seconds = -1 }
            @{ Seconds = 0 }
            @{ Seconds = 61 }

        ) {

            {

                Invoke-ABFakeTransportTest `
                    -ConnectTimeoutSeconds $Seconds

            } | Should -Throw

        }

    }

    Context 'Required server properties' {

        It 'Should reject a missing <PropertyName> property' -ForEach @(

            @{ PropertyName = 'Host' }
            @{ PropertyName = 'Port' }
            @{ PropertyName = 'AdminUser' }
            @{ PropertyName = 'KeyPath' }

        ) {

            $script:abFakeServer.PSObject.Properties.Remove(
                $PropertyName
            )

            {

                Invoke-ABFakeTransportTest

            } | Should -Throw "*$PropertyName*"

        }

        It 'Should reject a null server' {

            {

                $invokeParams = @{
                    Server = $null
                    Action = 'TestConnection'
                }

                Invoke-ABFakeTransport @invokeParams

            } | Should -Throw

        }

    }

    Context 'Server destination validation' {

        It 'Should accept a valid <AddressType> destination' -ForEach @(

            @{
                AddressType = 'hostname'
                Address     = 'server-a.example.invalid'
            }

            @{
                AddressType = 'IPv4'
                Address     = '192.0.2.10'
            }

            @{
                AddressType = 'IPv6'
                Address     = '2001:db8::10'
            }

            @{
                AddressType = 'IPv6 loopback'
                Address     = '::1'
            }

        ) {

            $script:abFakeServer.Host = $Address

            $result = Invoke-ABFakeTransportTest

            $result.Success | Should -BeTrue

            $result.Host | Should -BeExactly $Address

        }

        It 'Should reject an invalid destination: <CaseName>' -ForEach @(

            @{
                CaseName = 'null'
                BadHost  = $null
            }

            @{
                CaseName = 'empty'
                BadHost  = ''
            }

            @{
                CaseName = 'whitespace'
                BadHost  = ' '
            }

            @{
                CaseName = 'numeric input'
                BadHost  = 123
            }

            @{
                CaseName = 'option prefix'
                BadHost  = '-example'
            }

            @{
                CaseName = 'user prefix'
                BadHost  = 'admin@server'
            }

            @{
                CaseName = 'SSH URI'
                BadHost  = 'ssh://server'
            }

            @{
                CaseName = 'embedded whitespace'
                BadHost  = 'server a'
            }

            @{
                CaseName = 'shell separator'
                BadHost  = 'server;echo'
            }

            @{
                CaseName = 'newline'
                BadHost  = "server`nname"
            }

            @{
                CaseName = 'invalid IPv6'
                BadHost  = '2001:::db8'
            }

            @{
                CaseName = 'IPv6 zone identifier'
                BadHost  = 'fe80::1%eth0'
            }

        ) {

            $script:abFakeServer.Host = $BadHost

            {

                Invoke-ABFakeTransportTest

            } | Should -Throw

        }

    }

    Context 'Port and administrative user validation' {

        It 'Should accept valid port <PortNumber>' -ForEach @(

            @{ PortNumber = 1 }
            @{ PortNumber = 22 }
            @{ PortNumber = 2222 }
            @{ PortNumber = 65535 }

        ) {

            $script:abFakeServer.Port = $PortNumber

            $result = Invoke-ABFakeTransportTest

            $result.Port | Should -Be $PortNumber

            $result.Success | Should -BeTrue

        }

        It 'Should reject an invalid port: <CaseName>' -ForEach @(

            @{
                CaseName = 'zero'
                BadPort  = 0
            }

            @{
                CaseName = 'negative'
                BadPort  = -1
            }

            @{
                CaseName = 'above maximum'
                BadPort  = 65536
            }

            @{
                CaseName = 'numeric string'
                BadPort  = '22'
            }

            @{
                CaseName = 'floating point'
                BadPort  = 22.5
            }

            @{
                CaseName = 'null'
                BadPort  = $null
            }

        ) {

            $script:abFakeServer.Port = $BadPort

            {

                Invoke-ABFakeTransportTest

            } | Should -Throw '*port*'

        }

        It 'Should accept administrative user <UserName>' -ForEach @(

            @{ UserName = 'abadmin' }
            @{ UserName = 'deployment-admin' }
            @{ UserName = 'deployment_admin' }
            @{ UserName = 'admin.user' }

        ) {

            $script:abFakeServer.AdminUser = $UserName

            $result = Invoke-ABFakeTransportTest

            $result.Success | Should -BeTrue

        }

        It 'Should reject an invalid user: <CaseName>' -ForEach @(

            @{
                CaseName = 'null'
                BadUser  = $null
            }

            @{
                CaseName = 'empty'
                BadUser  = ''
            }

            @{
                CaseName = 'whitespace'
                BadUser  = ' '
            }

            @{
                CaseName = 'leading hyphen'
                BadUser  = '-admin'
            }

            @{
                CaseName = 'embedded whitespace'
                BadUser  = 'admin user'
            }

            @{
                CaseName = 'shell separator'
                BadUser  = 'admin;echo'
            }

            @{
                CaseName = 'host suffix'
                BadUser  = 'admin@server'
            }

            @{
                CaseName = 'numeric value'
                BadUser  = 123
            }

        ) {

            $script:abFakeServer.AdminUser = $BadUser

            {

                Invoke-ABFakeTransportTest

            } | Should -Throw '*administrative user*'

        }

    }

    Context 'Identity path requirements' {

        It 'Should reject an invalid identity path: <CaseName>' -ForEach @(

            @{
                CaseName = 'null'
                BadPath  = $null
            }

            @{
                CaseName = 'empty'
                BadPath  = ''
            }

            @{
                CaseName = 'whitespace'
                BadPath  = ' '
            }

            @{
                CaseName = 'numeric value'
                BadPath  = 123
            }

        ) {

            $script:abFakeServer.KeyPath = $BadPath

            {

                Invoke-ABFakeTransportTest

            } | Should -Throw '*identity file path*'

        }

        It 'Should not require an existing identity file' {

            Test-Path -LiteralPath $script:abFakeKeyPath |
                Should -BeFalse

            $result = Invoke-ABFakeTransportTest

            $result.Success | Should -BeTrue

        }

        It 'Should not create a missing identity file' {

            Invoke-ABFakeTransportTest | Out-Null

            Test-Path -LiteralPath $script:abFakeKeyPath |
                Should -BeFalse

        }

    }

    Context 'Approved actions and simulation options' {

        It 'Should reject an unsupported action' {

            {

                Invoke-ABFakeTransportTest `
                    -Action 'UnsupportedAction'

            } | Should -Throw

        }

        It 'Should reject an arbitrary remote command' {

            {

                Invoke-ABFakeTransportTest `
                    -Action 'true; echo unexpected'

            } | Should -Throw

        }

        It 'Should reject an unsupported platform' {

            {

                Invoke-ABFakeTransportTest `
                    -Platform 'UnsupportedPlatform'

            } | Should -Throw

        }

        It 'Should reject an unsupported scenario' {

            {

                Invoke-ABFakeTransportTest `
                    -Scenario 'UnsupportedScenario'

            } | Should -Throw

        }

        It 'Should reject an empty action' {

            {

                Invoke-ABFakeTransportTest -Action ''

            } | Should -Throw

        }

        It 'Should reject an empty scenario' {

            {

                Invoke-ABFakeTransportTest -Scenario ''

            } | Should -Throw

        }

    }

    Context 'Isolation from real transport operations' {

        It 'Should never invoke the real transport or native process helper' {

            $scenarios = @(

                'Success'
                'ConnectionFailure'
                'AuthenticationFailure'
                'HostKeyFailure'
                'ChangedHostKey'
                'RemoteCommandFailure'
                'Timeout'

            )

            foreach ($scenarioName in $scenarios) {

                Invoke-ABFakeTransportTest `
                    -Scenario $scenarioName |
                    Out-Null

            }

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should not modify the supplied server object' {

            $originalServer = $script:abFakeServer |
                ConvertTo-Json -Compress

            Invoke-ABFakeTransportTest | Out-Null

            $currentServer = $script:abFakeServer |
                ConvertTo-Json -Compress

            $currentServer | Should -BeExactly $originalServer

        }

        It 'Should return deterministic results for repeated calls' {

            $firstResult = Invoke-ABFakeTransportTest |
                ConvertTo-Json -Compress

            $secondResult = Invoke-ABFakeTransportTest |
                ConvertTo-Json -Compress

            $firstResult | Should -BeExactly $secondResult

        }

        It 'Should return independent results for different servers' {

            $firstResult = Invoke-ABFakeTransportTest

            $script:abFakeServer.Host = 'server-b.example.invalid'

            $script:abFakeServer.Port = 2222

            $secondResult = Invoke-ABFakeTransportTest `
                -Scenario 'ConnectionFailure'

            $firstResult.Host |
                Should -BeExactly 'server-a.example.invalid'

            $firstResult.Port | Should -Be 22

            $firstResult.Success | Should -BeTrue

            $secondResult.Host |
                Should -BeExactly 'server-b.example.invalid'

            $secondResult.Port | Should -Be 2222

            $secondResult.Success | Should -BeFalse

        }

        It 'Should not retain failure state between executions' {

            $firstResult = Invoke-ABFakeTransportTest `
                -Scenario 'AuthenticationFailure'

            $secondResult = Invoke-ABFakeTransportTest `
                -Scenario 'Success'

            $firstResult.Success | Should -BeFalse

            $firstResult.ExitCode | Should -Be 255

            $secondResult.Success | Should -BeTrue

            $secondResult.ExitCode | Should -Be 0

            $secondResult.StandardError | Should -BeExactly ''

        }

    }

    Context 'Multiple simulated server responses' {

        It 'Should independently simulate one hundred server requests' {

            $results = @(

                foreach ($serverNumber in 1..100) {

                    $server = [pscustomobject]@{

                        Host = (
                            'server-{0}.example.invalid' -f
                                $serverNumber
                        )

                        Port      = 22
                        AdminUser = 'abadmin'
                        KeyPath   = $script:abFakeKeyPath
                        Group     = 'group-a'

                    }

                    $scenario = if ($serverNumber % 10 -eq 0) {

                        'ConnectionFailure'

                    }
                    else {

                        'Success'

                    }

                    $invokeParams = @{
                        Server   = $server
                        Action   = 'TestConnection'
                        Scenario = $scenario
                    }

                    Invoke-ABFakeTransport @invokeParams

                }

            )

            $results.Count | Should -Be 100

            $uniqueHosts = @(

                $results.Host |
                    Sort-Object -Unique

            )

            $uniqueHosts.Count | Should -Be 100

            $successfulResults = @(

                $results |
                    Where-Object Success -eq $true

            )

            $failedResults = @(

                $results |
                    Where-Object Success -eq $false

            )

            $successfulResults.Count | Should -Be 90

            $failedResults.Count | Should -Be 10

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

}