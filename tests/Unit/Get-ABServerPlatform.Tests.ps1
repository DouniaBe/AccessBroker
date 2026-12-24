BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path `
        -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')

    . (Join-Path $privatePath 'Invoke-ABOpenSsh.ps1')

    . (Join-Path $privatePath 'Invoke-ABFakeTransport.ps1')

    . (Join-Path $privatePath 'Invoke-ABTransport.ps1')

    . (Join-Path $privatePath 'Get-ABServerPlatform.ps1')

    function Get-ABPlatformTestResponse {

        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param (

            [Parameter(Mandatory)]
            [ValidateSet('TestConnection', 'GetPlatform')]
            [string]$Action,

            [Parameter()]
            [ValidateSet('OpenSsh', 'Fake')]
            [string]$Transport = 'Fake',

            [Parameter()]
            [AllowEmptyString()]
            [string]$StandardOutput = ''

        )

        return [pscustomobject]@{

            Host           = 'server-a.example.invalid'
            Port           = 22
            Transport      = $Transport
            Action         = $Action
            Success        = $true
            ExitCode       = 0
            StandardOutput = $StandardOutput
            StandardError  = ''
            TimedOut       = $false
            DurationMs     = [long]25

        }

    }

}

Describe 'Get-ABServerPlatform' {

    BeforeEach {

        $script:abPlatformServer = [pscustomobject]@{

            Host      = 'server-a.example.invalid'
            Port      = 22
            AdminUser = 'abadmin'
            KeyPath   = Join-Path $TestDrive 'fake-admin-key'
            Group     = 'group-a'

        }

        $script:abPlatformParams = @{

            Server    = $script:abPlatformServer
            Transport = 'Fake'

        }

        $script:abConnectionResponse =
            Get-ABPlatformTestResponse `
                -Action TestConnection

        $script:abPlatformResponse =
            Get-ABPlatformTestResponse `
                -Action GetPlatform `
                -StandardOutput (
                    "NAME=`"Ubuntu`"`n" +
                    "ID=ubuntu`n" +
                    "VERSION_ID=`"24.04`"`n"
                )

        $script:abPlatformCalls =
            [System.Collections.Generic.List[string]]::new()

        $script:abPlatformThrowAction = ''

        Mock Invoke-ABTransport {

            $script:abPlatformCalls.Add($Action)

            if ($script:abPlatformThrowAction -eq $Action) {

                throw 'Simulated transport exception with diagnostic data.'

            }

            if ($Action -eq 'TestConnection') {

                return $script:abConnectionResponse

            }

            return $script:abPlatformResponse

        }

    }

    Context 'Successful platform identification' {

        It 'Should return a single structured platform result' {

            $results = @(
                Get-ABServerPlatform @abPlatformParams
            )

            $results.Count | Should -Be 1

            $result = $results[0]

            $result | Should -BeOfType [pscustomobject]

            $result.Success | Should -BeTrue

            $result.ConnectionSucceeded | Should -BeTrue

            $result.PlatformIdentified | Should -BeTrue

            $result.PlatformSupported | Should -BeTrue

            $result.Platform |
                Should -BeExactly 'Ubuntu'

            $result.PlatformId |
                Should -BeExactly 'ubuntu'

            $result.VersionId |
                Should -BeExactly '24.04'

            $result.Host |
                Should -BeExactly $script:abPlatformServer.Host

            $result.Port | Should -Be 22

            $result.Transport |
                Should -BeExactly 'Fake'

            $result.Stage |
                Should -BeExactly 'Complete'

            $result.TimedOut | Should -BeFalse

            $result.ErrorCategory |
                Should -BeNullOrEmpty

            $result.ErrorMessage |
                Should -BeNullOrEmpty

        }

        It 'Should preserve transport exit codes and durations' {

            $script:abConnectionResponse.DurationMs = [long]12

            $script:abPlatformResponse.DurationMs = [long]30

            $result = Get-ABServerPlatform @abPlatformParams

            $result.ConnectionExitCode |
                Should -Be 0

            $result.PlatformExitCode |
                Should -Be 0

            $result.ConnectionDurationMs |
                Should -Be 12

            $result.PlatformDurationMs |
                Should -Be 30

        }

        It 'Should perform the connection test before platform detection' {

            $null = Get-ABServerPlatform @abPlatformParams

            $script:abPlatformCalls.Count |
                Should -Be 2

            $script:abPlatformCalls[0] |
                Should -BeExactly 'TestConnection'

            $script:abPlatformCalls[1] |
                Should -BeExactly 'GetPlatform'

        }

        It 'Should invoke each transport action exactly once' {

            $null = Get-ABServerPlatform @abPlatformParams

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'TestConnection'

                }

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'GetPlatform'

                }

        }

        It 'Should return all documented result properties' {

            $result = Get-ABServerPlatform @abPlatformParams

            $expectedProperties = @(

                'Host'
                'Port'
                'Transport'
                'ConnectionSucceeded'
                'PlatformIdentified'
                'PlatformSupported'
                'Platform'
                'PlatformId'
                'VersionId'
                'ConnectionExitCode'
                'PlatformExitCode'
                'ConnectionDurationMs'
                'PlatformDurationMs'
                'Success'
                'TimedOut'
                'Stage'
                'ErrorCategory'
                'ErrorMessage'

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

    }

    Context 'Supported operating system versions' {

        It 'Should identify <Label>' -ForEach @(

            @{
                Label = 'Ubuntu 24.04'
                DistributionId = 'ubuntu'
                VersionValue = '24.04'
                ExpectedPlatform = 'Ubuntu'
            }

            @{
                Label = 'AlmaLinux 9'
                DistributionId = 'almalinux'
                VersionValue = '9'
                ExpectedPlatform = 'AlmaLinux'
            }

            @{
                Label = 'AlmaLinux 9.0'
                DistributionId = 'almalinux'
                VersionValue = '9.0'
                ExpectedPlatform = 'AlmaLinux'
            }

            @{
                Label = 'AlmaLinux 9.6'
                DistributionId = 'almalinux'
                VersionValue = '9.6'
                ExpectedPlatform = 'AlmaLinux'
            }

            @{
                Label = 'AlmaLinux 9.10'
                DistributionId = 'almalinux'
                VersionValue = '9.10'
                ExpectedPlatform = 'AlmaLinux'
            }

        ) {

            $script:abPlatformResponse.StandardOutput = (

                'ID={0}' -f $DistributionId

            ) + "`n" + (

                'VERSION_ID="{0}"' -f $VersionValue

            ) + "`n"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

            $result.PlatformSupported | Should -BeTrue

            $result.Platform |
                Should -BeExactly $ExpectedPlatform

            $result.PlatformId |
                Should -BeExactly $DistributionId

            $result.VersionId |
                Should -BeExactly $VersionValue

        }

        It 'Should identify Ubuntu with unquoted values' {

            $script:abPlatformResponse.StandardOutput =
                "ID=ubuntu`nVERSION_ID=24.04"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

        }

        It 'Should identify Ubuntu with double-quoted values' {

            $script:abPlatformResponse.StandardOutput =
                'ID="ubuntu"' + "`n" + 'VERSION_ID="24.04"'

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

        }

        It 'Should identify Ubuntu with single-quoted values' {

            $script:abPlatformResponse.StandardOutput =
                "ID='ubuntu'`nVERSION_ID='24.04'"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

        }

        It 'Should accept CRLF line endings' {

            $script:abPlatformResponse.StandardOutput =
                "ID=ubuntu`r`nVERSION_ID=24.04`r`n"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

        }

        It 'Should accept fields in a different order' {

            $script:abPlatformResponse.StandardOutput =
                "VERSION_ID=24.04`nID=ubuntu"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

        }

        It 'Should ignore comments and empty lines' {

            $script:abPlatformResponse.StandardOutput = (
                "# Operating system information`n`n" +
                "ID=ubuntu`n" +
                "   # Version information`n" +
                "VERSION_ID=24.04`n`n"
            )

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

        }

        It 'Should ignore unrelated operating system fields' {

            $script:abPlatformResponse.StandardOutput = @(

                'NAME="Ubuntu"'
                'PRETTY_NAME="Ubuntu 24.04 LTS"'
                'ID_LIKE=debian'
                'ID=ubuntu'
                'VERSION_ID="24.04"'
                'HOME_URL="https://ubuntu.com/"'

            ) -join "`n"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

            $result.Platform |
                Should -BeExactly 'Ubuntu'

        }

    }

    Context 'Unsupported operating systems and versions' {

        It 'Should reject unsupported distribution <DistributionId>' -ForEach @(

            @{
                DistributionId = 'debian'
                VersionValue = '12'
            }

            @{
                DistributionId = 'fedora'
                VersionValue = '40'
            }

            @{
                DistributionId = 'rocky'
                VersionValue = '9'
            }

            @{
                DistributionId = 'rhel'
                VersionValue = '9'
            }

            @{
                DistributionId = 'arch'
                VersionValue = '2026'
            }

        ) {

            $script:abPlatformResponse.StandardOutput =
                "ID=$DistributionId`nVERSION_ID=$VersionValue"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.ConnectionSucceeded | Should -BeTrue

            $result.PlatformIdentified | Should -BeTrue

            $result.PlatformSupported | Should -BeFalse

            $result.Success | Should -BeFalse

            $result.Platform |
                Should -BeExactly 'Unknown'

            $result.PlatformId |
                Should -BeExactly $DistributionId

            $result.ErrorCategory |
                Should -BeExactly 'UnsupportedPlatform'

        }

        It 'Should reject version outside the MVP scope: <Label>' -ForEach @(

            @{
                Label = 'Ubuntu 22.04'
                DistributionId = 'ubuntu'
                VersionValue = '22.04'
                ExpectedPlatform = 'Ubuntu'
            }

            @{
                Label = 'Ubuntu 26.04'
                DistributionId = 'ubuntu'
                VersionValue = '26.04'
                ExpectedPlatform = 'Ubuntu'
            }

            @{
                Label = 'AlmaLinux 8'
                DistributionId = 'almalinux'
                VersionValue = '8'
                ExpectedPlatform = 'AlmaLinux'
            }

            @{
                Label = 'AlmaLinux 10'
                DistributionId = 'almalinux'
                VersionValue = '10'
                ExpectedPlatform = 'AlmaLinux'
            }

            @{
                Label = 'AlmaLinux 90'
                DistributionId = 'almalinux'
                VersionValue = '90'
                ExpectedPlatform = 'AlmaLinux'
            }

            @{
                Label = 'AlmaLinux non-release version'
                DistributionId = 'almalinux'
                VersionValue = '9-beta'
                ExpectedPlatform = 'AlmaLinux'
            }

        ) {

            $script:abPlatformResponse.StandardOutput =
                "ID=$DistributionId`nVERSION_ID=$VersionValue"

            $result = Get-ABServerPlatform @abPlatformParams

            $result.PlatformIdentified | Should -BeTrue

            $result.PlatformSupported | Should -BeFalse

            $result.Success | Should -BeFalse

            $result.Platform |
                Should -BeExactly $ExpectedPlatform

            $result.VersionId |
                Should -BeExactly $VersionValue

            $result.ErrorCategory |
                Should -BeExactly 'UnsupportedVersion'

        }

        It 'Should not use ID_LIKE as an alternative distribution identity' {

            $script:abPlatformResponse.StandardOutput = (
                "ID=rocky`n" +
                "ID_LIKE=almalinux`n" +
                'VERSION_ID=9'
            )

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.Platform |
                Should -BeExactly 'Unknown'

            $result.ErrorCategory |
                Should -BeExactly 'UnsupportedPlatform'

        }

    }

    Context 'Server object and parameter validation' {

        It 'Should reject a missing Host property' {

            $script:abPlatformParams.Server =
                [pscustomobject]@{ Port = 22 }

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage "*property 'Host'*"

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a missing Port property' {

            $script:abPlatformParams.Server =
                [pscustomobject]@{
                    Host = 'server-a.example.invalid'
                }

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage "*property 'Port'*"

        }

        It 'Should reject invalid host: <Label>' -ForEach @(

            @{
                Label = 'null'
                HostValue = $null
            }

            @{
                Label = 'empty'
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

        ) {

            $script:abPlatformParams.Server =
                [pscustomobject]@{
                    Host = $HostValue
                    Port = 22
                }

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage '*valid host*'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject invalid port: <Label>' -ForEach @(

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
                Label = 'floating point'
                PortValue = 22.5
            }

            @{
                Label = 'Int64'
                PortValue = [long]22
            }

            @{
                Label = 'null'
                PortValue = $null
            }

        ) {

            $script:abPlatformParams.Server =
                [pscustomobject]@{
                    Host = 'server-a.example.invalid'
                    Port = $PortValue
                }

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage '*port must be an integer*'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject an unsupported transport' {

            $script:abPlatformParams.Transport = 'Unsupported'

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject OpenSsh without a known_hosts path' {

            $script:abPlatformParams.Transport = 'OpenSsh'

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage '*KnownHostsPath is required*'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject KnownHostsPath for Fake transport' {

            $script:abPlatformParams.KnownHostsPath =
                Join-Path $TestDrive 'known_hosts'

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage '*only supported by OpenSsh*'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject simulation parameter <ParameterName> for OpenSsh' -ForEach @(

            @{
                ParameterName = 'ConnectionScenario'
                ParameterValue = 'Success'
            }

            @{
                ParameterName = 'PlatformScenario'
                ParameterValue = 'Success'
            }

            @{
                ParameterName = 'SimulatedPlatform'
                ParameterValue = 'Ubuntu'
            }

        ) {

            $script:abPlatformParams.Transport = 'OpenSsh'

            $script:abPlatformParams.KnownHostsPath =
                Join-Path $TestDrive 'known_hosts'

            $script:abPlatformParams[$ParameterName] =
                $ParameterValue

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw -ExpectedMessage '*Simulation parameters*'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject invalid parameter <ParameterName>' -ForEach @(

            @{
                ParameterName = 'TimeoutSeconds'
                ParameterValue = 0
            }

            @{
                ParameterName = 'TimeoutSeconds'
                ParameterValue = 601
            }

            @{
                ParameterName = 'ConnectTimeoutSeconds'
                ParameterValue = 0
            }

            @{
                ParameterName = 'ConnectTimeoutSeconds'
                ParameterValue = 61
            }

            @{
                ParameterName = 'ConnectionScenario'
                ParameterValue = 'InvalidScenario'
            }

            @{
                ParameterName = 'PlatformScenario'
                ParameterValue = 'InvalidScenario'
            }

            @{
                ParameterName = 'SimulatedPlatform'
                ParameterValue = 'Debian'
            }

        ) {

            $script:abPlatformParams[$ParameterName] =
                $ParameterValue

            {

                Get-ABServerPlatform @abPlatformParams

            } | Should -Throw

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Transport parameter forwarding' {

        It 'Should forward the selected fake platform' {

            $script:abPlatformParams.SimulatedPlatform =
                'AlmaLinux'

            $null = Get-ABServerPlatform @abPlatformParams

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 2 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Transport -eq 'Fake' -and
                    $Platform -eq 'AlmaLinux'

                }

        }

        It 'Should forward independent scenarios for each action' {

            $script:abPlatformParams.ConnectionScenario =
                'Success'

            $script:abPlatformParams.PlatformScenario =
                'RemoteCommandFailure'

            $null = Get-ABServerPlatform @abPlatformParams

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'TestConnection' -and
                    $Scenario -eq 'Success'

                }

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'GetPlatform' -and
                    $Scenario -eq 'RemoteCommandFailure'

                }

        }

        It 'Should forward custom timeout values to both operations' {

            $script:abPlatformParams.TimeoutSeconds = 45

            $script:abPlatformParams.ConnectTimeoutSeconds = 8

            $null = Get-ABServerPlatform @abPlatformParams

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 2 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 45 -and
                    $ConnectTimeoutSeconds -eq 8

                }

        }

        It 'Should forward the trusted hosts path for real transport' {

            $script:abPlatformParams.Transport = 'OpenSsh'

            $script:abPlatformParams.KnownHostsPath =
                Join-Path $TestDrive 'known_hosts'

            $script:abConnectionResponse.Transport = 'OpenSsh'

            $script:abPlatformResponse.Transport = 'OpenSsh'

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeTrue

            $result.Transport |
                Should -BeExactly 'OpenSsh'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 2 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Transport -eq 'OpenSsh' -and
                    $KnownHostsPath -eq
                        $script:abPlatformParams.KnownHostsPath

                }

        }

    }

    Context 'Connection failure handling' {

        It 'Should stop when the connection test fails' {

            $script:abConnectionResponse.Success = $false

            $script:abConnectionResponse.ExitCode = 255

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeFalse

            $result.PlatformIdentified | Should -BeFalse

            $result.PlatformSupported | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'TestConnection'

            $result.ConnectionExitCode |
                Should -Be 255

            $result.PlatformExitCode |
                Should -BeNullOrEmpty

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Action -eq 'GetPlatform'

                }

        }

        It 'Should report a connection timeout' {

            $script:abConnectionResponse.Success = $false

            $script:abConnectionResponse.TimedOut = $true

            $script:abConnectionResponse.ExitCode = $null

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.TimedOut | Should -BeTrue

            $result.ConnectionSucceeded | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'TestConnection'

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'

            $script:abPlatformCalls.Count |
                Should -Be 1

        }

        It 'Should reject a nonzero connection exit code despite a success flag' {

            $script:abConnectionResponse.Success = $true

            $script:abConnectionResponse.ExitCode = 1

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'

        }

        It 'Should prioritize timeout over a contradictory success flag' {

            $script:abConnectionResponse.Success = $true

            $script:abConnectionResponse.TimedOut = $true

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.TimedOut | Should -BeTrue

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'

        }

        It 'Should return a structured result when connection execution throws' {

            $script:abPlatformThrowAction =
                'TestConnection'

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'TransportException'

            $result.Stage |
                Should -BeExactly 'TestConnection'

            $result.ErrorMessage |
                Should -Not -Match 'diagnostic data'

            $script:abPlatformCalls.Count |
                Should -Be 1

        }

        It 'Should never fall back to Fake after a real connection failure' {

            $script:abPlatformParams.Transport = 'OpenSsh'

            $script:abPlatformParams.KnownHostsPath =
                Join-Path $TestDrive 'known_hosts'

            $script:abConnectionResponse.Transport = 'OpenSsh'

            $script:abConnectionResponse.Success = $false

            $script:abConnectionResponse.ExitCode = 255

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.Transport |
                Should -BeExactly 'OpenSsh'

            Should -Invoke `
                -CommandName Invoke-ABTransport `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Transport -eq 'Fake'

                }

        }

    }

    Context 'Platform retrieval failure handling' {

        It 'Should preserve successful connectivity when platform retrieval fails' {

            $script:abPlatformResponse.Success = $false

            $script:abPlatformResponse.ExitCode = 1

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeTrue

            $result.PlatformIdentified | Should -BeFalse

            $result.PlatformExitCode |
                Should -Be 1

            $result.Stage |
                Should -BeExactly 'GetPlatform'

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'

        }

        It 'Should report a timeout during platform retrieval' {

            $script:abPlatformResponse.Success = $false

            $script:abPlatformResponse.TimedOut = $true

            $script:abPlatformResponse.ExitCode = $null

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeTrue

            $result.TimedOut | Should -BeTrue

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'

            $result.Stage |
                Should -BeExactly 'GetPlatform'

        }

        It 'Should report a platform transport exception' {

            $script:abPlatformThrowAction =
                'GetPlatform'

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeTrue

            $result.ErrorCategory |
                Should -BeExactly 'TransportException'

            $result.Stage |
                Should -BeExactly 'GetPlatform'

        }

        It 'Should not expose raw remote diagnostics' {

            $script:abPlatformResponse.Success = $false

            $script:abPlatformResponse.ExitCode = 1

            $script:abPlatformResponse.StandardError =
                'Sensitive remote diagnostic marker'

            $result = Get-ABServerPlatform @abPlatformParams

            $result.ErrorMessage |
                Should -Not -Match 'Sensitive remote diagnostic'

            $result.PSObject.Properties.Name |
                Should -Not -Contain 'StandardError'

            $result.PSObject.Properties.Name |
                Should -Not -Contain 'StandardOutput'

        }

    }

    Context 'Transport response contract validation' {

        It 'Should reject a missing transport response' {

            $script:abConnectionResponse = $null

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'

            $script:abPlatformCalls.Count |
                Should -Be 1

        }

        It 'Should reject multiple transport responses' {

            $script:abConnectionResponse = @(

                Get-ABPlatformTestResponse `
                    -Action TestConnection

                Get-ABPlatformTestResponse `
                    -Action TestConnection

            )

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'

        }

        It 'Should reject a missing response property <PropertyName>' -ForEach @(

            @{ PropertyName = 'Host' }
            @{ PropertyName = 'Port' }
            @{ PropertyName = 'Transport' }
            @{ PropertyName = 'Action' }
            @{ PropertyName = 'Success' }
            @{ PropertyName = 'TimedOut' }
            @{ PropertyName = 'ExitCode' }
            @{ PropertyName = 'StandardOutput' }
            @{ PropertyName = 'DurationMs' }

        ) {

            $script:abConnectionResponse.PSObject.Properties.Remove(
                $PropertyName
            )

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'

            $script:abPlatformCalls.Count |
                Should -Be 1

        }

        It 'Should reject invalid response value: <Label>' -ForEach @(

            @{
                Label = 'wrong host'
                PropertyName = 'Host'
                PropertyValue = 'server-b.example.invalid'
            }

            @{
                Label = 'wrong port'
                PropertyName = 'Port'
                PropertyValue = 2222
            }

            @{
                Label = 'string port'
                PropertyName = 'Port'
                PropertyValue = '22'
            }

            @{
                Label = 'wrong transport'
                PropertyName = 'Transport'
                PropertyValue = 'OpenSsh'
            }

            @{
                Label = 'wrong action'
                PropertyName = 'Action'
                PropertyValue = 'GetPlatform'
            }

            @{
                Label = 'string success flag'
                PropertyName = 'Success'
                PropertyValue = 'true'
            }

            @{
                Label = 'string timeout flag'
                PropertyName = 'TimedOut'
                PropertyValue = 'false'
            }

            @{
                Label = 'null exit code'
                PropertyName = 'ExitCode'
                PropertyValue = $null
            }

            @{
                Label = 'string exit code'
                PropertyName = 'ExitCode'
                PropertyValue = '0'
            }

            @{
                Label = 'negative duration'
                PropertyName = 'DurationMs'
                PropertyValue = -1
            }

            @{
                Label = 'string duration'
                PropertyName = 'DurationMs'
                PropertyValue = '25'
            }

            @{
                Label = 'null duration'
                PropertyName = 'DurationMs'
                PropertyValue = $null
            }

        ) {

            $script:abConnectionResponse.$PropertyName =
                $PropertyValue

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'

            $script:abPlatformCalls.Count |
                Should -Be 1

        }

        It 'Should reject an invalid second transport response' {

            $script:abPlatformResponse.Action =
                'TestConnection'

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeTrue

            $result.PlatformIdentified | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'GetPlatform'

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'

        }

    }

    Context 'Malformed operating system information' {

        It 'Should reject platform data: <Label>' -ForEach @(

            @{
                Label = 'null output'
                OutputValue = $null
            }

            @{
                Label = 'empty output'
                OutputValue = ''
            }

            @{
                Label = 'whitespace'
                OutputValue = '   '
            }

            @{
                Label = 'numeric output'
                OutputValue = 123
            }

            @{
                Label = 'oversized output'
                OutputValue = ('A' * 65537)
            }

            @{
                Label = 'missing ID'
                OutputValue = 'VERSION_ID=24.04'
            }

            @{
                Label = 'missing VERSION_ID'
                OutputValue = 'ID=ubuntu'
            }

            @{
                Label = 'comments only'
                OutputValue = '# Operating system information'
            }

            @{
                Label = 'empty ID'
                OutputValue = "ID=`nVERSION_ID=24.04"
            }

            @{
                Label = 'empty version'
                OutputValue = "ID=ubuntu`nVERSION_ID="
            }

            @{
                Label = 'duplicate ID'
                OutputValue = "ID=ubuntu`nID=ubuntu`nVERSION_ID=24.04"
            }

            @{
                Label = 'conflicting IDs'
                OutputValue = "ID=ubuntu`nID=almalinux`nVERSION_ID=24.04"
            }

            @{
                Label = 'duplicate version'
                OutputValue = "ID=ubuntu`nVERSION_ID=24.04`nVERSION_ID=22.04"
            }

            @{
                Label = 'incorrect field casing'
                OutputValue = "id=ubuntu`nVERSION_ID=24.04"
            }

            @{
                Label = 'uppercase distribution ID'
                OutputValue = "ID=Ubuntu`nVERSION_ID=24.04"
            }

            @{
                Label = 'shell command substitution'
                OutputValue = 'ID=$(echo ubuntu)' + "`nVERSION_ID=24.04"
            }

            @{
                Label = 'shell separator'
                OutputValue = "ID=ubuntu;other`nVERSION_ID=24.04"
            }

            @{
                Label = 'embedded space in ID'
                OutputValue = "ID=ubuntu other`nVERSION_ID=24.04"
            }

            @{
                Label = 'incorrect quoting'
                OutputValue = 'ID="ubuntu' + "`nVERSION_ID=24.04"
            }

            @{
                Label = 'whitespace around value'
                OutputValue = "ID= ubuntu`nVERSION_ID=24.04"
            }

            @{
                Label = 'unexpected shell statement'
                OutputValue = "ID=ubuntu`nVERSION_ID=24.04`necho unexpected"
            }

            @{
                Label = 'NUL character'
                OutputValue = "ID=ubuntu`0`nVERSION_ID=24.04"
            }

            @{
                Label = 'standalone carriage return'
                OutputValue = "ID=ubuntu`rVERSION_ID=24.04"
            }

            @{
                Label = 'unexpected login banner'
                OutputValue = "Welcome to server`nID=ubuntu`nVERSION_ID=24.04"
            }

            @{
                Label = 'invalid version character'
                OutputValue = "ID=ubuntu`nVERSION_ID=24/04"
            }

            @{
                Label = 'oversized ID'
                OutputValue = (
                    'ID=' + ('a' * 129) + "`nVERSION_ID=24.04"
                )
            }

        ) {

            $script:abPlatformResponse.StandardOutput =
                $OutputValue

            $result = Get-ABServerPlatform @abPlatformParams

            $result.Success | Should -BeFalse

            $result.ConnectionSucceeded | Should -BeTrue

            $result.PlatformIdentified | Should -BeFalse

            $result.PlatformSupported | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'ValidatePlatform'

            $result.ErrorCategory |
                Should -BeExactly 'InvalidPlatformData'

        }

    }

}

Describe 'Get-ABServerPlatform simulated transport integration' {

    BeforeEach {

        $script:abPlatformFakeServer = [pscustomobject]@{

            Host      = 'server-a.example.invalid'
            Port      = 22
            AdminUser = 'abadmin'
            KeyPath   = Join-Path $TestDrive 'simulated-admin-key'
            Group     = 'group-a'

        }

        # Execute the real fake adapter and dispatcher.
        # Prevent any accidental real transport execution.

        Mock Invoke-ABOpenSsh {

            throw 'Real OpenSSH execution is forbidden in this test.'

        }

        Mock Invoke-ABNativeProcess {

            throw 'Native process execution is forbidden in this test.'

        }

    }

    It 'Should identify Ubuntu using the existing fake transport' {

        $platformParams = @{

            Server            = $script:abPlatformFakeServer
            Transport         = 'Fake'
            SimulatedPlatform = 'Ubuntu'

        }

        $result = Get-ABServerPlatform @platformParams

        $result.Success | Should -BeTrue

        $result.ConnectionSucceeded | Should -BeTrue

        $result.Platform |
            Should -BeExactly 'Ubuntu'

        $result.VersionId |
            Should -BeExactly '24.04'

        Should -Invoke `
            -CommandName Invoke-ABOpenSsh `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke `
            -CommandName Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

    }

    It 'Should identify AlmaLinux using the existing fake transport' {

        $platformParams = @{

            Server            = $script:abPlatformFakeServer
            Transport         = 'Fake'
            SimulatedPlatform = 'AlmaLinux'

        }

        $result = Get-ABServerPlatform @platformParams

        $result.Success | Should -BeTrue

        $result.Platform |
            Should -BeExactly 'AlmaLinux'

        $result.VersionId |
            Should -BeExactly '9'

        Should -Invoke `
            -CommandName Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

    }

    It 'Should handle simulated connection scenario <Scenario>' -ForEach @(

        @{ Scenario = 'ConnectionFailure' }
        @{ Scenario = 'AuthenticationFailure' }
        @{ Scenario = 'HostKeyFailure' }
        @{ Scenario = 'ChangedHostKey' }
        @{ Scenario = 'RemoteCommandFailure' }
        @{ Scenario = 'Timeout' }

    ) {

        $platformParams = @{

            Server             = $script:abPlatformFakeServer
            Transport          = 'Fake'
            ConnectionScenario = $Scenario

        }

        $result = Get-ABServerPlatform @platformParams

        $result.Success | Should -BeFalse

        $result.ConnectionSucceeded | Should -BeFalse

        $result.PlatformIdentified | Should -BeFalse

        $result.Stage |
            Should -BeExactly 'TestConnection'

        if ($Scenario -eq 'Timeout') {

            $result.TimedOut | Should -BeTrue

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'

        }
        else {

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'

        }

        Should -Invoke `
            -CommandName Invoke-ABOpenSsh `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke `
            -CommandName Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

    }

    It 'Should handle simulated platform scenario <Scenario>' -ForEach @(

        @{ Scenario = 'ConnectionFailure' }
        @{ Scenario = 'AuthenticationFailure' }
        @{ Scenario = 'HostKeyFailure' }
        @{ Scenario = 'ChangedHostKey' }
        @{ Scenario = 'RemoteCommandFailure' }
        @{ Scenario = 'Timeout' }

    ) {

        $platformParams = @{

            Server             = $script:abPlatformFakeServer
            Transport          = 'Fake'
            ConnectionScenario = 'Success'
            PlatformScenario   = $Scenario

        }

        $result = Get-ABServerPlatform @platformParams

        $result.Success | Should -BeFalse

        $result.ConnectionSucceeded | Should -BeTrue

        $result.PlatformIdentified | Should -BeFalse

        $result.Stage |
            Should -BeExactly 'GetPlatform'

        if ($Scenario -eq 'Timeout') {

            $result.TimedOut | Should -BeTrue

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'

        }
        else {

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'

        }

        Should -Invoke `
            -CommandName Invoke-ABOpenSsh `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke `
            -CommandName Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

    }

}

Describe 'Get-ABServerPlatform OpenSSH dispatcher integration' {

    It 'Should route both operations through the real dispatcher without simulation' {

        $server = [pscustomobject]@{

            Host      = 'server-a.example.invalid'
            Port      = 22
            AdminUser = 'abadmin'
            KeyPath   = Join-Path $TestDrive 'admin-key'
            Group     = 'group-a'

        }

        $knownHostsPath = Join-Path `
            -Path $TestDrive `
            -ChildPath 'known_hosts'

        Mock Invoke-ABOpenSsh {

            $outputContent = if ($Action -eq 'GetPlatform') {

                "ID=ubuntu`nVERSION_ID=24.04"

            }
            else {

                ''

            }

            Get-ABPlatformTestResponse `
                -Action $Action `
                -Transport OpenSsh `
                -StandardOutput $outputContent

        }

        Mock Invoke-ABFakeTransport {

            throw 'Unexpected simulated fallback.'

        }

        Mock Invoke-ABNativeProcess {

            throw 'Unexpected native process execution.'

        }

        $platformParams = @{

            Server         = $server
            Transport      = 'OpenSsh'
            KnownHostsPath = $knownHostsPath

        }

        $result = Get-ABServerPlatform @platformParams

        $result.Success | Should -BeTrue

        $result.Transport |
            Should -BeExactly 'OpenSsh'

        $result.Platform |
            Should -BeExactly 'Ubuntu'

        Should -Invoke `
            -CommandName Invoke-ABOpenSsh `
            -Times 2 `
            -Exactly `
            -Scope It

        Should -Invoke `
            -CommandName Invoke-ABFakeTransport `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke `
            -CommandName Invoke-ABNativeProcess `
            -Times 0 `
            -Exactly `
            -Scope It

    }

}