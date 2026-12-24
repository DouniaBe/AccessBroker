Describe 'Invoke-ABOpenSsh' {

    BeforeAll {
        . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
        . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


        $privatePath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/Private'

        . (Join-Path -Path $privatePath `
            -ChildPath 'Invoke-ABNativeProcess.ps1')

        . (Join-Path -Path $privatePath `
            -ChildPath 'Invoke-ABOpenSsh.ps1')

        function Invoke-ABOpenSshTest {

            param (

                [string]$Action = 'TestConnection',

                [string]$KnownHostsPath = $script:abSshKnownHostsPath,

                [int]$TimeoutSeconds = 30,

                [int]$ConnectTimeoutSeconds = 10

            )

            $invokeParams = @{
                Server                = $script:abSshServer
                Action                = $Action
                KnownHostsPath        = $KnownHostsPath
                TimeoutSeconds        = $TimeoutSeconds
                ConnectTimeoutSeconds = $ConnectTimeoutSeconds
            }

            Invoke-ABOpenSsh @invokeParams

        }

    }

    BeforeEach {

        # Create isolated files without using real SSH credentials.

        $script:abSshTestPath = Join-Path -Path $TestDrive `
            -ChildPath ('SSH Test ' + [guid]::NewGuid().ToString())

        $directoryParams = @{
            Path        = $script:abSshTestPath
            ItemType    = 'Directory'
            ErrorAction = 'Stop'
        }

        New-Item @directoryParams | Out-Null

        $script:abSshIdentityPath = Join-Path `
            -Path $script:abSshTestPath `
            -ChildPath 'admin key'

        $script:abSshKnownHostsPath = Join-Path `
            -Path $script:abSshTestPath `
            -ChildPath 'known hosts'

        [System.IO.File]::WriteAllText(
            $script:abSshIdentityPath,
            'Mock identity file'
        )

        [System.IO.File]::WriteAllText(
            $script:abSshKnownHostsPath,
            'Mock trusted host information'
        )

        $script:abSshExecutablePath = Join-Path `
            -Path $script:abSshTestPath `
            -ChildPath 'ssh'

        $script:abSshServer = [pscustomobject]@{

            Host      = 'server-a.example.invalid'
            Port      = 22
            AdminUser = 'abadmin'
            KeyPath   = $script:abSshIdentityPath
            Group     = 'group-a'

        }

        $script:abSshMockResult = [pscustomobject]@{

            Success        = $true
            ExitCode       = 0
            StandardOutput = 'Mock remote output'
            StandardError  = ''
            TimedOut       = $false
            DurationMs     = 125

        }

        $identityOptionPath = $script:abSshIdentityPath

        $knownHostsOptionPath = $script:abSshKnownHostsPath

        if ($IsWindows) {

            $identityOptionPath = $identityOptionPath.Replace(
                '\',
                '/'
            )

            $knownHostsOptionPath = $knownHostsOptionPath.Replace(
                '\',
                '/'
            )

        }

        $script:abSshIdentityOption = (
            'IdentityFile="{0}"' -f $identityOptionPath
        )

        $script:abSshKnownHostsOption = (
            'UserKnownHostsFile="{0}"' -f $knownHostsOptionPath
        )

        Mock Get-Command {

            [pscustomobject]@{

                Name        = 'ssh'
                Source      = $script:abSshExecutablePath
                CommandType = 'Application'

            }

        }

        Mock Invoke-ABNativeProcess {

            return $script:abSshMockResult

        }

    }

    Context 'Successful execution and result structure' {

        It 'Should return a single structured result' {

            $result = @(Invoke-ABOpenSshTest)

            $result.Count | Should -Be 1

            $result[0] | Should -BeOfType ([pscustomobject])

        }

        It 'Should identify the OpenSSH transport' {

            $result = Invoke-ABOpenSshTest

            $result.Transport | Should -BeExactly 'OpenSsh'

        }

        It 'Should return the requested server information' {

            $result = Invoke-ABOpenSshTest

            $result.Host |
                Should -BeExactly 'server-a.example.invalid'

            $result.Port | Should -Be 22

            $result.Action | Should -BeExactly 'TestConnection'

        }

        It 'Should return the native process result' {

            $result = Invoke-ABOpenSshTest

            $result.Success | Should -BeTrue

            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -BeExactly 'Mock remote output'

            $result.StandardError | Should -BeExactly ''

            $result.TimedOut | Should -BeFalse

            $result.DurationMs | Should -Be 125

        }

        It 'Should expose the expected result properties' {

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

            $result = Invoke-ABOpenSshTest

            $propertyNames = @(
                $result.PSObject.Properties.Name
            )

            ($propertyNames -join ',') |
                Should -BeExactly ($expectedProperties -join ',')

        }

    }

    Context 'SSH command discovery and process execution' {

        It 'Should locate the OpenSSH application' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Get-Command `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Name -contains 'ssh' -and
                    $CommandType -eq 'Application' -and
                    $ErrorAction -eq 'Stop'

                }

        }

        It 'Should execute the discovered SSH application' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $FilePath -eq $script:abSshExecutablePath -and
                    $TimeoutSeconds -eq 30

                }

        }

        It 'Should execute the native process only once' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

        }

        It 'Should construct the complete expected argument list' {

            $script:abSshExpectedArguments = @(

                '-F'
                'none'
                '-T'
                '-n'

                '-o'
                'BatchMode=yes'

                '-o'
                'StrictHostKeyChecking=yes'

                '-o'
                $script:abSshKnownHostsOption

                '-o'
                'GlobalKnownHostsFile=none'

                '-o'
                'VerifyHostKeyDNS=no'

                '-o'
                'UpdateHostKeys=no'

                '-o'
                'PubkeyAuthentication=yes'

                '-o'
                'PreferredAuthentications=publickey'

                '-o'
                'PasswordAuthentication=no'

                '-o'
                'KbdInteractiveAuthentication=no'

                '-o'
                'NumberOfPasswordPrompts=0'

                '-o'
                'IdentitiesOnly=yes'

                '-o'
                $script:abSshIdentityOption

                '-o'
                'AddKeysToAgent=no'

                '-o'
                'ForwardAgent=no'

                '-o'
                'ForwardX11=no'

                '-o'
                'ClearAllForwardings=yes'

                '-o'
                'ControlMaster=no'

                '-o'
                'ControlPath=none'

                '-o'
                'ConnectionAttempts=1'

                '-o'
                'ConnectTimeout=10'

                '-l'
                'abadmin'

                '-p'
                '22'

                '--'

                'server-a.example.invalid'

                'true'

            )

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    ($ArgumentList -join [char]0) -ceq
                        ($script:abSshExpectedArguments -join [char]0)

                }

        }

        It 'Should use the configured administrative user and port' {

            $script:abSshServer.AdminUser = 'deployment-admin'

            $script:abSshServer.Port = 2222

            $result = Invoke-ABOpenSshTest

            $result.Port | Should -Be 2222

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'deployment-admin' -and
                    $ArgumentList -ccontains '2222'

                }

        }

    }

    Context 'Host verification and authentication security' {

        It 'Should require strict host key verification' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains
                        'StrictHostKeyChecking=yes' -and

                    $ArgumentList -cnotcontains
                        'StrictHostKeyChecking=no' -and

                    $ArgumentList -cnotcontains
                        'StrictHostKeyChecking=accept-new'

                }

        }

        It 'Should use the explicitly supplied trusted hosts file' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains
                        $script:abSshKnownHostsOption -and

                    $ArgumentList -ccontains
                        'GlobalKnownHostsFile=none'

                }

        }

        It 'Should disable alternative DNS host verification' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'VerifyHostKeyDNS=no'

                }

        }

        It 'Should disable automatic host key updates' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'UpdateHostKeys=no'

                }

        }

        It 'Should disable interactive authentication prompts' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'BatchMode=yes' -and
                    $ArgumentList -ccontains '-T' -and
                    $ArgumentList -ccontains '-n' -and

                    $ArgumentList -ccontains
                        'PasswordAuthentication=no' -and

                    $ArgumentList -ccontains
                        'KbdInteractiveAuthentication=no' -and

                    $ArgumentList -ccontains
                        'NumberOfPasswordPrompts=0'

                }

        }

        It 'Should restrict authentication to the configured identity' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'IdentitiesOnly=yes' -and

                    $ArgumentList -ccontains
                        'PubkeyAuthentication=yes' -and

                    $ArgumentList -ccontains
                        'PreferredAuthentications=publickey' -and

                    $ArgumentList -ccontains
                        $script:abSshIdentityOption

                }

        }

        It 'Should disable automatic key addition to the agent' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'AddKeysToAgent=no'

                }

        }

        It 'Should disable SSH forwarding features' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'ForwardAgent=no' -and
                    $ArgumentList -ccontains 'ForwardX11=no' -and
                    $ArgumentList -ccontains 'ClearAllForwardings=yes'

                }

        }

        It 'Should disable connection multiplexing' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'ControlMaster=no' -and
                    $ArgumentList -ccontains 'ControlPath=none'

                }

        }

        It 'Should ignore external SSH configuration files' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList[0] -ceq '-F' -and
                    $ArgumentList[1] -ceq 'none'

                }

        }

    }

    Context 'Approved remote actions' {

        It 'Should execute the fixed connection test command' {

            $result = Invoke-ABOpenSshTest `
                -Action 'TestConnection'

            $result.Action | Should -BeExactly 'TestConnection'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList[-1] -ceq 'true'

                }

        }

        It 'Should execute the fixed platform detection command' {

            $script:abSshMockResult.StandardOutput = @'
ID=ubuntu
VERSION_ID="24.04"
'@

            $result = Invoke-ABOpenSshTest `
                -Action 'GetPlatform'

            $result.Action | Should -BeExactly 'GetPlatform'

            $result.StandardOutput | Should -Match 'ID=ubuntu'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList[-1] -ceq 'cat /etc/os-release'

                }

        }

        It 'Should reject an unsupported remote action' {

            {

                Invoke-ABOpenSshTest -Action 'UnsupportedAction'

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a command supplied as an action' {

            {

                Invoke-ABOpenSshTest -Action 'true; echo unexpected'

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject an empty remote action' {

            {

                Invoke-ABOpenSshTest -Action ''

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Required server properties' {

        It 'Should reject a missing <PropertyName> property' -ForEach @(

            @{ PropertyName = 'Host' }
            @{ PropertyName = 'Port' }
            @{ PropertyName = 'AdminUser' }
            @{ PropertyName = 'KeyPath' }

        ) {

            $script:abSshServer.PSObject.Properties.Remove(
                $PropertyName
            )

            {

                Invoke-ABOpenSshTest

            } | Should -Throw "*$PropertyName*"

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a null server object' {

            {

                $invokeParams = @{
                    Server         = $null
                    Action         = 'TestConnection'
                    KnownHostsPath = $script:abSshKnownHostsPath
                }

                Invoke-ABOpenSsh @invokeParams

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'SSH destination validation' {

        It 'Should accept a valid <AddressType> destination' -ForEach @(

            @{
                AddressType = 'DNS hostname'
                Address     = 'server-a.example.invalid'
            }

            @{
                AddressType = 'single-label hostname'
                Address     = 'server-a'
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

            $script:abSshServer.Host = $Address

            $result = Invoke-ABOpenSshTest

            $result.Host | Should -BeExactly $Address

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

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
                BadHost  = '   '
            }

            @{
                CaseName = 'numeric value instead of string'
                BadHost  = 123
            }

            @{
                CaseName = 'leading option'
                BadHost  = '-example'
            }

            @{
                CaseName = 'SSH option injection'
                BadHost  = '-oStrictHostKeyChecking=no'
            }

            @{
                CaseName = 'user prefix'
                BadHost  = 'root@server-a'
            }

            @{
                CaseName = 'SSH URI'
                BadHost  = 'ssh://server-a'
            }

            @{
                CaseName = 'embedded whitespace'
                BadHost  = 'server a'
            }

            @{
                CaseName = 'shell separator'
                BadHost  = 'server-a;echo'
            }

            @{
                CaseName = 'command substitution'
                BadHost  = '$(echo server-a)'
            }

            @{
                CaseName = 'newline'
                BadHost  = "server-a`nexample"
            }

            @{
                CaseName = 'invalid IPv6'
                BadHost  = '2001:::db8'
            }

            @{
                CaseName = 'IPv6 zone identifier'
                BadHost  = 'fe80::1%eth0'
            }

            @{
                CaseName = 'bracketed IPv6'
                BadHost  = '[2001:db8::1]'
            }

        ) {

            $script:abSshServer.Host = $BadHost

            {

                Invoke-ABOpenSshTest

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Port and administrative user validation' {

        It 'Should accept port <PortNumber>' -ForEach @(

            @{ PortNumber = 1 }
            @{ PortNumber = 22 }
            @{ PortNumber = 2222 }
            @{ PortNumber = 65535 }

        ) {

            $script:abSshServer.Port = $PortNumber

            $result = Invoke-ABOpenSshTest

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

            $script:abSshServer.Port = $BadPort

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*port*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should accept administrative user <UserName>' -ForEach @(

            @{ UserName = 'abadmin' }
            @{ UserName = 'deployment-admin' }
            @{ UserName = 'deployment_admin' }
            @{ UserName = 'admin.user' }

        ) {

            $script:abSshServer.AdminUser = $UserName

            $result = Invoke-ABOpenSshTest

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
                CaseName = 'newline'
                BadUser  = "admin`nuser"
            }

            @{
                CaseName = 'numeric value'
                BadUser  = 123
            }

        ) {

            $script:abSshServer.AdminUser = $BadUser

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*administrative user*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Local SSH identity validation' {

        It 'Should reject an empty identity file path' {

            $script:abSshServer.KeyPath = ''

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*identity file path*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a null identity file path' {

            $script:abSshServer.KeyPath = $null

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*identity file path*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a relative identity file path' {

            $script:abSshServer.KeyPath = 'relative-key'

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*absolute file system path*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a missing identity file' {

            $script:abSshServer.KeyPath = Join-Path `
                -Path $script:abSshTestPath `
                -ChildPath 'missing-key'

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*IdentityFile does not exist*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a directory used as the identity file' {

            $script:abSshServer.KeyPath = $script:abSshTestPath

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*IdentityFile does not exist*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve spaces in the identity file path' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains
                        $script:abSshIdentityOption

                }

        }

        It 'Should reject an identity path containing <CaseName>' -ForEach @(

            @{
                CaseName = 'a percent token'
                FileName = 'key-%h'
            }

            @{
                CaseName = 'an environment variable token'
                FileName = 'key-${HOME}'
            }

        ) {

            $unsupportedPath = Join-Path `
                -Path $script:abSshTestPath `
                -ChildPath $FileName

            [System.IO.File]::WriteAllText(
                $unsupportedPath,
                'Mock identity file'
            )

            $script:abSshServer.KeyPath = $unsupportedPath

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*unsupported SSH path characters*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Trusted known hosts file validation' {

        It 'Should reject an empty known hosts path' {

            {

                Invoke-ABOpenSshTest -KnownHostsPath ''

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a relative known hosts path' {

            {

                Invoke-ABOpenSshTest `
                    -KnownHostsPath 'relative-known-hosts'

            } | Should -Throw '*absolute file system path*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a missing trusted hosts file' {

            $missingPath = Join-Path `
                -Path $script:abSshTestPath `
                -ChildPath 'missing-known-hosts'

            {

                Invoke-ABOpenSshTest -KnownHostsPath $missingPath

            } | Should -Throw '*UserKnownHostsFile does not exist*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject a directory as the trusted hosts file' {

            {

                Invoke-ABOpenSshTest `
                    -KnownHostsPath $script:abSshTestPath

            } | Should -Throw '*UserKnownHostsFile does not exist*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve spaces in the trusted hosts path' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains
                        $script:abSshKnownHostsOption

                }

        }

        It 'Should reject a known hosts path containing <CaseName>' -ForEach @(

            @{
                CaseName = 'a percent token'
                FileName = 'known-hosts-%h'
            }

            @{
                CaseName = 'an environment variable token'
                FileName = 'known-hosts-${HOME}'
            }

        ) {

            $unsupportedPath = Join-Path `
                -Path $script:abSshTestPath `
                -ChildPath $FileName

            [System.IO.File]::WriteAllText(
                $unsupportedPath,
                'Mock trusted host information'
            )

            {

                Invoke-ABOpenSshTest `
                    -KnownHostsPath $unsupportedPath

            } | Should -Throw '*unsupported SSH path characters*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should not modify the trusted hosts file' {

            $originalContent = [System.IO.File]::ReadAllText(
                $script:abSshKnownHostsPath
            )

            Invoke-ABOpenSshTest | Out-Null

            $currentContent = [System.IO.File]::ReadAllText(
                $script:abSshKnownHostsPath
            )

            $currentContent | Should -BeExactly $originalContent

        }

        It 'Should not modify the identity file' {

            $originalContent = [System.IO.File]::ReadAllText(
                $script:abSshIdentityPath
            )

            Invoke-ABOpenSshTest | Out-Null

            $currentContent = [System.IO.File]::ReadAllText(
                $script:abSshIdentityPath
            )

            $currentContent | Should -BeExactly $originalContent

        }

    }

    Context 'Timeout configuration' {

        It 'Should use the default timeout values' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 30 -and

                    $ArgumentList -ccontains
                        'ConnectTimeout=10'

                }

        }

        It 'Should use custom timeout values' {

            $invokeParams = @{
                TimeoutSeconds        = 45
                ConnectTimeoutSeconds = 15
            }

            Invoke-ABOpenSshTest @invokeParams | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 45 -and

                    $ArgumentList -ccontains
                        'ConnectTimeout=15'

                }

        }

        It 'Should limit connection timeout to the process timeout' {

            $invokeParams = @{
                TimeoutSeconds        = 5
                ConnectTimeoutSeconds = 15
            }

            Invoke-ABOpenSshTest @invokeParams | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 5 -and

                    $ArgumentList -ccontains
                        'ConnectTimeout=5'

                }

        }

        It 'Should allow only one SSH connection attempt' {

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains 'ConnectionAttempts=1'

                }

        }

        It 'Should reject process timeout <TimeoutValue>' -ForEach @(

            @{ TimeoutValue = 0 }
            @{ TimeoutValue = -1 }
            @{ TimeoutValue = 601 }

        ) {

            {

                Invoke-ABOpenSshTest `
                    -TimeoutSeconds $TimeoutValue

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should reject connection timeout <TimeoutValue>' -ForEach @(

            @{ TimeoutValue = 0 }
            @{ TimeoutValue = -1 }
            @{ TimeoutValue = 61 }

        ) {

            {

                Invoke-ABOpenSshTest `
                    -ConnectTimeoutSeconds $TimeoutValue

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Remote failure handling' {

        It 'Should preserve a failed remote command result' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 1

            $script:abSshMockResult.StandardOutput = ''

            $script:abSshMockResult.StandardError = (
                'Remote command failed'
            )

            $result = Invoke-ABOpenSshTest

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be 1

            $result.StandardError |
                Should -BeExactly 'Remote command failed'

            $result.TimedOut | Should -BeFalse

        }

        It 'Should preserve an SSH authentication failure' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 255

            $script:abSshMockResult.StandardError = (
                'Permission denied (publickey).'
            )

            $result = Invoke-ABOpenSshTest

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -Match 'Permission denied'

        }

        It 'Should preserve an unknown host key failure' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 255

            $script:abSshMockResult.StandardError = (
                'Host key verification failed.'
            )

            $result = Invoke-ABOpenSshTest

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -Match 'Host key verification failed'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve a changed host key failure' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 255

            $script:abSshMockResult.StandardError = (
                'REMOTE HOST IDENTIFICATION HAS CHANGED!'
            )

            $result = Invoke-ABOpenSshTest

            $result.Success | Should -BeFalse

            $result.StandardError |
                Should -Match 'REMOTE HOST IDENTIFICATION HAS CHANGED'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

        }

        It 'Should preserve a timed-out process result' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = $null

            $script:abSshMockResult.TimedOut = $true

            $script:abSshMockResult.DurationMs = 1000

            $script:abSshMockResult.StandardOutput = ''

            $result = Invoke-ABOpenSshTest `
                -TimeoutSeconds 1

            $result.Success | Should -BeFalse

            $result.ExitCode | Should -BeNullOrEmpty

            $result.TimedOut | Should -BeTrue

            $result.DurationMs | Should -Be 1000

        }

        It 'Should preserve standard output even when execution fails' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 1

            $script:abSshMockResult.StandardOutput = (
                'Partial remote output'
            )

            $result = Invoke-ABOpenSshTest

            $result.Success | Should -BeFalse

            $result.StandardOutput |
                Should -BeExactly 'Partial remote output'

        }

        It 'Should not retry failed native process execution' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 255

            Invoke-ABOpenSshTest | Out-Null

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Local execution failure handling' {

        It 'Should propagate an OpenSSH discovery failure' {

            Mock Get-Command {

                throw 'OpenSSH application was not found.'

            }

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*OpenSSH application was not found*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

        It 'Should propagate a native process startup failure' {

            Mock Invoke-ABNativeProcess {

                throw 'Unable to start the SSH process.'

            }

            {

                Invoke-ABOpenSshTest

            } | Should -Throw '*Unable to start the SSH process*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It

        }

        It 'Should not execute SSH when validation fails' {

            $script:abSshServer.Port = -1

            {

                Invoke-ABOpenSshTest

            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It

        }

    }

    Context 'Isolation between transport executions' {

        It 'Should return independent results for different servers' {

            $firstResult = Invoke-ABOpenSshTest

            $script:abSshServer.Host = 'server-b.example.invalid'

            $script:abSshServer.Port = 2222

            $script:abSshMockResult.StandardOutput = (
                'Second server output'
            )

            $secondResult = Invoke-ABOpenSshTest

            $firstResult.Host |
                Should -BeExactly 'server-a.example.invalid'

            $firstResult.Port | Should -Be 22

            $firstResult.StandardOutput |
                Should -BeExactly 'Mock remote output'

            $secondResult.Host |
                Should -BeExactly 'server-b.example.invalid'

            $secondResult.Port | Should -Be 2222

            $secondResult.StandardOutput |
                Should -BeExactly 'Second server output'

        }

        It 'Should allow successful execution after a failed execution' {

            $script:abSshMockResult.Success = $false

            $script:abSshMockResult.ExitCode = 255

            $firstResult = Invoke-ABOpenSshTest

            $script:abSshMockResult.Success = $true

            $script:abSshMockResult.ExitCode = 0

            $script:abSshMockResult.StandardError = ''

            $secondResult = Invoke-ABOpenSshTest

            $firstResult.Success | Should -BeFalse

            $firstResult.ExitCode | Should -Be 255

            $secondResult.Success | Should -BeTrue

            $secondResult.ExitCode | Should -Be 0

        }

    }

}