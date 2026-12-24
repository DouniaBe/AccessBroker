BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')
    . (Join-Path $privatePath 'Invoke-ABOpenSsh.ps1')
}

Describe 'Invoke-ABOpenSsh CopyFile' {

    BeforeEach {

        # Create isolated deployment files for each test.

        $testDirectory = Join-Path -Path $TestDrive `
            -ChildPath ([guid]::NewGuid().ToString('N'))

        $null = [System.IO.Directory]::CreateDirectory(
            $testDirectory
        )

        $identityPath = Join-Path $testDirectory 'admin_key'

        $knownHostsPath = Join-Path $testDirectory 'known_hosts'

        $sourcePath = Join-Path $testDirectory 'deployment file.txt'

        [System.IO.File]::WriteAllText(
            $identityPath,
            'Simulated administrative identity'
        )

        [System.IO.File]::WriteAllText(
            $knownHostsPath,
            'Simulated trusted host entry'
        )

        [System.IO.File]::WriteAllText(
            $sourcePath,
            'Simulated public deployment material'
        )

        $script:transferParams = @{
            Server = [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 2222
                AdminUser = 'abadmin'
                KeyPath   = $identityPath
                Group     = 'group-a'
            }

            Action                = 'CopyFile'
            KnownHostsPath        = $knownHostsPath
            LocalPath             = $sourcePath
            RemotePath            = 'accessbroker-stage-0123456789abcdef0123456789abcdef.txt'
            TimeoutSeconds        = 30
            ConnectTimeoutSeconds = 10
        }

        # Prevent actual native process execution and network access.

        Mock Invoke-ABNativeProcess {

            return [pscustomobject]@{
                Success        = $true
                ExitCode       = 0
                StandardOutput = ''
                StandardError  = ''
                TimedOut       = $false
                DurationMs     = 25
            }
        }
    }

    Context 'Successful file transfer' {

        It 'Should return a successful structured transport result' {

            $params = $script:transferParams

            $result = Invoke-ABOpenSsh @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Host | Should -Be $params.Server.Host
            $result.Port | Should -Be 2222
            $result.Action | Should -Be 'CopyFile'

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
            $result.TimedOut | Should -BeFalse
            $result.DurationMs | Should -Be 25
        }

        It 'Should invoke the SCP application exactly once' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should use uppercase P for the inventory port' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList -ccontains '-P' -and

                    $ArgumentList -cnotcontains '-p' -and

                    $ArgumentList -contains '2222'
                }
        }

        It 'Should preserve a local file path containing spaces' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList[-2] -eq
                        $script:transferParams.LocalPath
                }
        }

        It 'Should construct the expected remote destination' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList[-1] -eq (
                        'abadmin@server-a.example.invalid:' +
                        'accessbroker-stage-0123456789abcdef0123456789abcdef.txt'
                    )
                }
        }

        It 'Should construct a bracketed IPv6 destination' {

            $params = $script:transferParams

            $params.Server.Host = '2001:db8::10'

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList[-1] -eq (
                        'abadmin@[2001:db8::10]:' +
                        'accessbroker-stage-0123456789abcdef0123456789abcdef.txt'
                    )
                }
        }

        It 'Should accept the supported deployment extension <Extension>' -ForEach @(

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

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue
        }

        It 'Should allow an empty principal list' {

            $params = $script:transferParams

            $params.RemotePath = (
                'accessbroker-stage-0123456789abcdef0123456789abcdef.principals'
            )

            [System.IO.File]::WriteAllText(
                $params.LocalPath,
                ''
            )

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue
        }
    }

    Context 'SSH security options' {

        It 'Should use batch mode and strict host key verification' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList -ccontains '-B' -and

                    $ArgumentList -contains 'BatchMode=yes' -and

                    $ArgumentList -contains 'StrictHostKeyChecking=yes'
                }
        }

        It 'Should use only the selected trusted hosts file' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList -contains (
                        'UserKnownHostsFile="{0}"' -f
                        $script:transferParams.KnownHostsPath.Replace(
                            '\',
                            '/'
                        )
                    ) -and

                    $ArgumentList -contains 'GlobalKnownHostsFile=none' -and

                    $ArgumentList -contains 'UpdateHostKeys=no' -and

                    $ArgumentList -contains 'VerifyHostKeyDNS=no'
                }
        }

        It 'Should restrict authentication to the selected identity' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList -contains 'IdentitiesOnly=yes' -and

                    $ArgumentList -contains 'PreferredAuthentications=publickey' -and

                    $ArgumentList -contains 'PasswordAuthentication=no' -and

                    $ArgumentList -contains 'KbdInteractiveAuthentication=no' -and

                    $ArgumentList -contains 'NumberOfPasswordPrompts=0' -and

                    $ArgumentList -contains (
                        'IdentityFile="{0}"' -f
                        $script:transferParams.Server.KeyPath.Replace(
                            '\',
                            '/'
                        )
                    )
                }
        }

        It 'Should disable forwarding and connection sharing' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList -contains 'ForwardAgent=no' -and

                    $ArgumentList -contains 'ForwardX11=no' -and

                    $ArgumentList -contains 'ClearAllForwardings=yes' -and

                    $ArgumentList -contains 'ControlMaster=no' -and

                    $ArgumentList -contains 'ControlPath=none'
                }
        }

        It 'Should not enable the legacy SCP protocol' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList -cnotcontains '-O' -and

                    $ArgumentList -cnotcontains '-T'
                }
        }

        It 'Should ignore external SSH configuration files' {

            $params = $script:transferParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $ArgumentList[0] -ceq '-F' -and

                    $ArgumentList[1] -ceq 'none'
                }
        }
    }

    Context 'Action-specific parameters' {

        It 'Should reject a missing LocalPath' {

            $params = $script:transferParams

            $params.Remove('LocalPath')

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*requires both LocalPath and RemotePath*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject a missing RemotePath' {

            $params = $script:transferParams

            $params.Remove('RemotePath')

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*requires both LocalPath and RemotePath*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject transfer parameters for action <RemoteAction>' -ForEach @(

            @{ RemoteAction = 'TestConnection' }
            @{ RemoteAction = 'GetPlatform' }

        ) {

            $params = $script:transferParams

            $params.Action = $RemoteAction

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*only supported by CopyFile*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'Remote destination validation' {

        It 'Should reject an unsafe remote destination: <Case>' -ForEach @(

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
                Case = 'nested directory'
                Destination = 'directory/accessbroker-stage-0123456789abcdef0123456789abcdef.txt'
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
                Destination = 'test.txt;id'
            }

            @{
                Case = 'remote host prefix'
                Destination = 'otherhost:file.txt'
            }

            @{
                Case = 'wildcard'
                Destination = '*.txt'
            }

            @{
                Case = 'remote option'
                Destination = '-v'
            }

            @{
                Case = 'spaces'
                Destination = 'accessbroker stage.txt'
            }

            @{
                Case = 'newline'
                Destination = "file.txt`nother"
            }

        ) {

            $params = $script:transferParams

            $params.RemotePath = $Destination

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*valid temporary deployment filename*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'Local source file validation' {

        It 'Should reject a relative source path' {

            $params = $script:transferParams

            $params.LocalPath = './file.txt'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*absolute file system path*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject a missing source file' {

            $params = $script:transferParams

            $params.LocalPath = Join-Path `
                -Path $TestDrive `
                -ChildPath 'missing-file.txt'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject a directory as the source' {

            $params = $script:transferParams

            $params.LocalPath = $TestDrive

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*regular file*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject a symbolic link' -Skip:(-not ($IsLinux -or $IsMacOS)) {

            $params = $script:transferParams

            $linkPath = Join-Path -Path $TestDrive `
                -ChildPath (
                    'link-{0}.txt' -f [guid]::NewGuid().ToString('N')
                )

            $null = [System.IO.File]::CreateSymbolicLink(
                $linkPath,
                $params.LocalPath
            )

            $params.LocalPath = $linkPath

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*symbolic link*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject files failing the Unix regular file check' -Skip:(-not ($IsLinux -or $IsMacOS)) {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = 1
                    StandardOutput = ''
                    StandardError  = ''
                    TimedOut       = $false
                    DurationMs     = 5
                }

            } -ParameterFilter {

                [System.IO.Path]::GetFileNameWithoutExtension(
                    $FilePath
                ) -eq 'test'
            }

            $params = $script:transferParams

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*regular file*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should reject a file larger than one MiB' {

            $params = $script:transferParams

            $content = 'A' * (1MB + 1)

            [System.IO.File]::WriteAllText(
                $params.LocalPath,
                $content
            )

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*size limit*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should reject invalid UTF-8 data' {

            $params = $script:transferParams

            [System.IO.File]::WriteAllBytes(
                $params.LocalPath,
                [byte[]]@(255, 254, 253)
            )

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*readable UTF-8 text file*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should reject binary control characters' {

            $params = $script:transferParams

            [System.IO.File]::WriteAllBytes(
                $params.LocalPath,
                [byte[]]@(65, 0, 66)
            )

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*Binary deployment files*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should reject a missing known hosts file' {

            $params = $script:transferParams

            $params.KnownHostsPath = Join-Path `
                -Path $TestDrive `
                -ChildPath 'missing-known-hosts'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*does not exist or is not accessible*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'Private key protection' {

        It 'Should reject the administrative identity file' {

            $params = $script:transferParams

            $params.LocalPath = $params.Server.KeyPath

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*administrative SSH identity must not be transferred*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should reject recognizable private key format <KeyFormat>' -ForEach @(

            @{ KeyFormat = 'OPENSSH PRIVATE KEY' }
            @{ KeyFormat = 'RSA PRIVATE KEY' }
            @{ KeyFormat = 'EC PRIVATE KEY' }
            @{ KeyFormat = 'ENCRYPTED PRIVATE KEY' }
            @{ KeyFormat = 'PRIVATE KEY' }

        ) {

            $params = $script:transferParams

            # Synthetic headers only. No actual private key
            # material is stored in this test file.

            $content = @(
                ('-----BEGIN {0}-----' -f $KeyFormat)
                'Synthetic test content'
                ('-----END {0}-----' -f $KeyFormat)
            ) -join "`n"

            [System.IO.File]::WriteAllText(
                $params.LocalPath,
                $content
            )

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*Private key material must not be transferred*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }

        It 'Should reject a recognizable PuTTY private key header' {

            $params = $script:transferParams

            [System.IO.File]::WriteAllText(
                $params.LocalPath,
                'PuTTY-User-Key-File-3: ssh-ed25519'
            )

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*Private key material must not be transferred*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp'
                }
        }
    }

    Context 'Transfer failures and timeouts' {

        It 'Should preserve a failed SCP result' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = 1
                    StandardOutput = ''
                    StandardError  = 'Permission denied'
                    TimedOut       = $false
                    DurationMs     = 50
                }

            } -ParameterFilter {

                [System.IO.Path]::GetFileNameWithoutExtension(
                    $FilePath
                ) -eq 'scp'
            }

            $params = $script:transferParams

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1
            $result.StandardError | Should -Be 'Permission denied'
            $result.TimedOut | Should -BeFalse
        }

        It 'Should preserve an SSH authentication failure' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = 255
                    StandardOutput = ''
                    StandardError  = 'Permission denied (publickey).'
                    TimedOut       = $false
                    DurationMs     = 75
                }

            } -ParameterFilter {

                [System.IO.Path]::GetFileNameWithoutExtension(
                    $FilePath
                ) -eq 'scp'
            }

            $params = $script:transferParams

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 255
            $result.StandardError | Should -Match 'publickey'
        }

        It 'Should preserve host key verification failures' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = 255
                    StandardOutput = ''
                    StandardError  = 'Host key verification failed.'
                    TimedOut       = $false
                    DurationMs     = 50
                }

            } -ParameterFilter {

                [System.IO.Path]::GetFileNameWithoutExtension(
                    $FilePath
                ) -eq 'scp'
            }

            $params = $script:transferParams

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -Be 'Host key verification failed.'
        }

        It 'Should preserve a process timeout' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = $null
                    StandardOutput = ''
                    StandardError  = 'Process execution timed out.'
                    TimedOut       = $true
                    DurationMs     = 30000
                }

            } -ParameterFilter {

                [System.IO.Path]::GetFileNameWithoutExtension(
                    $FilePath
                ) -eq 'scp'
            }

            $params = $script:transferParams

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty
            $result.DurationMs | Should -Be 30000
        }

        It 'Should forward the configured process timeout' {

            $params = $script:transferParams

            $params.TimeoutSeconds = 45

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $TimeoutSeconds -eq 45
                }
        }

        It 'Should limit the connection timeout to the process timeout' {

            $params = $script:transferParams

            $params.TimeoutSeconds = 5
            $params.ConnectTimeoutSeconds = 20

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'scp' -and

                    $TimeoutSeconds -eq 5 -and

                    $ArgumentList -contains 'ConnectTimeout=5'
                }
        }
    }
}