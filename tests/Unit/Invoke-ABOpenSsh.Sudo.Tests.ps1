BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    . (Join-Path $privatePath 'Invoke-ABNativeProcess.ps1')
    . (Join-Path $privatePath 'Invoke-ABOpenSsh.ps1')
}

Describe 'Invoke-ABOpenSsh sudo actions' {

    BeforeEach {

        $testDirectory = Join-Path -Path $TestDrive `
            -ChildPath ([guid]::NewGuid().ToString('N'))

        $null = [System.IO.Directory]::CreateDirectory(
            $testDirectory
        )

        $identityPath = Join-Path $testDirectory 'admin_key'

        $knownHostsPath = Join-Path $testDirectory 'known_hosts'

        [System.IO.File]::WriteAllText(
            $identityPath,
            'Simulated administrative identity'
        )

        [System.IO.File]::WriteAllText(
            $knownHostsPath,
            'Simulated trusted host entry'
        )

        $script:sudoParams = @{

            Server = [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 2222
                AdminUser = 'administrator'
                KeyPath   = $identityPath
                Group     = 'group-a'
            }

            Action                = 'ValidateSudo'
            KnownHostsPath        = $knownHostsPath
            TimeoutSeconds        = 30
            ConnectTimeoutSeconds = 10
        }

        # No real SSH connection or sudo execution is permitted.

        Mock Invoke-ABNativeProcess {

            [pscustomobject]@{
                Success        = $true
                ExitCode       = 0

                StandardOutput = (
                    'SSH configuration is valid.'
                )

                StandardError  = ''
                TimedOut       = $false
                DurationMs     = 25
            }
        }
    }

    Context 'Certificate login and deployment cleanup' {

        It 'Should restrict authentication to the supplied certificate' {

            $script:validationCertificatePath = Join-Path `
                $TestDrive 'validation-cert.pub'

            [System.IO.File]::WriteAllText(
                $script:validationCertificatePath,
                'ssh-ed25519-cert-v01@openssh.com AAAA'
            )

            $params = $script:sudoParams.Clone()
            $params.Action = 'TestCertificateLogin'
            $params.CertificatePath = $script:validationCertificatePath

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $certificateOption = (
                        'IdentityFile="{0}"' -f
                        $script:validationCertificatePath
                    )

                    $ArgumentList -contains $certificateOption -and
                    @($ArgumentList | Where-Object {
                        $_ -like 'IdentityFile=*'
                    }).Count -eq 1 -and
                    @($ArgumentList | Where-Object {
                        $_ -like 'CertificateFile=*'
                    }).Count -eq 0 -and
                    $ArgumentList -contains 'PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com' -and
                    $ArgumentList -contains 'ControlPath=none' -and
                    $ArgumentList -contains 'PasswordAuthentication=no' -and
                    $ArgumentList -contains 'KbdInteractiveAuthentication=no'
                }
        }

        It 'Should reject an unexpected companion certificate' {

            $certificatePath = Join-Path `
                $TestDrive 'companion-validation.pub'

            [System.IO.File]::WriteAllText(
                $certificatePath,
                'ssh-ed25519-cert-v01@openssh.com AAAA'
            )

            [System.IO.File]::WriteAllText(
                "$certificatePath-cert.pub",
                'ssh-ed25519-cert-v01@openssh.com BBBB'
            )

            $params = $script:sudoParams.Clone()
            $params.Action = 'TestCertificateLogin'
            $params.CertificatePath = $certificatePath

            { Invoke-ABOpenSsh @params } |
                Should -Throw '*companion certificate*'
        }

        It 'Should remove only the two deployment staging files' {

            $params = $script:sudoParams.Clone()
            $params.Action = 'RemoveDeploymentFiles'
            $params.DeploymentId = '0123456789abcdef0123456789abcdef'

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $ArgumentList[-1] -ceq (
                        '/usr/bin/rm -f -- ' +
                        'accessbroker-stage-0123456789abcdef0123456789abcdef.pub ' +
                        'accessbroker-stage-0123456789abcdef0123456789abcdef.principals'
                    )
                }
        }
    }

    Context 'Recovery connection actions' {

        BeforeEach {

            $script:controlDirectory = Join-Path '/tmp' (
                'ab-{0}' -f [guid]::NewGuid().ToString('N')
            )

            $null = [System.IO.Directory]::CreateDirectory(
                $script:controlDirectory,
                [System.IO.UnixFileMode]448
            )

            $script:controlPath = Join-Path `
                $script:controlDirectory 'control'
        }

        AfterEach {

            Remove-Item `
                -LiteralPath $script:controlDirectory `
                -ErrorAction Stop
        }

        It 'Should construct recovery arguments for <ActionName>' -ForEach @(
            @{
                ActionName = 'StartRecoveryConnection'
                ExpectedArguments = @('ControlMaster=yes', '-N', '-f')
            }
            @{
                ActionName = 'CheckRecoveryConnection'
                ExpectedArguments = @('ControlMaster=no', '-O', 'check')
            }
            @{
                ActionName = 'CloseRecoveryConnection'
                ExpectedArguments = @('ControlMaster=no', '-O', 'exit')
            }
            @{
                ActionName = 'ValidateSudo'
                ExpectedArguments = @(
                    'ControlMaster=no'
                    'ProxyCommand=/usr/bin/false'
                )
            }
            @{
                ActionName = 'ApplyDeployment'
                ExpectedArguments = @(
                    'ControlMaster=no'
                    'ProxyCommand=/usr/bin/false'
                    'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy apply 0123456789abcdef0123456789abcdef'
                )
            }
        ) {

            $params = $script:sudoParams.Clone()
            $params.Action = $ActionName
            $params.ControlPath = $script:controlPath

            if ($ActionName -eq 'ApplyDeployment') {
                $params.DeploymentId = '0123456789abcdef0123456789abcdef'
            }

            $script:expectedRecoveryArguments = @(
                $ExpectedArguments
                "ControlPath=$script:controlPath"
            )

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $missing = @(
                        $script:expectedRecoveryArguments |
                            Where-Object {
                                $_ -cnotin $ArgumentList
                            }
                    )

                    $missing.Count -eq 0
                }
        }
    }

    Context 'Deployment actions' {

        It 'Should execute the fixed helper command for <ActionName>' -ForEach @(
            @{ ActionName = 'PrepareDeployment'; Verb = 'prepare' }
            @{ ActionName = 'ApplyDeployment'; Verb = 'apply' }
            @{ ActionName = 'RollbackDeployment'; Verb = 'rollback' }
            @{ ActionName = 'CompleteDeployment'; Verb = 'complete' }
        ) {
            $params = $script:sudoParams.Clone()
            $params.Action = $ActionName
            $params.DeploymentId = '0123456789abcdef0123456789abcdef'

            $script:expectedDeploymentCommand = (
                'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy {0} {1}' -f
                $Verb, $params.DeploymentId
            )

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeTrue
            $result.Action | Should -BeExactly $ActionName

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $ArgumentList[-1] -ceq $script:expectedDeploymentCommand
                }
        }

        It 'Should reject invalid deployment input: <Case>' -ForEach @(
            @{
                Case = 'Missing identifier'
                Identifier = $null
                ActionName = 'PrepareDeployment'
            }
            @{
                Case = 'Short identifier'
                Identifier = 'abcdef'
                ActionName = 'ApplyDeployment'
            }
            @{
                Case = 'Uppercase identifier'
                Identifier = '0123456789ABCDEF0123456789ABCDEF'
                ActionName = 'ApplyDeployment'
            }
            @{
                Case = 'Unexpected shell characters'
                Identifier = 'invalid;id'
                ActionName = 'RollbackDeployment'
            }
            @{
                Case = 'Unrelated action'
                Identifier = '0123456789abcdef0123456789abcdef'
                ActionName = 'ValidateSudo'
            }
        ) {
            $params = $script:sudoParams.Clone()
            $params.Action = $ActionName

            if ($null -ne $Identifier) {
                $params.DeploymentId = $Identifier
            }

            { Invoke-ABOpenSsh @params } |
                Should -Throw '*DeploymentId*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 -Exactly -Scope It
        }
    }

    Context 'Approved sudo commands' {

        It 'Should execute only the predefined command for <RemoteAction>' -ForEach @(

            @{
                RemoteAction = 'GetSudoPolicy'

                ExpectedCommand = (
                    'LC_ALL=C /usr/bin/sudo -n -k -l'
                )
            }

            @{
                RemoteAction = 'ValidateSudo'

                ExpectedCommand = (
                    'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy validate'
                )
            }

            @{
                RemoteAction = 'ProbeSudoDenied'

                ExpectedCommand = (
                    'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/bin/id'
                )
            }

            @{
                RemoteAction = 'ProbeSudoInvalidArguments'

                ExpectedCommand = (
                    'LC_ALL=C /usr/bin/sudo -n -k -u root -- /usr/local/sbin/accessbroker-deploy validate extra'
                )
            }

        ) {

            $params = $script:sudoParams

            $params.Action = $RemoteAction

            $script:expectedRemoteCommand = $ExpectedCommand

            $result = Invoke-ABOpenSsh @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Action | Should -Be $RemoteAction

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'ssh' -and

                    $ArgumentList[-1] -ceq
                        $script:expectedRemoteCommand
                }
        }

        It 'Should use non-interactive sudo without cached authentication' {

            $params = $script:sudoParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList[-1] -match
                        'sudo -n -k'
                }
        }

        It 'Should reject an arbitrary remote command' {

            $params = $script:sudoParams

            $params.Action = 'RunCommand'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject command injection through the action parameter' {

            $params = $script:sudoParams

            $params.Action = 'ValidateSudo; id'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Should reject file transfer parameters for sudo actions' {

            $params = $script:sudoParams

            $params.LocalPath = Join-Path `
                $TestDrive `
                'deployment.txt'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*only supported by CopyFile*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'SSH connection security' {

        It 'Should use SSH instead of SCP for sudo actions' {

            $params = $script:sudoParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    [System.IO.Path]::GetFileNameWithoutExtension(
                        $FilePath
                    ) -eq 'ssh'
                }
        }

        It 'Should prevent interactive SSH authentication' {

            $params = $script:sudoParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains '-T' -and

                    $ArgumentList -ccontains '-n' -and

                    $ArgumentList -contains 'BatchMode=yes' -and

                    $ArgumentList -contains 'PasswordAuthentication=no' -and

                    $ArgumentList -contains 'KbdInteractiveAuthentication=no'
                }
        }

        It 'Should preserve strict host key verification' {

            $params = $script:sudoParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -contains 'StrictHostKeyChecking=yes' -and

                    $ArgumentList -contains 'GlobalKnownHostsFile=none' -and

                    $ArgumentList -contains 'UpdateHostKeys=no'
                }
        }

        It 'Should use the specified administrative user and port' {

            $params = $script:sudoParams

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $ArgumentList -ccontains '-l' -and

                    $ArgumentList -contains 'administrator' -and

                    $ArgumentList -ccontains '-p' -and

                    $ArgumentList -contains '2222'
                }
        }

        It 'Should reject a missing trusted hosts file before execution' {

            $params = $script:sudoParams

            $params.KnownHostsPath = Join-Path `
                $TestDrive `
                'missing-known-hosts'

            {
                Invoke-ABOpenSsh @params
            } | Should -Throw '*does not exist or is not accessible*'

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'Structured sudo results' {

        It 'Should preserve a successful validation result' {

            $params = $script:sudoParams

            $result = Invoke-ABOpenSsh @params

            $result.Transport | Should -Be 'OpenSsh'
            $result.Action | Should -Be 'ValidateSudo'
            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -Be 'SSH configuration is valid.'

            $result.TimedOut | Should -BeFalse
            $result.DurationMs | Should -Be 25
        }

        It 'Should preserve the sudo permission listing' {

            $script:policyOutput = @'
User administrator may run the following commands:
    (ALL : ALL) ALL
    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate
'@

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $true
                    ExitCode       = 0
                    StandardOutput = $script:policyOutput
                    StandardError  = ''
                    TimedOut       = $false
                    DurationMs     = 30
                }
            }

            $params = $script:sudoParams

            $params.Action = 'GetSudoPolicy'

            $result = Invoke-ABOpenSsh @params

            $result.Action | Should -Be 'GetSudoPolicy'
            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -Be $script:policyOutput
        }

        It 'Should preserve an expected sudo refusal for <RemoteAction>' -ForEach @(

            @{ RemoteAction = 'ProbeSudoDenied' }
            @{ RemoteAction = 'ProbeSudoInvalidArguments' }

        ) {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = 1
                    StandardOutput = ''
                    StandardError  = 'sudo: a password is required'
                    TimedOut       = $false
                    DurationMs     = 30
                }
            }

            $params = $script:sudoParams

            $params.Action = $RemoteAction

            $result = Invoke-ABOpenSsh @params

            # The transport preserves the actual command
            # result. The orchestration layer interprets it.

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 1
            $result.TimedOut | Should -BeFalse

            $result.StandardError |
                Should -Be 'sudo: a password is required'
        }

        It 'Should preserve an unexpectedly successful forbidden command' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $true
                    ExitCode       = 0

                    StandardOutput = (
                        'uid=0(root) gid=0(root)'
                    )

                    StandardError = ''
                    TimedOut      = $false
                    DurationMs    = 25
                }
            }

            $params = $script:sudoParams

            $params.Action = 'ProbeSudoDenied'

            $result = Invoke-ABOpenSsh @params

            # A successful forbidden probe must not be
            # converted into a refusal by the transport.

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
            $result.StandardOutput | Should -Match 'uid=0'
        }

        It 'Should preserve an SSH authentication failure' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = 255
                    StandardOutput = ''
                    StandardError  = 'Permission denied (publickey).'
                    TimedOut       = $false
                    DurationMs     = 50
                }
            }

            $params = $script:sudoParams

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 255

            $result.StandardError |
                Should -Be 'Permission denied (publickey).'
        }

        It 'Should preserve a timeout without reporting successful validation' {

            Mock Invoke-ABNativeProcess {

                [pscustomobject]@{
                    Success        = $false
                    ExitCode       = $null
                    StandardOutput = ''
                    StandardError  = 'Process execution timed out.'
                    TimedOut       = $true
                    DurationMs     = 30000
                }
            }

            $params = $script:sudoParams

            $result = Invoke-ABOpenSsh @params

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty
        }

        It 'Should preserve the configured timeout' {

            $params = $script:sudoParams

            $params.TimeoutSeconds = 45

            $null = Invoke-ABOpenSsh @params

            Should -Invoke Invoke-ABNativeProcess `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $TimeoutSeconds -eq 45
                }
        }
    }
}