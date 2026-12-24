BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportServer.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../../src/AccessBroker/Private/Assert-ABTransportFilePath.ps1')


    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    $functionFiles = @(
        'Invoke-ABNativeProcess.ps1'
        'Invoke-ABOpenSsh.ps1'
        'Invoke-ABFakeTransport.ps1'
        'Invoke-ABTransport.ps1'
        'Test-ABSudoAccess.ps1'
    )

    foreach ($functionFile in $functionFiles) {

        $functionPath = Join-Path -Path $privatePath `
            -ChildPath $functionFile

        . $functionPath
    }

    # Use fictional inventory data and isolated test paths.

    $script:fixtureServer = [pscustomobject]@{
        Host      = 'server.example.invalid'
        Port      = 22
        AdminUser = 'abadmin'
        KeyPath   = Join-Path $TestDrive 'fake-admin-key'
        Group     = 'group-a'
    }

    $script:fixtureKnownHostsPath = Join-Path `
        -Path $TestDrive `
        -ChildPath 'known_hosts'

    Set-Content `
        -LiteralPath $script:fixtureKnownHostsPath `
        -Value '# Isolated test fixture'

    $script:validSudoPolicy = @'
Matching Defaults entries for abadmin on example-host:
    env_reset, mail_badpass, use_pty

User abadmin may run the following commands on example-host:
    (ALL : ALL) ALL
    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate
'@

    $script:postQuantumWarning = @'
** WARNING: connection is not using a post-quantum key exchange algorithm.
** This session may be vulnerable to "store now, decrypt later" attacks.
** The server may need to be upgraded. See https://openssh.com/pq.html
'@

    function Get-ABSudoTestResponse {

        param (

            [Parameter(Mandatory)]
            [string]$Action,

            [Parameter()]
            [bool]$Success = $true,

            [Parameter()]
            [AllowNull()]
            [object]$ExitCode = 0,

            [Parameter()]
            [string]$StandardOutput = '',

            [Parameter()]
            [string]$StandardError = '',

            [Parameter()]
            [bool]$TimedOut = $false
        )

        # Return an in-memory transport response fixture.

        return [pscustomobject]@{
            Transport      = 'OpenSsh'
            Host           = $script:fixtureServer.Host
            Port           = $script:fixtureServer.Port
            Action         = $Action
            Success        = $Success
            ExitCode       = $ExitCode
            StandardOutput = $StandardOutput
            StandardError  = $StandardError
            TimedOut       = $TimedOut
            DurationMs     = 10
        }
    }

    function Invoke-ABSudoTestCheck {

        $checkParams = @{
            Server                = $script:fixtureServer
            Transport             = 'OpenSsh'
            KnownHostsPath        = $script:fixtureKnownHostsPath
            TimeoutSeconds        = 20
            ConnectTimeoutSeconds = 5
        }

        Test-ABSudoAccess @checkParams
    }
}

Describe 'Test-ABSudoAccess' {

    Context 'Fake transport integration' {

        BeforeEach {

            # Prevent accidental native execution and real SSH
            # connections during simulated validation.

            Mock Invoke-ABOpenSsh {
                throw 'Real SSH must not be used by fake validation.'
            }

            Mock Invoke-ABNativeProcess {
                throw 'Native processes must not be used by fake validation.'
            }
        }

        It 'Should successfully validate the simulated <Platform> platform' -TestCases @(

            @{ Platform = 'Ubuntu' }
            @{ Platform = 'AlmaLinux' }

        ) {

            param ($Platform)

            $checkParams = @{
                Server            = $script:fixtureServer
                Transport         = 'Fake'
                SimulatedPlatform = $Platform
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeTrue
            $result.PolicyVerified | Should -BeTrue
            $result.ValidationSucceeded | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeTrue
            $result.InvalidArgumentsRejected | Should -BeTrue
            $result.TimedOut | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'Complete'

            $result.PolicyExitCode | Should -Be 0
            $result.ValidationExitCode | Should -Be 0
            $result.DeniedProbeExitCode | Should -Be 1
            $result.InvalidArgumentsExitCode | Should -Be 1

            $result.ErrorCategory | Should -BeNullOrEmpty
            $result.ErrorMessage | Should -BeNullOrEmpty

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 -Exactly -Scope It

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 -Exactly -Scope It
        }

        It 'Should reject an overly broad simulated sudo policy' {

            $checkParams = @{
                Server         = $script:fixtureServer
                Transport      = 'Fake'
                PolicyScenario = 'SudoPolicyTooBroad'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.PolicyVerified | Should -BeFalse
            $result.ValidationSucceeded | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'GetSudoPolicy'

            $result.ErrorCategory |
                Should -BeExactly 'UnsafeSudoPolicy'
        }

        It 'Should reject a simulated <Scenario> during policy retrieval' -TestCases @(

            @{ Scenario = 'ConnectionFailure' }
            @{ Scenario = 'AuthenticationFailure' }
            @{ Scenario = 'HostKeyFailure' }
            @{ Scenario = 'ChangedHostKey' }
            @{ Scenario = 'RemoteCommandFailure' }

        ) {

            param ($Scenario)

            $checkParams = @{
                Server         = $script:fixtureServer
                Transport      = 'Fake'
                PolicyScenario = $Scenario
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.PolicyVerified | Should -BeFalse
            $result.ValidationSucceeded | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'GetSudoPolicy'

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'
        }

        It 'Should report a simulated policy timeout' {

            $checkParams = @{
                Server         = $script:fixtureServer
                Transport      = 'Fake'
                PolicyScenario = 'Timeout'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.PolicyVerified | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'
        }

        It 'Should stop when the permitted validation command fails' {

            $checkParams = @{
                Server             = $script:fixtureServer
                Transport          = 'Fake'
                ValidationScenario = 'RemoteCommandFailure'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.PolicyVerified | Should -BeTrue
            $result.ValidationSucceeded | Should -BeFalse
            $result.ForbiddenCommandRejected | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'ValidateSudo'

            $result.ErrorCategory |
                Should -BeExactly 'TransportFailure'
        }

        It 'Should reject unexpected permission for an unrelated sudo command' {

            $checkParams = @{
                Server              = $script:fixtureServer
                Transport           = 'Fake'
                DeniedProbeScenario = 'SudoProbeAllowed'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.PolicyVerified | Should -BeTrue
            $result.ValidationSucceeded | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeFalse
            $result.InvalidArgumentsRejected | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'ProbeSudoDenied'

            $result.ErrorCategory |
                Should -BeExactly 'UnexpectedSudoPermission'
        }

        It 'Should reject unexpected permission for invalid arguments' {

            $checkParams = @{
                Server                   = $script:fixtureServer
                Transport                = 'Fake'
                InvalidArgumentsScenario = 'SudoProbeAllowed'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.ForbiddenCommandRejected | Should -BeTrue
            $result.InvalidArgumentsRejected | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'ProbeSudoInvalidArguments'

            $result.ErrorCategory |
                Should -BeExactly 'UnexpectedSudoPermission'
        }

        It 'Should not interpret an authentication failure as a valid refusal' {

            $checkParams = @{
                Server              = $script:fixtureServer
                Transport           = 'Fake'
                DeniedProbeScenario = 'AuthenticationFailure'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.ForbiddenCommandRejected | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'SudoRefusalNotVerified'
        }

        It 'Should report a timeout during the final negative probe' {

            $checkParams = @{
                Server                   = $script:fixtureServer
                Transport                = 'Fake'
                InvalidArgumentsScenario = 'Timeout'
            }

            $result = Test-ABSudoAccess @checkParams

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeTrue
            $result.InvalidArgumentsRejected | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'ProbeSudoInvalidArguments'
        }
    }

    Context 'Input validation' {

        BeforeEach {

            Mock Invoke-ABTransport {
                throw 'Transport must not be invoked for invalid input.'
            }
        }

        It 'Should require a known_hosts path for OpenSSH' {

            {
                Test-ABSudoAccess `
                    -Server $script:fixtureServer `
                    -Transport OpenSsh
            } | Should -Throw

            Should -Invoke Invoke-ABTransport `
                -Times 0 -Exactly -Scope It
        }

        It 'Should reject a known_hosts path for fake transport' {

            $checkParams = @{
                Server         = $script:fixtureServer
                Transport      = 'Fake'
                KnownHostsPath = $script:fixtureKnownHostsPath
            }

            {
                Test-ABSudoAccess @checkParams
            } | Should -Throw

            Should -Invoke Invoke-ABTransport `
                -Times 0 -Exactly -Scope It
        }

        It 'Should reject the simulation parameter <ParameterName> for OpenSSH' -TestCases @(

            @{
                ParameterName  = 'PolicyScenario'
                ParameterValue = 'Success'
            }

            @{
                ParameterName  = 'ValidationScenario'
                ParameterValue = 'Success'
            }

            @{
                ParameterName  = 'DeniedProbeScenario'
                ParameterValue = 'Success'
            }

            @{
                ParameterName  = 'InvalidArgumentsScenario'
                ParameterValue = 'Success'
            }

            @{
                ParameterName  = 'SimulatedPlatform'
                ParameterValue = 'Ubuntu'
            }

        ) {

            param (
                $ParameterName,
                $ParameterValue
            )

            $checkParams = @{
                Server         = $script:fixtureServer
                Transport      = 'OpenSsh'
                KnownHostsPath = $script:fixtureKnownHostsPath
            }

            $checkParams[$ParameterName] = $ParameterValue

            {
                Test-ABSudoAccess @checkParams
            } | Should -Throw

            Should -Invoke Invoke-ABTransport `
                -Times 0 -Exactly -Scope It
        }

        It 'Should reject an invalid server <PropertyName>' -TestCases @(

            @{
                PropertyName  = 'Host'
                PropertyValue = ''
            }

            @{
                PropertyName  = 'Port'
                PropertyValue = 0
            }

            @{
                PropertyName  = 'Port'
                PropertyValue = 65536
            }

            @{
                PropertyName  = 'Port'
                PropertyValue = '22'
            }

            @{
                PropertyName  = 'AdminUser'
                PropertyValue = 'invalid user'
            }

            @{
                PropertyName  = 'AdminUser'
                PropertyValue = ''
            }

        ) {

            param (
                $PropertyName,
                $PropertyValue
            )

            $invalidServer = [pscustomobject]@{
                Host      = $script:fixtureServer.Host
                Port      = $script:fixtureServer.Port
                AdminUser = $script:fixtureServer.AdminUser
                KeyPath   = $script:fixtureServer.KeyPath
                Group     = $script:fixtureServer.Group
            }

            $invalidServer.$PropertyName = $PropertyValue

            {
                Test-ABSudoAccess `
                    -Server $invalidServer `
                    -Transport Fake
            } | Should -Throw

            Should -Invoke Invoke-ABTransport `
                -Times 0 -Exactly -Scope It
        }
    }

    Context 'Controlled OpenSSH transport responses' {

        BeforeEach {

            $script:observedActions = `
                [System.Collections.Generic.List[string]]::new()

            $script:transportResponses = @{

                GetSudoPolicy = Get-ABSudoTestResponse `
                    -Action 'GetSudoPolicy' `
                    -StandardOutput $script:validSudoPolicy

                ValidateSudo = Get-ABSudoTestResponse `
                    -Action 'ValidateSudo' `
                    -StandardOutput 'SSH configuration is valid.'

                ProbeSudoDenied = Get-ABSudoTestResponse `
                    -Action 'ProbeSudoDenied' `
                    -Success $false `
                    -ExitCode 1 `
                    -StandardError 'sudo: a password is required'

                ProbeSudoInvalidArguments = Get-ABSudoTestResponse `
                    -Action 'ProbeSudoInvalidArguments' `
                    -Success $false `
                    -ExitCode 1 `
                    -StandardError 'sudo: a password is required'
            }

            Mock Invoke-ABTransport {

                $script:observedActions.Add($Action)

                return $script:transportResponses[$Action]
            }

            Mock Invoke-ABOpenSsh {
                throw 'Real SSH is not permitted in unit tests.'
            }

            Mock Invoke-ABNativeProcess {
                throw 'Native execution is not permitted in unit tests.'
            }
        }

        It 'Should return a successful structured validation result' {

            $result = Invoke-ABSudoTestCheck

            $result |
                Should -BeOfType ([pscustomobject])

            $result.Host |
                Should -BeExactly $script:fixtureServer.Host

            $result.Port | Should -Be 22

            $result.Transport |
                Should -BeExactly 'OpenSsh'

            $result.Success | Should -BeTrue
            $result.PolicyVerified | Should -BeTrue
            $result.ValidationSucceeded | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeTrue
            $result.InvalidArgumentsRejected | Should -BeTrue

            $result.Stage |
                Should -BeExactly 'Complete'

            $result.PostQuantumWarningDetected | Should -BeFalse
            $result.TimedOut | Should -BeFalse
            $result.ErrorCategory | Should -BeNullOrEmpty
        }

        It 'Should execute the four checks in the required order' {

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeTrue

            $expectedActions = @(
                'GetSudoPolicy'
                'ValidateSudo'
                'ProbeSudoDenied'
                'ProbeSudoInvalidArguments'
            )

            ($script:observedActions -join ',') |
                Should -BeExactly ($expectedActions -join ',')

            Should -Invoke Invoke-ABTransport `
                -Times 4 -Exactly -Scope It
        }

        It 'Should forward trusted host storage and timeout parameters' {

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeTrue

            Should -Invoke Invoke-ABTransport `
                -Times 4 `
                -Exactly `
                -Scope It `
                -ParameterFilter {

                    $Transport -eq 'OpenSsh' -and
                    $Server.Host -eq $script:fixtureServer.Host -and
                    $KnownHostsPath -eq $script:fixtureKnownHostsPath -and
                    $TimeoutSeconds -eq 20 -and
                    $ConnectTimeoutSeconds -eq 5
                }

            Should -Invoke Invoke-ABOpenSsh `
                -Times 0 -Exactly -Scope It

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 -Exactly -Scope It
        }

        It 'Should accept the expected policy without general administrator permissions' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = @'
User abadmin may run the following commands on example-host:
    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate
'@

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeTrue
            $result.PolicyVerified | Should -BeTrue
        }

        It 'Should accept the supported <RuleName> password-based rule' -TestCases @(

            @{
                RuleName = 'Ubuntu administrator rule'
                Rule     = '(ALL : ALL) ALL'
            }

            @{
                RuleName = 'AlmaLinux administrator rule'
                Rule     = '(ALL) ALL'
            }

            @{
                RuleName = 'Explicit PASSWD rule'
                Rule     = '(ALL) PASSWD: ALL'
            }

        ) {

            param (
                $RuleName,
                $Rule
            )

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                "User abadmin may run the following commands on example-host:`n" +
                "    $Rule`n" +
                '    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate'
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success |
                Should -BeTrue -Because (
                    "$RuleName is a supported password-based permission"
                )
        }

        It 'Should reject an unexpected sudo rule: <CaseName>' -TestCases @(

            @{
                CaseName = 'unrestricted passwordless access'
                Rule     = '(root) NOPASSWD: ALL'
            }

            @{
                CaseName = 'passwordless access to all runas users'
                Rule     = '(ALL) NOPASSWD: ALL'
            }

            @{
                CaseName = 'wildcard deployment arguments'
                Rule     = '(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy *'
            }

            @{
                CaseName = 'additional executable'
                Rule     = '(root) NOPASSWD: /usr/bin/id'
            }

            @{
                CaseName = 'unrestricted deployment arguments'
                Rule     = '(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy'
            }

            @{
                CaseName = 'additional deployment arguments'
                Rule     = '(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate extra'
            }

            @{
                CaseName = 'multiple commands'
                Rule     = '(root) NOPASSWD: /usr/bin/id, /usr/bin/whoami'
            }

            @{
                CaseName = 'unsupported policy syntax'
                Rule     = 'Unexpected permission entry'
            }

        ) {

            param (
                $CaseName,
                $Rule
            )

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy +
                "`n    $Rule"
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success |
                Should -BeFalse -Because (
                    "$CaseName must not be accepted by the supported policy"
                )

            $result.PolicyVerified | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'UnsafeSudoPolicy'

            $result.Stage |
                Should -BeExactly 'GetSudoPolicy'

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It
        }

        It 'Should reject a missing required passwordless rule' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = @'
User abadmin may run the following commands on example-host:
    (ALL : ALL) ALL
'@

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidSudoPolicy'

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It
        }

        It 'Should reject a duplicate deployment rule' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy +
                "`n    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate"
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidSudoPolicy'
        }

        It 'Should reject duplicate general administrator rules' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy +
                "`n    (ALL) ALL"
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidSudoPolicy'
        }

        It 'Should reject a policy listing for a different account' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy.Replace(
                    'abadmin',
                    'different-user'
                )
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidSudoPolicy'
        }

        It 'Should reject an empty policy listing' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = ''

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidSudoPolicy'
        }

        It 'Should reject duplicate policy headings' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy +
                "`nUser abadmin may run the following commands on example-host:"
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidSudoPolicy'
        }

        It 'Should reject the authentication exemption <DefaultEntry>' -TestCases @(

            @{ DefaultEntry = '!authenticate' }
            @{ DefaultEntry = 'exempt_group=example-group' }

        ) {

            param ($DefaultEntry)

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                "Matching Defaults entries for abadmin on example-host:`n" +
                "    env_reset, $DefaultEntry`n" +
                "User abadmin may run the following commands on example-host:`n" +
                '    (root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate'
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'UnsafeSudoPolicy'

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It
        }

        It 'Should reject unexpected diagnostics from the policy request' {

            $script:transportResponses.GetSudoPolicy.StandardError = `
                'Unexpected sudo diagnostic'

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'UnexpectedDiagnostic'
        }

        It 'Should reject an unexpected successful validation response' {

            $script:transportResponses.ValidateSudo.StandardOutput = `
                'Unexpected validation output'

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.PolicyVerified | Should -BeTrue
            $result.ValidationSucceeded | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'ValidationFailed'

            Should -Invoke Invoke-ABTransport `
                -Times 2 -Exactly -Scope It
        }

        It 'Should reject unexpected validation diagnostics' {

            $script:transportResponses.ValidateSudo.StandardError = `
                'Unexpected validation diagnostic'

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.ValidationSucceeded | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'ValidationFailed'
        }

        It 'Should preserve recognized OpenSSH warnings without failing valid checks' {

            foreach ($action in @(
                'GetSudoPolicy'
                'ValidateSudo'
                'ProbeSudoDenied'
                'ProbeSudoInvalidArguments'
            )) {

                $response = $script:transportResponses[$action]

                $response.StandardError = (
                    $script:postQuantumWarning +
                    "`n" +
                    $response.StandardError
                )
            }

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeTrue
            $result.PostQuantumWarningDetected | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeTrue
            $result.InvalidArgumentsRejected | Should -BeTrue
        }

        It 'Should not accept an OpenSSH warning as proof of sudo refusal' {

            $script:transportResponses.ProbeSudoDenied.StandardError = `
                $script:postQuantumWarning

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.PostQuantumWarningDetected | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'SudoRefusalNotVerified'
        }

        It 'Should reject unknown diagnostics accompanying a recognized warning' {

            $script:transportResponses.GetSudoPolicy.StandardError = (
                $script:postQuantumWarning +
                "`nUnexpected diagnostic"
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.PostQuantumWarningDetected | Should -BeTrue

            $result.ErrorCategory |
                Should -BeExactly 'UnexpectedDiagnostic'
        }

        It 'Should reject an incomplete OpenSSH warning' {

            $script:transportResponses.GetSudoPolicy.StandardError = (
                '** WARNING: connection is not using a ' +
                'post-quantum key exchange algorithm.'
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.PostQuantumWarningDetected | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'UnexpectedDiagnostic'
        }

        It 'Should reject an unverifiable negative probe: <CaseName>' -TestCases @(

            @{
                CaseName   = 'SSH authentication error'
                ExitCode   = 255
                Diagnostic = 'Permission denied (publickey).'
                Output     = ''
            }

            @{
                CaseName   = 'connection timeout'
                ExitCode   = 255
                Diagnostic = 'ssh: connection timed out'
                Output     = ''
            }

            @{
                CaseName   = 'generic command failure'
                ExitCode   = 1
                Diagnostic = 'Command failed.'
                Output     = ''
            }

            @{
                CaseName   = 'missing refusal diagnostic'
                ExitCode   = 1
                Diagnostic = ''
                Output     = ''
            }

            @{
                CaseName   = 'unexpected standard output'
                ExitCode   = 1
                Diagnostic = 'sudo: a password is required'
                Output     = 'Unexpected output'
            }

            @{
                CaseName   = 'unexpected exit code'
                ExitCode   = 2
                Diagnostic = 'sudo: a password is required'
                Output     = ''
            }

            @{
                CaseName   = 'additional diagnostic'
                ExitCode   = 1
                Diagnostic = "sudo: a password is required`nUnexpected error"
                Output     = ''
            }

        ) {

            param (
                $CaseName,
                $ExitCode,
                $Diagnostic,
                $Output
            )

            $responseParams = @{
                Action         = 'ProbeSudoDenied'
                Success        = $false
                ExitCode       = $ExitCode
                StandardError  = $Diagnostic
                StandardOutput = $Output
            }

            $script:transportResponses.ProbeSudoDenied = `
                Get-ABSudoTestResponse @responseParams

            $result = Invoke-ABSudoTestCheck

            $result.Success |
                Should -BeFalse -Because (
                    "$CaseName does not prove a valid sudo refusal"
                )

            $result.ForbiddenCommandRejected | Should -BeFalse
            $result.InvalidArgumentsRejected | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'SudoRefusalNotVerified'

            Should -Invoke Invoke-ABTransport `
                -Times 3 -Exactly -Scope It
        }

        It 'Should reject an unexpectedly successful negative probe' {

            $script:transportResponses.ProbeSudoDenied = `
                Get-ABSudoTestResponse `
                    -Action 'ProbeSudoDenied'

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'UnexpectedSudoPermission'

            Should -Invoke Invoke-ABTransport `
                -Times 3 -Exactly -Scope It
        }

        It 'Should preserve completed checks when the final probe fails' {

            $script:transportResponses.ProbeSudoInvalidArguments.StandardError = `
                'Unexpected error'

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.PolicyVerified | Should -BeTrue
            $result.ValidationSucceeded | Should -BeTrue
            $result.ForbiddenCommandRejected | Should -BeTrue
            $result.InvalidArgumentsRejected | Should -BeFalse

            $result.Stage |
                Should -BeExactly 'ProbeSudoInvalidArguments'
        }

        It 'Should reject an invalid response property: <CaseName>' -TestCases @(

            @{
                CaseName      = 'wrong host'
                PropertyName  = 'Host'
                PropertyValue = 'different.example.invalid'
            }

            @{
                CaseName      = 'wrong port'
                PropertyName  = 'Port'
                PropertyValue = 2222
            }

            @{
                CaseName      = 'string port'
                PropertyName  = 'Port'
                PropertyValue = '22'
            }

            @{
                CaseName      = 'wrong action'
                PropertyName  = 'Action'
                PropertyValue = 'ValidateSudo'
            }

            @{
                CaseName      = 'wrong transport'
                PropertyName  = 'Transport'
                PropertyValue = 'Fake'
            }

            @{
                CaseName      = 'string success'
                PropertyName  = 'Success'
                PropertyValue = 'True'
            }

            @{
                CaseName      = 'string timeout'
                PropertyName  = 'TimedOut'
                PropertyValue = 'False'
            }

            @{
                CaseName      = 'negative duration'
                PropertyName  = 'DurationMs'
                PropertyValue = -1
            }

            @{
                CaseName      = 'string duration'
                PropertyName  = 'DurationMs'
                PropertyValue = '10'
            }

            @{
                CaseName      = 'string exit code'
                PropertyName  = 'ExitCode'
                PropertyValue = '0'
            }

            @{
                CaseName      = 'inconsistent success'
                PropertyName  = 'ExitCode'
                PropertyValue = 1
            }

            @{
                CaseName      = 'inconsistent timeout'
                PropertyName  = 'TimedOut'
                PropertyValue = $true
            }

            @{
                CaseName      = 'non-text standard output'
                PropertyName  = 'StandardOutput'
                PropertyValue = 123
            }

            @{
                CaseName      = 'non-text diagnostic'
                PropertyName  = 'StandardError'
                PropertyValue = 123
            }

        ) {

            param (
                $CaseName,
                $PropertyName,
                $PropertyValue
            )

            $script:transportResponses.GetSudoPolicy.$PropertyName = `
                $PropertyValue

            $result = Invoke-ABSudoTestCheck

            $result.Success |
                Should -BeFalse -Because (
                    "$CaseName violates the transport response contract"
                )

            $result.PolicyVerified | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It
        }

        It 'Should reject a response with a missing required property' {

            $script:transportResponses.GetSudoPolicy.PSObject.Properties.Remove(
                'StandardError'
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'
        }

        It 'Should reject a missing transport response' {

            Mock Invoke-ABTransport {
                return $null
            }

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'
        }

        It 'Should reject multiple transport responses' {

            Mock Invoke-ABTransport {

                $script:transportResponses.GetSudoPolicy
                $script:transportResponses.GetSudoPolicy
            }

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'
        }

        It 'Should reject an oversized policy response' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = `
                'A' * 65537

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'
        }

        It 'Should reject invalid control characters in policy output' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy +
                [char]0
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'
        }

        It 'Should reject standalone carriage returns in policy output' {

            $script:transportResponses.GetSudoPolicy.StandardOutput = (
                $script:validSudoPolicy +
                "`r"
            )

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'InvalidTransportResponse'
        }

        It 'Should return a structured timeout result' {

            $responseParams = @{
                Action   = 'GetSudoPolicy'
                Success  = $false
                ExitCode = $null
                TimedOut = $true
            }

            $script:transportResponses.GetSudoPolicy = `
                Get-ABSudoTestResponse @responseParams

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue
            $result.PolicyExitCode | Should -BeNullOrEmpty

            $result.ErrorCategory |
                Should -BeExactly 'Timeout'

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It
        }

        It 'Should handle transport exceptions without exposing raw diagnostics' {

            Mock Invoke-ABTransport {
                throw 'Internal transport diagnostic'
            }

            $result = Invoke-ABSudoTestCheck

            $result.Success | Should -BeFalse

            $result.ErrorCategory |
                Should -BeExactly 'TransportException'

            $result.ErrorMessage |
                Should -Not -Match 'Internal transport diagnostic'

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It
        }
    }
}