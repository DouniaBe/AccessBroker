BeforeAll {

    $privatePath = Join-Path -Path $PSScriptRoot `
        -ChildPath '../../src/AccessBroker/Private'

    $dependencies = @(
        'Assert-ABTransportServer.ps1'
        'Assert-ABTransportFilePath.ps1'
        'Invoke-ABNativeProcess.ps1'
        'Invoke-ABOpenSsh.ps1'
        'Invoke-ABFakeTransport.ps1'
        'Invoke-ABTransport.ps1'
        'Get-ABServerPlatform.ps1'
        'Test-ABSudoAccess.ps1'
        'Invoke-ABServerDeployment.ps1'
    )

    foreach ($dependency in $dependencies) {

        . (Join-Path $privatePath $dependency)
    }

    $script:deploymentParams = @{
        Server = [pscustomobject]@{
            Host      = 'server.example.test'
            Port      = 22
            AdminUser = 'administrator'
            KeyPath   = '/tmp/ab-admin-key'
            Group     = 'group-a'
        }
        Transport         = 'Fake'
        CAPublicKeyPath   = '/tmp/ab-ca.pub'
        PrincipalsPath    = '/tmp/ab.principals'
        ValidationUser    = 'abtest'
        ValidationKeyPath = '/tmp/ab-validation-key'
        CertificatePath   = '/tmp/ab-validation-key-cert.pub'
        Confirm           = $false
        ErrorAction       = 'Stop'
    }
}

Describe 'Invoke-ABServerDeployment' {

    Context 'Simulated integration' {

        BeforeEach {

            Mock Invoke-ABNativeProcess {
                throw 'Native processes are not allowed in simulation.'
            }
        }

        It 'Rolls back a simulated apply failure on <Platform>' -ForEach @(
            @{ Platform = 'Ubuntu' }
            @{ Platform = 'AlmaLinux' }
        ) {
            $params = $script:deploymentParams.Clone()
            $params.SimulatedPlatform = $Platform
            $params.SimulateApplyFailure = $true

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -BeExactly 'RolledBack'
            $result.Stage | Should -BeExactly 'ApplyDeployment'
            $result.TransportMode | Should -BeExactly 'Simulated'
            $result.BackupCreated | Should -BeTrue
            $result.RollbackStatus | Should -BeExactly 'Succeeded'
            $result.CleanupSucceeded | Should -BeTrue
            $result.RecoveryConnectionClosed | Should -BeTrue

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 -Exactly -Scope It
        }

        It 'Forwards the simulated delay to the fake transport' {
            Mock Start-Sleep {}

            $params = $script:deploymentParams.Clone()
            $params.SimulatedDelayMilliseconds = 25

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -BeExactly 'Succeeded'

            Should -Invoke Start-Sleep `
                -Times 1 `
                -Scope It `
                -ParameterFilter {
                    $Milliseconds -eq 25
                }

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 -Exactly -Scope It
        }

        It 'Completes a simulated deployment on <Platform>' -ForEach @(
            @{ Platform = 'Ubuntu' }
            @{ Platform = 'AlmaLinux' }
        ) {

            $params = $script:deploymentParams.Clone()
            $params.SimulatedPlatform = $Platform

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Succeeded'
            $result.Stage | Should -Be 'Complete'
            $result.TransportMode | Should -Be 'Simulated'

            $result.BackupCreated | Should -BeTrue
            $result.ConfigurationValidated | Should -BeTrue
            $result.ReloadSucceeded | Should -BeTrue
            $result.CertificateLoginSucceeded | Should -BeTrue
            $result.AdminConnectionVerified | Should -BeTrue

            $result.RollbackStatus | Should -Be 'NotRequired'

            $result.CleanupSucceeded | Should -BeTrue
            $result.RecoveryConnectionClosed | Should -BeTrue

            $result.ErrorMessage | Should -BeNullOrEmpty

            Should -Invoke Invoke-ABNativeProcess `
                -Times 0 -Exactly -Scope It
        }
    }

    Context 'Deployment orchestration and failure handling' {

        BeforeEach {

            $script:actions = [System.Collections.Generic.List[string]]::new()

            $script:platformReady = $true
            $script:sudoReady = $true

            $script:failedAction = $null
            $script:failureTriggered = $false
            $script:rollbackFailure = $false
            $script:rollbackOutput = 'AB_ROLLBACK_SUCCEEDED'
            $script:missingReloadMarker = $false

            Mock Get-ABServerPlatform {

                [pscustomobject]@{
                    Success = $script:platformReady
                }
            }

            Mock Test-ABSudoAccess {

                [pscustomobject]@{
                    Success = $script:sudoReady
                }
            }

            Mock Invoke-ABTransport {

                $script:actions.Add($Action)

                $success = $true
                $output = ''

                switch ($Action) {

                    'PrepareDeployment' {
                        $output = 'AB_PREPARED'
                    }

                    'ApplyDeployment' {

                        $output = 'AB_CONFIGURATION_VALIDATED'

                        if (-not $script:missingReloadMarker) {
                            $output += "`nAB_RELOAD_SUCCEEDED"
                        }
                    }

                    'RollbackDeployment' {

                        $output = $script:rollbackOutput

                        if ($script:rollbackFailure) {
                            $success = $false
                            $output = ''
                        }
                    }

                    'CompleteDeployment' {
                        $output = 'AB_COMPLETED'
                    }
                }

                if (
                    $Action -eq $script:failedAction -and
                    -not $script:failureTriggered
                ) {

                    $script:failureTriggered = $true
                    $success = $false
                    $output = ''
                }

                [pscustomobject]@{
                    Success        = $success
                    TimedOut       = $false
                    StandardOutput = $output
                    StandardError  = ''
                    ExitCode       = if ($success) { 0 } else { 1 }
                }
            }
        }

        It 'Executes the deployment actions in the correct order' {

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Succeeded'

            $expectedActions = @(
                'StartRecoveryConnection'
                'CheckRecoveryConnection'
                'ValidateSudo'
                'CopyFile'
                'CopyFile'
                'PrepareDeployment'
                'ApplyDeployment'
                'TestCertificateLogin'
                'TestConnection'
                'CompleteDeployment'
                'RemoveDeploymentFiles'
                'CloseRecoveryConnection'
            )

            ($script:actions -join ',') |
                Should -Be ($expectedActions -join ',')

            Should -Invoke Test-ABSudoAccess `
                -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Deployment
                }

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Action -eq 'TestCertificateLogin' -and
                    $Server.AdminUser -eq 'abtest' -and
                    $Server.KeyPath -eq '/tmp/ab-validation-key' -and
                    $CertificatePath -eq '/tmp/ab-validation-key-cert.pub' -and
                    [string]::IsNullOrEmpty($ControlPath)
                }

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Action -eq 'TestConnection' -and
                    [string]::IsNullOrEmpty($ControlPath)
                }

            Should -Invoke Invoke-ABTransport `
                -Times 2 -Exactly -Scope It `
                -ParameterFilter {
                    $Action -eq 'CopyFile' -and
                    $ControlPath -cmatch '\A/tmp/ab-[a-f0-9]{32}/control\z'
                }

            $result.OperationId |
                Should -Match '\A[a-f0-9]{32}\z'

            $result.DurationMs | Should -BeGreaterOrEqual 0
        }

        It 'Does not execute operations with WhatIf' {

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params -WhatIf

            $result.Status | Should -Be 'Skipped'

            $script:actions.Count | Should -Be 0

            Should -Invoke Get-ABServerPlatform `
                -Times 0 -Exactly -Scope It
        }

        It 'Stops when platform validation fails' {

            $script:platformReady = $false

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Failed'
            $result.Stage | Should -Be 'PlatformValidation'
            $result.RollbackStatus | Should -Be 'NotRequired'

            $script:actions.Count | Should -Be 0

            Should -Invoke Test-ABSudoAccess `
                -Times 0 -Exactly -Scope It
        }

        It 'Stops when sudo validation fails' {

            $script:sudoReady = $false

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Failed'
            $result.Stage | Should -Be 'SudoValidation'
            $result.RollbackStatus | Should -Be 'NotRequired'

            $script:actions.Count | Should -Be 0
        }

        It 'Stops without rollback when <FailedAction> fails' -ForEach @(
            @{
                FailedAction = 'StartRecoveryConnection'
                ExpectedStage = 'RecoveryConnection'
            }
            @{
                FailedAction = 'CheckRecoveryConnection'
                ExpectedStage = 'RecoveryConnection'
            }
            @{
                FailedAction = 'CopyFile'
                ExpectedStage = 'FileTransfer'
            }
        ) {

            $script:failedAction = $FailedAction

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Failed'
            $result.Stage | Should -Be $ExpectedStage
            $result.RollbackStatus | Should -Be 'NotRequired'

            $script:actions |
                Should -Not -Contain 'PrepareDeployment'

            $script:actions |
                Should -Not -Contain 'ApplyDeployment'

            $script:actions |
                Should -Not -Contain 'RollbackDeployment'
        }

        It 'Attempts rollback when <FailedAction> fails' -ForEach @(
            @{
                FailedAction = 'PrepareDeployment'
                ExpectedStage = 'PrepareDeployment'
            }
            @{
                FailedAction = 'ApplyDeployment'
                ExpectedStage = 'ApplyDeployment'
            }
            @{
                FailedAction = 'TestCertificateLogin'
                ExpectedStage = 'CertificateLogin'
            }
            @{
                FailedAction = 'TestConnection'
                ExpectedStage = 'AdminConnection'
            }
            @{
                FailedAction = 'CompleteDeployment'
                ExpectedStage = 'CompleteDeployment'
            }
        ) {

            $script:failedAction = $FailedAction

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'RolledBack'
            $result.Stage | Should -Be $ExpectedStage
            $result.RollbackStatus | Should -Be 'Succeeded'

            $result.ErrorMessage |
                Should -Not -BeNullOrEmpty

            $result.CleanupSucceeded | Should -BeTrue
            $result.RecoveryConnectionClosed | Should -BeTrue

            Should -Invoke Invoke-ABTransport `
                -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Action -eq 'RollbackDeployment'
                }

            if ($FailedAction -ne 'CompleteDeployment') {

                $script:actions |
                    Should -Not -Contain 'CompleteDeployment'
            }
        }

        It 'Reports failed preparation without an active transaction' {

            $script:failedAction = 'PrepareDeployment'
            $script:rollbackOutput = 'AB_NO_ACTIVE_TRANSACTION'

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Failed'
            $result.Stage | Should -Be 'PrepareDeployment'
            $result.BackupCreated | Should -BeFalse
            $result.RollbackStatus | Should -Be 'NotRequired'

            $result.CleanupSucceeded | Should -BeTrue
            $result.RecoveryConnectionClosed | Should -BeTrue

            $script:actions |
                Should -Contain 'RollbackDeployment'

            $script:actions |
                Should -Contain 'TestConnection'

            $script:actions |
                Should -Not -Contain 'ApplyDeployment'

            $script:actions |
                Should -Not -Contain 'CompleteDeployment'
        }

        It 'Preserves recovery when confirmation is uncertain: <Scenario>' -ForEach @(
            @{
                Scenario = 'No active transaction after apply'
                FailedAction = 'ApplyDeployment'
                Marker = 'AB_NO_ACTIVE_TRANSACTION'
            }
            @{
                Scenario = 'No active transaction after complete'
                FailedAction = 'CompleteDeployment'
                Marker = 'AB_NO_ACTIVE_TRANSACTION'
            }
            @{
                Scenario = 'Conflicting recovery markers'
                FailedAction = 'PrepareDeployment'
                Marker = "AB_NO_ACTIVE_TRANSACTION`nAB_ROLLBACK_SUCCEEDED"
            }
            @{
                Scenario = 'Missing recovery marker'
                FailedAction = 'PrepareDeployment'
                Marker = ''
            }
        ) {

            $script:failedAction = $FailedAction
            $script:rollbackOutput = $Marker

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'RollbackFailed'
            $result.RollbackStatus | Should -Be 'Failed'

            $script:actions |
                Should -Contain 'RollbackDeployment'

            $script:actions |
                Should -Not -Contain 'CloseRecoveryConnection'

            $script:actions |
                Should -Not -Contain 'RemoveDeploymentFiles'
        }

        It 'Rolls back when the expected reload marker is missing' {

            $script:missingReloadMarker = $true

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'RolledBack'

            $result.ConfigurationValidated | Should -BeTrue
            $result.ReloadSucceeded | Should -BeFalse

            $result.RollbackStatus | Should -Be 'Succeeded'

            $script:actions |
                Should -Not -Contain 'TestCertificateLogin'
        }

        It 'Does not close the recovery connection after failed rollback' {

            $script:failedAction = 'ApplyDeployment'
            $script:rollbackFailure = $true

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'RollbackFailed'
            $result.RollbackStatus | Should -Be 'Failed'

            $result.ErrorMessage |
                Should -Match 'Rollback could not be verified'

            $script:actions |
                Should -Not -Contain 'CloseRecoveryConnection'

            $script:actions |
                Should -Not -Contain 'RemoveDeploymentFiles'

            $script:actions |
                Should -Not -Contain 'CompleteDeployment'
        }

        It 'Reports failed cleanup without undoing a completed deployment' {

            $script:failedAction = 'RemoveDeploymentFiles'

            $params = $script:deploymentParams.Clone()

            $result = Invoke-ABServerDeployment @params

            $result.Status | Should -Be 'Succeeded'
            $result.CleanupSucceeded | Should -BeFalse

            $result.CertificateLoginSucceeded | Should -BeTrue
            $result.RecoveryConnectionClosed | Should -BeTrue

            $script:actions |
                Should -Not -Contain 'RollbackDeployment'
        }
    }
}