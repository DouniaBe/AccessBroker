Describe 'Invoke-ABDeployment' {

    BeforeAll {

        $script:deploymentProjectRoot = (
            Resolve-Path (
                Join-Path $PSScriptRoot '../..'
            )
        ).Path

        $script:deploymentManifest = Join-Path `
            $script:deploymentProjectRoot `
            'src/AccessBroker/AccessBroker.psd1'

        $script:deploymentPolicy = Join-Path `
            $script:deploymentProjectRoot `
            'config/Policy.example.psd1'

        $script:deploymentModule = Import-Module `
            -Name $script:deploymentManifest `
            -Force `
            -PassThru `
            -ErrorAction Stop
    }

    BeforeEach {

        $testDirectory = Join-Path $TestDrive (
            'deployment-' + [guid]::NewGuid().ToString('N')
        )

        $null = New-Item `
            -ItemType Directory `
            -Path $testDirectory

        $script:deploymentRuntime = Join-Path $testDirectory 'runtime'

        $script:deploymentInventory = Join-Path $testDirectory 'inventory.csv'

        $script:deploymentKey = Join-Path $testDirectory 'admin_key'

        [System.IO.File]::WriteAllText(
            $script:deploymentKey,
            'Synthetic fixture only.'
        )

        $script:deploymentRows = @(
            [pscustomobject]@{
                Host      = 'server-a.example.invalid'
                Port      = 22
                AdminUser = 'abadmin'
                KeyPath   = $script:deploymentKey
                Group     = 'group-a'
            }
            [pscustomobject]@{
                Host      = 'server-b.example.invalid'
                Port      = 22
                AdminUser = 'abadmin'
                KeyPath   = $script:deploymentKey
                Group     = 'group-b'
            }
        )

        $script:deploymentRows |
            Export-Csv `
                -LiteralPath $script:deploymentInventory `
                -NoTypeInformation

        $script:deploymentParams = @{
            InventoryPath = $script:deploymentInventory
            PolicyPath    = $script:deploymentPolicy
            RuntimePath   = $script:deploymentRuntime
            TransportMode = 'Simulated'
            Confirm       = $false
            ErrorAction   = 'Stop'
        }

        # Prevent any real certificate issuance or native SSH execution.
        Mock New-ABCertificate -ModuleName AccessBroker {
            throw 'Unexpected certificate issuance during unit testing.'
        }

        Mock Invoke-ABNativeProcess -ModuleName AccessBroker {
            throw 'Unexpected native process during unit testing.'
        }
    }

    AfterAll {

        if ($script:deploymentModule) {
            Remove-Module -ModuleInfo $script:deploymentModule
        }
    }

    Context 'Public interface' {

        It 'Exports the deployment command' {

            $script:deploymentModule.ExportedFunctions.Keys |
                Should -Contain 'Invoke-ABDeployment'
        }
    }

    Context 'Preview and input validation' {

        It 'Returns skipped results without creating runtime files' {

            $params = $script:deploymentParams.Clone()
            $params.TransportMode = 'Real'
            $params.WhatIf = $true

            $results = @(Invoke-ABDeployment @params)

            $results.Count | Should -Be 2

            @(
                $results | Where-Object Status -eq 'Skipped'
            ).Count | Should -Be 2

            Test-Path -LiteralPath $script:deploymentRuntime |
                Should -BeFalse

            Should -Invoke New-ABCertificate `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABNativeProcess `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Rejects missing inventory without creating runtime state' {

            $params = $script:deploymentParams.Clone()

            $params.InventoryPath = Join-Path $TestDrive 'missing.csv'

            { Invoke-ABDeployment @params } |
                Should -Throw

            Test-Path -LiteralPath $script:deploymentRuntime |
                Should -BeFalse
        }

        It 'Requires a validation identity for real deployments' {

            $params = $script:deploymentParams.Clone()
            $params.TransportMode = 'Real'

            { Invoke-ABDeployment @params } |
                Should -Throw

            Test-Path -LiteralPath $script:deploymentRuntime |
                Should -BeFalse

            Should -Invoke New-ABCertificate `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    Context 'Simulated integration' {

        It 'Deploys two simulated Ubuntu targets without real SSH or signing' {

            Remove-Item -LiteralPath $script:deploymentKey

            $results = @(Invoke-ABDeployment @deploymentParams)

            $results.Count | Should -Be 2

            @(
                $results | Where-Object Status -eq 'Succeeded'
            ).Count | Should -Be 2

            @(
                $results | Where-Object TransportMode -eq 'Simulated'
            ).Count | Should -Be 2

            Should -Invoke New-ABCertificate `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABNativeProcess `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It

            Test-Path -LiteralPath (
                Join-Path $script:deploymentRuntime 'registry/certificates.json'
            ) | Should -BeFalse
        }

        It 'Deploys simulated AlmaLinux targets' {

            $params = $script:deploymentParams.Clone()
            $params.SimulatedPlatform = 'AlmaLinux'

            $results = @(Invoke-ABDeployment @params)

            $results.Count | Should -Be 2

            @(
                $results | Where-Object {
                    $_.Status -eq 'Succeeded' -and
                    $_.ConfigurationValidated -and
                    $_.CertificateLoginSucceeded
                }
            ).Count | Should -Be 2
        }

        It 'Preserves deployment results when result logging fails' {

            Mock Write-ABLogEvent -ModuleName AccessBroker {
                if (
                    $EventType -eq 'DeploymentResult' -and
                    $TargetHost -eq 'server-a.example.invalid'
                ) {
                    throw 'Synthetic logging failure.'
                }
            }

            $results = @(Invoke-ABDeployment @deploymentParams)

            $results.Count | Should -Be 2

            $results[0].Status | Should -BeExactly 'Succeeded'
            $results[0].LogSucceeded | Should -BeFalse

            $results[1].Status | Should -BeExactly 'Succeeded'
            $results[1].LogSucceeded | Should -BeTrue

            Should -Invoke Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 2 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $EventType -eq 'DeploymentResult'
                }
        }

        It 'Writes simulated deployment results to the JSONL log' {

            $results = @(Invoke-ABDeployment @deploymentParams)

            $logPath = Join-Path `
                $script:deploymentRuntime `
                'logs/accessbroker.jsonl'

            Test-Path -LiteralPath $logPath |
                Should -BeTrue

            $events = @(
                Get-Content -LiteralPath $logPath |
                    ForEach-Object {
                        $_ | ConvertFrom-Json
                    }
            )

            $deploymentEvents = @(
                $events | Where-Object Event -eq 'DeploymentResult'
            )

            $deploymentEvents.Count | Should -Be 2

            $runIds = @(
                $results.RunId | Sort-Object -Unique
            )

            $runIds.Count | Should -Be 1
            $runIds[0] | Should -Match '^[a-f0-9]{32}$'

            @(
                $results.OperationId | Sort-Object -Unique
            ).Count | Should -Be 2

            $runEvents = @(
                $events | Where-Object Component -eq 'Deployment'
            )

            $runEvents.Count | Should -Be 6

            @(
                $runEvents | Where-Object OperationId -ne $runIds[0]
            ).Count | Should -Be 0

            $runEvents[0].Event |
                Should -BeExactly 'DeploymentStarted'

            $runEvents[-1].Event |
                Should -BeExactly 'DeploymentFinished'

            @(
                $runEvents |
                    Where-Object Event -eq 'DeploymentConfiguration'
            ).Count | Should -Be 2

            @(
                $runEvents |
                    Where-Object Event -eq 'DeploymentRollback'
            ).Count | Should -Be 0

            foreach ($result in $results) {

                $resultEvent = @(
                    $deploymentEvents |
                        Where-Object Host -eq $result.Host
                )

                $resultEvent.Count | Should -Be 1

                $resultEvent[0].Message |
                    Should -Match (
                        'RecordNumber={0}; ResultId={1}' -f (
                            $result.RecordNumber,
                            $result.OperationId
                        )
                    )
            }

            @(
                $deploymentEvents | Where-Object TransportMode -eq 'Simulated'
            ).Count | Should -Be 2

            @(
                $results | Where-Object LogSucceeded
            ).Count | Should -Be 2
        }
    }

    Context 'Failure isolation' {

        It 'Preserves valid targets when an inventory record is invalid' {

            $invalidRow = [pscustomobject]@{
                Host      = 'invalid.example.invalid'
                Port      = 0
                AdminUser = 'abadmin'
                KeyPath   = $script:deploymentKey
                Group     = 'group-a'
            }

            @(
                $script:deploymentRows[0]
                $invalidRow
                $script:deploymentRows[1]
            ) | Export-Csv `
                    -LiteralPath $script:deploymentInventory `
                    -NoTypeInformation

            $results = @(Invoke-ABDeployment @deploymentParams)

            $results.Count | Should -Be 3

            $results[0].RecordNumber | Should -Be 1
            $results[0].Status | Should -BeExactly 'Succeeded'

            $results[1].RecordNumber | Should -Be 2
            $results[1].Status | Should -BeExactly 'Failed'
            $results[1].Stage | Should -BeExactly 'InventoryValidation'

            $results[2].RecordNumber | Should -Be 3
            $results[2].Status | Should -BeExactly 'Succeeded'
        }

        It 'Continues after a simulated apply failure' {

            $params = $script:deploymentParams.Clone()

            $params.ThrottleLimit = 2
            $params.SimulatedFailureHosts = @(
                'server-a.example.invalid'
            )

            $results = @(Invoke-ABDeployment @params)

            $results.Count | Should -Be 2

            $results[0].RecordNumber | Should -Be 1
            $results[0].Status | Should -BeExactly 'RolledBack'
            $results[0].Stage | Should -BeExactly 'ApplyDeployment'
            $results[0].RollbackStatus | Should -BeExactly 'Succeeded'
            $results[0].CleanupSucceeded | Should -BeTrue
            $results[0].RecoveryConnectionClosed | Should -BeTrue

            $results[1].RecordNumber | Should -Be 2
            $results[1].Status | Should -BeExactly 'Succeeded'
            $results[1].Stage | Should -BeExactly 'Complete'

            $logPath = Join-Path `
                $script:deploymentRuntime `
                'logs/accessbroker.jsonl'

            $events = @(
                Get-Content -LiteralPath $logPath |
                    ForEach-Object { $_ | ConvertFrom-Json }
            )

            $rollbackEvents = @(
                $events |
                    Where-Object Event -eq 'DeploymentRollback'
            )

            $rollbackEvents.Count | Should -Be 1

            $rollbackEvents[0].Host |
                Should -BeExactly 'server-a.example.invalid'

            $rollbackEvents[0].OperationId |
                Should -BeExactly $results[0].RunId

            $rollbackEvents[0].Level |
                Should -BeExactly 'Warning'

            $rollbackEvents[0].Message |
                Should -Match 'RollbackStatus=Succeeded'
        }

        It 'Processes targets without overlap when throttle is one' {

            $params = $script:deploymentParams.Clone()

            $params.ThrottleLimit = 1

            $results = @(Invoke-ABDeployment @params)

            $results.Count | Should -Be 2

            @(
                $results | Where-Object Status -eq 'Succeeded'
            ).Count | Should -Be 2

            $firstStart = [datetimeoffset]::Parse(
                $results[0].StartedAtUtc
            )

            $firstFinish = [datetimeoffset]::Parse(
                $results[0].FinishedAtUtc
            )

            $secondStart = [datetimeoffset]::Parse(
                $results[1].StartedAtUtc
            )

            $secondFinish = [datetimeoffset]::Parse(
                $results[1].FinishedAtUtc
            )

            (
                $firstFinish -le $secondStart -or
                $secondFinish -le $firstStart
            ) | Should -BeTrue
        }

        It 'Rejects invalid throttle limit <Limit>' -ForEach @(
            @{ Limit = 0 }
            @{ Limit = 33 }
        ) {

            $params = $script:deploymentParams.Clone()

            $params.ThrottleLimit = $Limit

            { Invoke-ABDeployment @params } |
                Should -Throw

            Test-Path -LiteralPath $script:deploymentRuntime |
                Should -BeFalse
        }

        It 'Rejects simulation options in real mode' {

            $params = $script:deploymentParams.Clone()

            $params.TransportMode = 'Real'
            $params.SimulatedDelayMilliseconds = 25
            $params.WhatIf = $true

            { Invoke-ABDeployment @params } |
                Should -Throw

            Test-Path -LiteralPath $script:deploymentRuntime |
                Should -BeFalse
        }

        It 'Rejects an unknown simulated failure host' {

            $params = $script:deploymentParams.Clone()

            $params.SimulatedFailureHosts = @(
                'unknown.example.invalid'
            )

            { Invoke-ABDeployment @params } |
                Should -Throw

            Test-Path -LiteralPath $script:deploymentRuntime |
                Should -BeFalse
        }
    }
}