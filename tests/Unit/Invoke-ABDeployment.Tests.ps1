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

        It 'Continues after an unexpected simulated worker failure' {

            Mock Invoke-ABServerDeployment -ModuleName AccessBroker {

                if ($Server.Host -eq 'server-a.example.invalid') {
                    throw 'Synthetic worker failure.'
                }

                if ($Server.Host -ne 'server-b.example.invalid') {
                    throw 'Unexpected simulated target.'
                }

                $timestamp = [datetime]::UtcNow.ToString('o')

                [pscustomobject]@{
                    OperationId               = [guid]::NewGuid().ToString('N')
                    Host                      = $Server.Host
                    Port                      = $Server.Port
                    Group                     = $Server.Group
                    TransportMode             = 'Simulated'
                    Status                    = 'Succeeded'
                    Stage                     = 'Complete'
                    BackupCreated             = $true
                    ConfigurationValidated    = $true
                    ReloadSucceeded           = $true
                    CertificateLoginSucceeded = $true
                    AdminConnectionVerified   = $true
                    RollbackStatus            = 'NotRequired'
                    CleanupSucceeded          = $true
                    RecoveryConnectionClosed  = $true
                    RecoveryControlPath       = $null
                    ErrorMessage              = $null
                    StartedAtUtc              = $timestamp
                    FinishedAtUtc             = $timestamp
                    DurationMs                = 0
                }
            }

            $results = @(Invoke-ABDeployment @deploymentParams)

            $results.Count | Should -Be 2

            $results[0].RecordNumber | Should -Be 1
            $results[0].Status | Should -BeExactly 'Failed'
            $results[0].Stage | Should -BeExactly 'WorkerException'

            $results[1].RecordNumber | Should -Be 2
            $results[1].Status | Should -BeExactly 'Succeeded'
            $results[1].Stage | Should -BeExactly 'Complete'

            Should -Invoke Invoke-ABServerDeployment `
                -ModuleName AccessBroker `
                -Times 2 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABServerDeployment `
                -ModuleName AccessBroker `
                -ParameterFilter {
                    $Server.Host -eq 'server-b.example.invalid'
                } `
                -Times 1 `
                -Exactly `
                -Scope It
        }
    }
}