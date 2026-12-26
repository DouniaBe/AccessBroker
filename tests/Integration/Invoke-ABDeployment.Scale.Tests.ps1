Describe 'AccessBroker deployment scale integration' {

    BeforeAll {

        $projectRoot = (
            Resolve-Path (Join-Path $PSScriptRoot '../..')
        ).Path

        $manifestPath = Join-Path `
            $projectRoot `
            'src/AccessBroker/AccessBroker.psd1'

        $script:scalePolicyPath = Join-Path `
            $projectRoot `
            'config/Policy.example.psd1'

        $script:scaleModule = Import-Module `
            -Name $manifestPath `
            -Force `
            -PassThru `
            -ErrorAction Stop

        function Get-ScalePeakConcurrency {

            param(
                [object[]]$Results
            )

            $timeline = @(
                foreach ($result in $Results) {

                    [pscustomobject]@{
                        Time = [datetimeoffset]::Parse(
                            $result.StartedAtUtc
                        )
                        Delta = 1
                    }

                    [pscustomobject]@{
                        Time = [datetimeoffset]::Parse(
                            $result.FinishedAtUtc
                        )
                        Delta = -1
                    }
                }
            )

            $active = 0
            $peak = 0

            foreach ($timelineEvent in (
                $timeline | Sort-Object Time, Delta
            )) {

                $active += $timelineEvent.Delta
                $peak = [math]::Max($peak, $active)
            }

            return $peak
        }
    }

    AfterAll {

        if ($script:scaleModule) {
            Remove-Module -ModuleInfo $script:scaleModule
        }
    }

    It 'Processes <ServerCount> targets with throttle <Limit> (mixed failures: <Mixed>)' -ForEach @(

        @{ ServerCount = 50;  Limit = 1;  Mixed = $false }
        @{ ServerCount = 50;  Limit = 5;  Mixed = $false }
        @{ ServerCount = 50;  Limit = 10; Mixed = $false }
        @{ ServerCount = 50;  Limit = 20; Mixed = $false }

        @{ ServerCount = 100; Limit = 1;  Mixed = $false }
        @{ ServerCount = 100; Limit = 5;  Mixed = $false }
        @{ ServerCount = 100; Limit = 10; Mixed = $false }
        @{ ServerCount = 100; Limit = 20; Mixed = $false }

        @{ ServerCount = 50;  Limit = 5;  Mixed = $true }
        @{ ServerCount = 100; Limit = 5;  Mixed = $true }

    ) {

        $testRoot = Join-Path $TestDrive (
            'scale-' + [guid]::NewGuid().ToString('N')
        )

        $null = New-Item `
            -ItemType Directory `
            -Path $testRoot

        $inventoryPath = Join-Path `
            $testRoot 'inventory.csv'

        $runtimePath = Join-Path `
            $testRoot 'runtime'

        $failureHosts = @()

        $expectedStatuses = @{}

        $rows = @(

            foreach ($number in 1..$ServerCount) {

                $serverName = (
                    'server-{0:000}.example.invalid' -f $number
                )

                $port = 22

                $expectedStatuses[$number] = 'Succeeded'

                if ($Mixed -and $number -eq 3) {

                    $port = 0

                    $expectedStatuses[$number] = 'Failed'

                } elseif ($Mixed -and $number % 10 -eq 0) {

                    $failureHosts += $serverName

                    $expectedStatuses[$number] = 'RolledBack'
                }

                [pscustomobject]@{
                    Host      = $serverName
                    Port      = $port
                    AdminUser = 'abadmin'
                    KeyPath   = Join-Path $testRoot 'synthetic-key'
                    Group     = 'group-a'
                }
            }
        )

        $rows | Export-Csv `
            -LiteralPath $inventoryPath `
            -NoTypeInformation

        $deploymentParams = @{
            InventoryPath              = $inventoryPath
            PolicyPath                 = $script:scalePolicyPath
            RuntimePath                = $runtimePath
            TransportMode              = 'Simulated'
            ThrottleLimit              = $Limit
            SimulatedDelayMilliseconds = 25
            SimulatedFailureHosts      = $failureHosts
            Confirm                    = $false
            ErrorAction                = 'Stop'
        }

        $watch = [System.Diagnostics.Stopwatch]::StartNew()

        $results = @(Invoke-ABDeployment @deploymentParams)

        $watch.Stop()

        # Verify that no inventory records are lost.

        $results.Count | Should -Be $ServerCount

        # Verify inventory ordering and individual outcomes.

        for ($index = 0; $index -lt $ServerCount; $index++) {

            $number = $index + 1

            $result = $results[$index]

            $result.RecordNumber | Should -Be $number

            $result.Status |
                Should -BeExactly $expectedStatuses[$number]

            $result.TransportMode |
                Should -BeExactly 'Simulated'

            $result.LogSucceeded | Should -BeTrue

            switch ($expectedStatuses[$number]) {

                'Succeeded' {

                    $result.Stage |
                        Should -BeExactly 'Complete'

                    $result.CertificateLoginSucceeded |
                        Should -BeTrue

                    $result.CleanupSucceeded |
                        Should -BeTrue
                }

                'RolledBack' {

                    $result.Stage |
                        Should -BeExactly 'ApplyDeployment'

                    $result.RollbackStatus |
                        Should -BeExactly 'Succeeded'

                    $result.CleanupSucceeded |
                        Should -BeTrue

                    $result.RecoveryConnectionClosed |
                        Should -BeTrue
                }

                'Failed' {

                    $result.Stage |
                        Should -BeExactly 'InventoryValidation'
                }
            }
        }

        # Exclude invalid inventory rows from concurrency measurements.

        $workerResults = @(
            $results | Where-Object {
                $_.Stage -ne 'InventoryValidation'
            }
        )

        $peak = Get-ScalePeakConcurrency `
            -Results $workerResults

        ($peak -le $Limit) | Should -BeTrue

        if ($Limit -eq 1) {

            $peak | Should -Be 1

        } else {

            ($peak -ge 2) | Should -BeTrue
        }

        # Verify centralized logging and correlation.

        $logPath = Join-Path `
            $runtimePath 'logs/accessbroker.jsonl'

        Test-Path -LiteralPath $logPath |
            Should -BeTrue

        $events = @(
            Get-Content -LiteralPath $logPath |
                ForEach-Object { $_ | ConvertFrom-Json }
        )

        $runEvents = @(
            $events | Where-Object Component -eq 'Deployment'
        )

        $resultEvents = @(
            $runEvents | Where-Object Event -eq 'DeploymentResult'
        )

        $rollbackEvents = @(
            $runEvents | Where-Object Event -eq 'DeploymentRollback'
        )

        $runIds = @(
            $results.RunId | Sort-Object -Unique
        )

        $runIds.Count | Should -Be 1

        $runIds[0] | Should -Match '^[a-f0-9]{32}$'

        @(
            $results.OperationId | Sort-Object -Unique
        ).Count | Should -Be $ServerCount

        $resultEvents.Count | Should -Be $ServerCount

        $rollbackEvents.Count | Should -Be $failureHosts.Count

        @(
            $runEvents | Where-Object OperationId -ne $runIds[0]
        ).Count | Should -Be 0

        $runEvents[0].Event |
            Should -BeExactly 'DeploymentStarted'

        $runEvents[-1].Event |
            Should -BeExactly 'DeploymentFinished'

        foreach ($result in $results) {

            $prefix = 'RecordNumber={0}; ResultId={1}' -f (
                $result.RecordNumber,
                $result.OperationId
            )

            @(
                $resultEvents | Where-Object {
                    $_.Message -match (
                        '^' + [regex]::Escape($prefix) + ';'
                    )
                }
            ).Count | Should -Be 1
        }

        # Simulation must not issue real certificates.

        Test-Path -LiteralPath (
            Join-Path $runtimePath 'registry/certificates.json'
        ) | Should -BeFalse

        Test-Path -LiteralPath (
            Join-Path $runtimePath 'ca/ca_key'
        ) | Should -BeFalse

        # Display sanitized performance measurements.

        [pscustomobject]@{
            Servers = $ServerCount
            ThrottleLimit = $Limit
            MixedFailures = $Mixed
            Results = $results.Count

            Succeeded = @(
                $results | Where-Object Status -eq 'Succeeded'
            ).Count

            RolledBack = @(
                $results | Where-Object Status -eq 'RolledBack'
            ).Count

            Failed = @(
                $results | Where-Object Status -eq 'Failed'
            ).Count

            PeakConcurrency = $peak

            DurationSeconds = [math]::Round(
                $watch.Elapsed.TotalSeconds,
                2
            )

            Passed = $true

        } | Format-List | Out-Host
    }
}