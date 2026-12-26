Describe 'AccessBroker concurrent logging integration' {

    BeforeAll {

        $projectRoot = (
            Resolve-Path (Join-Path $PSScriptRoot '../..')
        ).Path

        $script:loggingManifest = Join-Path `
            $projectRoot `
            'src/AccessBroker/AccessBroker.psd1'

        $script:loggingModule = Import-Module `
            -Name $script:loggingManifest `
            -Force `
            -PassThru `
            -ErrorAction Stop
    }

    AfterAll {

        if ($script:loggingModule) {
            Remove-Module -ModuleInfo $script:loggingModule
        }
    }

    It 'Preserves all events from two independent concurrent writers' {

        $root = Join-Path $TestDrive (
            'concurrent-logging-' + [guid]::NewGuid().ToString('N')
        )

        $null = [System.IO.Directory]::CreateDirectory($root)

        $runtime = Join-Path $root 'runtime'
        $startSignal = Join-Path $root 'start.signal'

        $manifestPath = $script:loggingManifest

        $writerCount = 2
        $eventsPerWriter = 25
        $expectedCount = $writerCount * $eventsPerWriter

        $paths = & $script:loggingModule {

            param($Path)

            Initialize-ABRuntime -RuntimePath $Path

        } $runtime

        $logPath = Join-Path `
            $paths.LogsPath `
            'accessbroker.jsonl'

        # Both writers must encounter an initially missing log file.

        Test-Path -LiteralPath $logPath |
            Should -BeFalse

        $jobs = @()
        $readyPaths = @()

        try {

            for ($writer = 1; $writer -le $writerCount; $writer++) {

                $readyPath = Join-Path $root (
                    'writer-{0}.ready' -f $writer
                )

                $readyPaths += $readyPath

                $job = Start-Job -ScriptBlock {

                    $ErrorActionPreference = 'Stop'

                    $jobManifest = $using:manifestPath
                    $jobRuntime = $using:runtime
                    $writerId = $using:writer
                    $eventCount = $using:eventsPerWriter
                    $jobReadyPath = $using:readyPath
                    $jobStartSignal = $using:startSignal

                    $workerModule = Import-Module `
                        -Name $jobManifest `
                        -PassThru `
                        -ErrorAction Stop

                    # Signal that this independent process is ready.

                    [System.IO.File]::WriteAllText(
                        $jobReadyPath,
                        'ready'
                    )

                    $deadline = [datetime]::UtcNow.AddSeconds(45)

                    while (
                        -not [System.IO.File]::Exists($jobStartSignal)
                    ) {

                        if ([datetime]::UtcNow -gt $deadline) {
                            throw 'Writer start signal timed out.'
                        }

                        Start-Sleep -Milliseconds 10
                    }

                    & $workerModule {

                        param(
                            $Runtime,
                            $WriterId,
                            $EventCount
                        )

                        for (
                            $number = 1
                            $number -le $EventCount
                            $number++
                        ) {

                            $operationId = 'writer-{0}-{1}' -f (
                                $WriterId,
                                $number
                            )

                            $logParams = @{
                                OperationId   = $operationId
                                Level         = 'Information'
                                Component     = 'Deployment'
                                EventType     = 'ConcurrentLogTest'
                                Message       = 'Synthetic concurrent logging event.'
                                TransportMode = 'Simulated'
                                RuntimePath   = $Runtime
                                ErrorAction   = 'Stop'
                            }

                            $null = Write-ABLogEvent @logParams
                        }

                    } $jobRuntime $writerId $eventCount

                    [pscustomobject]@{
                        WriterId  = $writerId
                        ProcessId = $PID
                        Written   = $eventCount
                    }
                }

                $jobs += $job
            }

            # Wait until both processes are ready.

            $deadline = [datetime]::UtcNow.AddSeconds(30)

            while (
                @(
                    $readyPaths | Where-Object {
                        -not [System.IO.File]::Exists($_)
                    }
                ).Count -gt 0
            ) {

                if (
                    @(
                        $jobs | Where-Object {
                            $_.State -in @('Failed', 'Stopped')
                        }
                    ).Count -gt 0
                ) {

                    throw 'A logging writer failed before starting.'
                }

                if ([datetime]::UtcNow -gt $deadline) {
                    throw 'Logging writers did not become ready in time.'
                }

                Start-Sleep -Milliseconds 20
            }

            # Release both writers using the same start signal.

            [System.IO.File]::WriteAllText(
                $startSignal,
                'start'
            )

            $null = Wait-Job -Job $jobs -Timeout 60

            @(
                $jobs | Where-Object State -ne 'Completed'
            ).Count | Should -Be 0

            $writerResults = @(
                Receive-Job -Job $jobs -ErrorAction Stop
            )

            $writerResults.Count | Should -Be $writerCount

            @(
                $writerResults.ProcessId | Sort-Object -Unique
            ).Count | Should -Be $writerCount

            foreach ($writerResult in $writerResults) {
                $writerResult.Written | Should -Be $eventsPerWriter
            }

            # Verify that every event was persisted exactly once.

            Test-Path -LiteralPath $logPath |
                Should -BeTrue

            $lines = @(
                Get-Content -LiteralPath $logPath
            )

            $lines.Count | Should -Be $expectedCount

            $logEvents = @(
                $lines | ForEach-Object {
                    $_ | ConvertFrom-Json -ErrorAction Stop
                }
            )

            $logEvents.Count | Should -Be $expectedCount

            @(
                $logEvents.OperationId | Sort-Object -Unique
            ).Count | Should -Be $expectedCount

            @(
                $logEvents |
                    Where-Object Event -eq 'ConcurrentLogTest'
            ).Count | Should -Be $expectedCount

            for ($writer = 1; $writer -le $writerCount; $writer++) {

                for (
                    $number = 1
                    $number -le $eventsPerWriter
                    $number++
                ) {

                    $expectedId = 'writer-{0}-{1}' -f (
                        $writer,
                        $number
                    )

                    $logEvents.OperationId |
                        Should -Contain $expectedId
                }
            }

            if ($IsLinux -or $IsMacOS) {

                [int][System.IO.File]::GetUnixFileMode(
                    $logPath
                ) | Should -Be 384
            }

        }
        finally {

            # Clean up only the jobs created by this test.

            foreach ($job in $jobs) {

                if ($job.State -in @('Running', 'NotStarted')) {

                    Stop-Job `
                        -Job $job `
                        -ErrorAction SilentlyContinue
                }

                Remove-Job `
                    -Job $job `
                    -Force `
                    -ErrorAction SilentlyContinue
            }
        }
    }
}