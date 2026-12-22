Describe 'Write-ABLogEvent' {

    BeforeAll {
        $testState = @{}

        $manifestPath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/AccessBroker.psd1'

        $importParams = @{
            Name        = $manifestPath
            Force       = $true
            PassThru    = $true
            ErrorAction = 'Stop'
        }

        $testState.Module = Import-Module @importParams
    }

    BeforeEach {
        # Isolate each test from the real AccessBroker runtime.
        $testState.RuntimePath = Join-Path -Path $TestDrive `
            -ChildPath "logging-$([guid]::NewGuid())"

        $testState.LogFilePath = Join-Path -Path $testState.RuntimePath `
            -ChildPath 'logs/accessbroker.jsonl'

        $testState.EventParams = @{
            OperationId = 'test-001'
            Level       = 'Information'
            Component   = 'Certificate'
            EventType   = 'CertificateIssued'
            Message     = 'Synthetic certificate issuance event.'
            RuntimePath = $testState.RuntimePath
        }
    }

    AfterAll {
        if ($testState.Module) {
            Remove-Module -ModuleInfo $testState.Module
        }
    }

    #region Event creation

    Context 'Event creation' {

        It 'Creates the log file automatically' {
            Test-Path -LiteralPath $testState.LogFilePath |
                Should -BeFalse

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            Test-Path -LiteralPath $testState.LogFilePath -PathType Leaf |
                Should -BeTrue
        }

        It 'Returns exactly the expected event properties' {
            $result = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $expectedProperties = @(
                'TimestampUtc'
                'OperationId'
                'Level'
                'Component'
                'Event'
                'Host'
                'Serial'
                'TransportMode'
                'Message'
            )

            $actualProperties = @(
                $result.PSObject.Properties.Name
            )

            $actualProperties.Count | Should -Be 9

            foreach ($property in $expectedProperties) {
                $actualProperties | Should -Contain $property
            }

            $result.OperationId |
                Should -Be $testState.EventParams.OperationId

            $result.Event |
                Should -Be $testState.EventParams.EventType

            $result.Message |
                Should -Be $testState.EventParams.Message
        }

        It 'Returns a valid UTC timestamp' {
            $before = [DateTimeOffset]::UtcNow

            $result = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $after = [DateTimeOffset]::UtcNow

            $result.TimestampUtc | Should -Match 'Z$'

            $timestamp = [DateTimeOffset]::Parse(
                $result.TimestampUtc
            )

            $timestamp.Offset |
                Should -Be ([TimeSpan]::Zero)

            ($timestamp -ge $before) |
                Should -BeTrue

            ($timestamp -le $after) |
                Should -BeTrue
        }

        It 'Persists a valid JSON object on one line' {
            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $lines = @(
                Get-Content -LiteralPath $testState.LogFilePath
            )

            $lines.Count | Should -Be 1

            $record = $lines[0] |
                ConvertFrom-Json -ErrorAction Stop

            $record.OperationId |
                Should -Be $testState.EventParams.OperationId

            $record.Level |
                Should -Be $testState.EventParams.Level

            $record.Component |
                Should -Be $testState.EventParams.Component

            $record.Event |
                Should -Be $testState.EventParams.EventType

            $record.Message |
                Should -Be $testState.EventParams.Message
        }
    }

    #endregion

    #region Append behavior

    Context 'Append behavior' {

        It 'Appends multiple events to the same log file' {
            foreach ($index in 1..3) {
                $testState.EventParams.OperationId = "test-$index"

                $null = & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            }

            $lines = @(
                Get-Content -LiteralPath $testState.LogFilePath
            )

            $lines.Count | Should -Be 3

            for ($index = 0; $index -lt 3; $index++) {
                $record = $lines[$index] |
                    ConvertFrom-Json -ErrorAction Stop

                $record.OperationId |
                    Should -Be "test-$($index + 1)"
            }
        }

        It 'Preserves existing log entries' {
            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $originalLine = Get-Content `
                -LiteralPath $testState.LogFilePath

            $testState.EventParams.OperationId = 'test-002'
            $testState.EventParams.Message = 'Second synthetic event.'

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $lines = @(
                Get-Content -LiteralPath $testState.LogFilePath
            )

            $lines.Count | Should -Be 2
            $lines[0] | Should -BeExactly $originalLine
        }
    }

    #endregion

    #region Metadata and encoding

    Context 'Metadata and encoding' {

        It 'Stores omitted optional metadata as null' {
            $result = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            ($null -eq $result.Host) |
                Should -BeTrue

            ($null -eq $result.Serial) |
                Should -BeTrue

            ($null -eq $result.TransportMode) |
                Should -BeTrue

            $record = Get-Content -LiteralPath $testState.LogFilePath |
                ConvertFrom-Json -ErrorAction Stop

            ($null -eq $record.Host) |
                Should -BeTrue

            ($null -eq $record.Serial) |
                Should -BeTrue

            ($null -eq $record.TransportMode) |
                Should -BeTrue
        }

        It 'Stores supplied optional metadata correctly' {
            $testState.EventParams.TargetHost = 'server-test.example'
            $testState.EventParams.Serial = 1001
            $testState.EventParams.TransportMode = 'Simulated'

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $record = Get-Content -LiteralPath $testState.LogFilePath |
                ConvertFrom-Json -ErrorAction Stop

            $record.Host |
                Should -Be 'server-test.example'

            $record.Serial |
                Should -Be 1001

            $record.TransportMode |
                Should -Be 'Simulated'
        }

        It 'Preserves an explicitly supplied serial number of zero' {
            $testState.EventParams.Serial = 0

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $record = Get-Content -LiteralPath $testState.LogFilePath |
                ConvertFrom-Json -ErrorAction Stop

            ($null -ne $record.Serial) |
                Should -BeTrue

            $record.Serial | Should -Be 0
        }

        It 'Supports all three severity levels' {
            $levels = @(
                'Information'
                'Warning'
                'Error'
            )

            foreach ($level in $levels) {
                $testState.EventParams.Level = $level

                $result = & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams

                $result.Level | Should -Be $level
            }

            $records = @(
                Get-Content -LiteralPath $testState.LogFilePath |
                    ForEach-Object {
                        $_ | ConvertFrom-Json -ErrorAction Stop
                    }
            )

            $records.Count | Should -Be 3

            foreach ($level in $levels) {
                $records.Level | Should -Contain $level
            }
        }

        It 'Preserves Unicode messages using UTF-8' {
            # Keep the source ASCII while testing Unicode at runtime.
            $testState.EventParams.Message = "Test: caf`u{00E9}, Belgi`u{00EB}, s`u{00E9}curit`u{00E9}."

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $record = Get-Content -LiteralPath $testState.LogFilePath `
                -Encoding utf8 |
                ConvertFrom-Json -ErrorAction Stop

            $record.Message |
                Should -BeExactly $testState.EventParams.Message
        }

        It 'Escapes newlines without creating extra JSON lines' {
            $testState.EventParams.Message = "First line`nSecond line"

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $lines = @(
                Get-Content -LiteralPath $testState.LogFilePath
            )

            $lines.Count | Should -Be 1

            $record = $lines[0] |
                ConvertFrom-Json -ErrorAction Stop

            $record.Message |
                Should -BeExactly $testState.EventParams.Message
        }
    }

    #endregion

    #region Log file permissions

    Context 'Log file permissions' {

        It 'Creates Unix log files with permissions 0600' `
            -Skip:($IsWindows) {

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            $requiredMode = [System.IO.UnixFileMode]::UserRead -bor
                [System.IO.UnixFileMode]::UserWrite

            [System.IO.File]::GetUnixFileMode(
                $testState.LogFilePath
            ) | Should -Be $requiredMode
        }
    }

    #endregion

    #region Input validation

    Context 'Input validation' {

        It 'Rejects an invalid severity level' {
            $testState.EventParams.Level = 'InvalidLevel'

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects an invalid component' {
            $testState.EventParams.Component = 'InvalidComponent'

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects an invalid operation identifier' {
            $testState.EventParams.OperationId = 'invalid operation!'

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects an invalid event type' {
            $testState.EventParams.EventType = 'Invalid Event!'

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects empty and whitespace-only messages' {
            foreach ($invalidMessage in @('', '   ')) {
                $testState.EventParams.Message = $invalidMessage

                {
                    & $testState.Module {
                        param($parameters)

                        Write-ABLogEvent @parameters
                    } $testState.EventParams
                } | Should -Throw

                Test-Path -LiteralPath $testState.RuntimePath |
                    Should -BeFalse
            }
        }

        It 'Rejects messages longer than 1024 characters' {
            $testState.EventParams.Message = 'x' * 1025

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects an invalid transport mode' {
            $testState.EventParams.TransportMode = 'InvalidMode'

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects common private key markers' {
            $testState.EventParams.Message = (
                '-----BEGIN OPENSSH PRIVATE KEY-----'
            )

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw `
                -ExpectedMessage '*prohibited private key material*'

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }
    }

    #endregion

    #region File system safety

    Context 'File system safety' {

        BeforeEach {
            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath
        }

        It 'Rejects a symbolic log file without modifying its target' `
            -Skip:($IsWindows) {

            $targetPath = Join-Path -Path $testState.RuntimePath `
                -ChildPath 'protected-test.txt'

            Set-Content -LiteralPath $targetPath `
                -Value 'Existing synthetic data' `
                -ErrorAction Stop

            $hashBefore = Get-FileHash `
                -LiteralPath $targetPath `
                -Algorithm SHA256

            $null = [System.IO.File]::CreateSymbolicLink(
                $testState.LogFilePath,
                $targetPath
            )

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw `
                -ExpectedMessage '*must not be a symbolic link*'

            $hashAfter = Get-FileHash `
                -LiteralPath $targetPath `
                -Algorithm SHA256

            $hashAfter.Hash |
                Should -Be $hashBefore.Hash
        }

        It 'Rejects a dangling symbolic log file' `
            -Skip:($IsWindows) {

            $missingTarget = Join-Path -Path $testState.RuntimePath `
                -ChildPath 'missing-target.txt'

            $null = [System.IO.File]::CreateSymbolicLink(
                $testState.LogFilePath,
                $missingTarget
            )

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw `
                -ExpectedMessage '*must not be a symbolic link*'

            Test-Path -LiteralPath $missingTarget |
                Should -BeFalse

            $linkInfo = [System.IO.FileInfo]::new(
                $testState.LogFilePath
            )

            $linkInfo.LinkTarget |
                Should -Be $missingTarget
        }

        It 'Rejects a directory at the log file path' {
            $null = [System.IO.Directory]::CreateDirectory(
                $testState.LogFilePath
            )

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw `
                -ExpectedMessage '*conflicts with a directory*'

            Test-Path -LiteralPath $testState.LogFilePath `
                -PathType Container |
                Should -BeTrue
        }

        It 'Rejects insecure log permissions without modifying the file' `
            -Skip:($IsWindows) {

            $null = & $testState.Module {
                param($parameters)

                Write-ABLogEvent @parameters
            } $testState.EventParams

            # Decimal 420 represents octal permissions 0644.
            $insecureMode = [System.IO.UnixFileMode]420

            [System.IO.File]::SetUnixFileMode(
                $testState.LogFilePath,
                $insecureMode
            )

            $hashBefore = Get-FileHash `
                -LiteralPath $testState.LogFilePath `
                -Algorithm SHA256

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw `
                -ExpectedMessage '*must have permissions 0600*'

            $hashAfter = Get-FileHash `
                -LiteralPath $testState.LogFilePath `
                -Algorithm SHA256

            $hashAfter.Hash |
                Should -Be $hashBefore.Hash

            [System.IO.File]::GetUnixFileMode(
                $testState.LogFilePath
            ) | Should -Be $insecureMode
        }
    }

    #endregion

    #region Error propagation

    Context 'Error propagation' {

        It 'Surfaces runtime initialization failures' {
            $missingParent = Join-Path -Path $testState.RuntimePath `
                -ChildPath 'missing-parent'

            $testState.EventParams.RuntimePath = Join-Path `
                -Path $missingParent `
                -ChildPath 'runtime'

            {
                & $testState.Module {
                    param($parameters)

                    Write-ABLogEvent @parameters
                } $testState.EventParams
            } | Should -Throw `
                -ExpectedMessage '*parent directory must already exist*'

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }
    }

    #endregion
}