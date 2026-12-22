Describe 'Invoke-ABNativeProcess' {

    BeforeAll {

        #region Load function

        $sourcePath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/Private/Invoke-ABNativeProcess.ps1'

        . $sourcePath

        #endregion

        #region Test helper

        function Invoke-ABProcessTestScript {

            [CmdletBinding()]
            param (

                [Parameter(Mandatory)]
                [AllowEmptyString()]
                [string]$ScriptContent,

                [Parameter()]
                [AllowEmptyCollection()]
                [AllowEmptyString()]
                [string[]]$ScriptArguments = @(),

                [Parameter()]
                [ValidateRange(1, 600)]
                [int]$TimeoutSeconds = 15
            )

            # Execute local PowerShell scripts in an isolated
            # test environment without requiring remote servers.

            $scriptName = 'process fixture {0}.ps1' -f (
                [guid]::NewGuid()
            )

            $scriptPath = Join-Path -Path $TestDrive `
                -ChildPath $scriptName

            Set-Content -LiteralPath $scriptPath `
                -Value $ScriptContent `
                -Encoding utf8 `
                -ErrorAction Stop

            $nativeArguments = @(
                '-NoLogo'
                '-NoProfile'
                '-NonInteractive'
                '-File'
                $scriptPath
            ) + $ScriptArguments

            $processParams = @{
                FilePath       = [System.Environment]::ProcessPath
                ArgumentList   = $nativeArguments
                TimeoutSeconds = $TimeoutSeconds
            }

            Invoke-ABNativeProcess @processParams
        }

        #endregion
    }

    Context 'Successful native execution' {

        It 'Should execute a native process successfully' {

            $scriptContent = @'
[Console]::Out.Write('Process completed')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
            $result.TimedOut | Should -BeFalse

            $result.StandardOutput |
                Should -BeExactly 'Process completed'
        }

        It 'Should return a single structured process result' {

            $scriptContent = @'
[Console]::Out.Write('First output')
[Console]::Out.Write('Second output')
exit 0
'@

            $results = @(
                Invoke-ABProcessTestScript `
                    -ScriptContent $scriptContent
            )

            $results.Count | Should -Be 1

            $results[0] |
                Should -BeOfType ([pscustomobject])
        }

        It 'Should return all expected result properties' {

            $scriptContent = 'exit 0'

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $expectedProperties = @(
                'Success'
                'ExitCode'
                'StandardOutput'
                'StandardError'
                'TimedOut'
                'DurationMs'
            )

            $actualProperties = @(
                $result.PSObject.Properties.Name
            )

            $actualProperties.Count |
                Should -Be $expectedProperties.Count

            foreach ($propertyName in $expectedProperties) {

                $actualProperties |
                    Should -Contain $propertyName
            }
        }

        It 'Should return the expected property types' {

            $scriptContent = 'exit 0'

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.Success |
                Should -BeOfType ([bool])

            $result.ExitCode |
                Should -BeOfType ([int])

            $result.StandardOutput |
                Should -BeOfType ([string])

            $result.StandardError |
                Should -BeOfType ([string])

            $result.TimedOut |
                Should -BeOfType ([bool])

            $result.DurationMs |
                Should -BeOfType ([long])
        }

        It 'Should report a non-negative execution duration' {

            $scriptContent = @'
Start-Sleep -Milliseconds 200
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.Success | Should -BeTrue

            $result.DurationMs |
                Should -BeGreaterOrEqual 0
        }

        It 'Should support a process without output' {

            $result = Invoke-ABProcessTestScript `
                -ScriptContent 'exit 0'

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0
            $result.StandardOutput | Should -BeExactly ''
            $result.StandardError | Should -BeExactly ''
        }
    }

    Context 'Standard output and standard error' {

        It 'Should capture standard output' {

            $scriptContent = @'
[Console]::Out.Write('Standard output message')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.StandardOutput |
                Should -BeExactly 'Standard output message'

            $result.StandardError |
                Should -BeExactly ''
        }

        It 'Should capture standard error' {

            $scriptContent = @'
[Console]::Error.Write('Standard error message')
exit 1
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.StandardError |
                Should -BeExactly 'Standard error message'

            $result.StandardOutput |
                Should -BeExactly ''
        }

        It 'Should capture output streams independently' {

            $scriptContent = @'
[Console]::Out.Write('Output message')
[Console]::Error.Write('Error message')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.StandardOutput |
                Should -BeExactly 'Output message'

            $result.StandardError |
                Should -BeExactly 'Error message'
        }

        It 'Should allow standard error with a successful exit code' {

            $scriptContent = @'
[Console]::Error.Write('Diagnostic information')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.Success | Should -BeTrue
            $result.ExitCode | Should -Be 0

            $result.StandardError |
                Should -BeExactly 'Diagnostic information'
        }

        It 'Should preserve multiline standard output' {

            $scriptContent = @'
[Console]::Out.WriteLine('Line one')
[Console]::Out.WriteLine('Line two')
[Console]::Out.WriteLine('Line three')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $lines = @(
                $result.StandardOutput.TrimEnd() -split '\r?\n'
            )

            $lines.Count | Should -Be 3

            $lines[0] | Should -BeExactly 'Line one'
            $lines[1] | Should -BeExactly 'Line two'
            $lines[2] | Should -BeExactly 'Line three'
        }

        It 'Should capture UTF8 text correctly' {

            $scriptContent = @'
$text = 'caf' + [char]0x00E9
[Console]::Out.Write($text)
exit 0
'@

            $expected = 'caf' + [char]0x00E9

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly $expected
        }

        It 'Should capture large output from both streams without blocking' {

            $scriptContent = @'
[Console]::Out.Write(('A' * 262144))
[Console]::Error.Write(('B' * 262144))
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -TimeoutSeconds 20

            $result.Success | Should -BeTrue
            $result.TimedOut | Should -BeFalse

            $result.StandardOutput.Length |
                Should -Be 262144

            $result.StandardError.Length |
                Should -Be 262144

            $result.StandardOutput -cmatch '\AA+\z' |
                Should -BeTrue

            $result.StandardError -cmatch '\AB+\z' |
                Should -BeTrue
        }
    }

    Context 'Native exit code handling' {

        It 'Should return the native exit code <ExpectedExitCode>' -TestCases @(
            @{
                ExpectedExitCode = 0
                ExpectedSuccess  = $true
            }
            @{
                ExpectedExitCode = 1
                ExpectedSuccess  = $false
            }
            @{
                ExpectedExitCode = 2
                ExpectedSuccess  = $false
            }
            @{
                ExpectedExitCode = 7
                ExpectedSuccess  = $false
            }
            @{
                ExpectedExitCode = 42
                ExpectedSuccess  = $false
            }
            @{
                ExpectedExitCode = 255
                ExpectedSuccess  = $false
            }
        ) {

            $scriptContent = "exit $ExpectedExitCode"

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.ExitCode |
                Should -Be $ExpectedExitCode

            $result.Success |
                Should -Be $ExpectedSuccess

            $result.TimedOut |
                Should -BeFalse
        }

        It 'Should return a structured result when a process fails' {

            $scriptContent = @'
[Console]::Error.Write('Simulated process failure')
exit 7
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result |
                Should -BeOfType ([pscustomobject])

            $result.Success | Should -BeFalse
            $result.ExitCode | Should -Be 7
            $result.TimedOut | Should -BeFalse

            $result.StandardError |
                Should -BeExactly 'Simulated process failure'
        }

        It 'Should not throw solely because a native exit code is non-zero' {

            {
                Invoke-ABProcessTestScript `
                    -ScriptContent 'exit 5'

            } | Should -Not -Throw
        }
    }

    Context 'Command-line argument handling' {

        It 'Should pass a single argument unchanged' {

            $scriptContent = @'
[Console]::Out.Write($args[0])
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments @('inventory')

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly 'inventory'
        }

        It 'Should preserve spaces inside an individual argument' {

            $scriptContent = @'
[Console]::Out.Write($args[0])
exit 0
'@

            $expectedArgument = 'argument containing spaces'

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments @($expectedArgument)

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly $expectedArgument
        }

        It 'Should preserve the order of multiple arguments' {

            $scriptContent = @'
$json = ConvertTo-Json -InputObject @($args) -Compress
[Console]::Out.Write($json)
exit 0
'@

            $expectedArguments = @(
                'first'
                'second argument'
                'third'
            )

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments $expectedArguments

            $result.Success | Should -BeTrue

            $actualArguments = @(
                ConvertFrom-Json -InputObject $result.StandardOutput
            )

            $actualArguments.Count |
                Should -Be $expectedArguments.Count

            for (
                $index = 0
                $index -lt $expectedArguments.Count
                $index++
            ) {

                $actualArguments[$index] |
                    Should -BeExactly $expectedArguments[$index]
            }
        }

        It 'Should preserve quotation marks inside an argument' {

            $scriptContent = @'
[Console]::Out.Write($args[0])
exit 0
'@

            $expectedArgument = 'value containing "quotation marks"'

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments @($expectedArgument)

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly $expectedArgument
        }

        It 'Should preserve an empty argument' {

            $scriptContent = @'
[Console]::Out.Write($args.Count)
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments @('')

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly '1'
        }

        It 'Should preserve special characters as literal arguments' {

            $scriptContent = @'
[Console]::Out.Write($args[0])
exit 0
'@

            $expectedArgument = 'literal;value|test&$(example)'

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments @($expectedArgument)

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly $expectedArgument
        }

        It 'Should reject an argument containing a null character' {

            $invalidArgument = 'invalid' + [char]0 + 'argument'

            $processParams = @{
                FilePath       = [System.Environment]::ProcessPath
                ArgumentList   = @($invalidArgument)
                TimeoutSeconds = 10
            }

            {
                Invoke-ABNativeProcess @processParams

            } | Should -Throw `
                -ExpectedMessage '*argument list contains an invalid argument*'
        }
    }

    Context 'Executable path validation' {

        It 'Should reject a relative executable path' {

            $processParams = @{
                FilePath       = 'pwsh'
                ArgumentList   = @('-NoLogo')
                TimeoutSeconds = 10
            }

            {
                Invoke-ABNativeProcess @processParams

            } | Should -Throw `
                -ExpectedMessage '*absolute executable path*'
        }

        It 'Should reject a missing executable file' {

            $missingPath = Join-Path -Path $TestDrive `
                -ChildPath 'missing-executable'

            $processParams = @{
                FilePath       = $missingPath
                ArgumentList   = @()
                TimeoutSeconds = 10
            }

            {
                Invoke-ABNativeProcess @processParams

            } | Should -Throw `
                -ExpectedMessage '*executable file does not exist*'
        }

        It 'Should reject a directory used as the executable path' {

            $processParams = @{
                FilePath       = $TestDrive
                ArgumentList   = @()
                TimeoutSeconds = 10
            }

            {
                Invoke-ABNativeProcess @processParams
            } | Should -Throw
        }

        It 'Should reject an empty executable path' {

            {
                Invoke-ABNativeProcess -FilePath ''
            } | Should -Throw
        }

        It 'Should return a terminating error when process startup fails' {

            $invalidExecutablePath = Join-Path -Path $TestDrive `
                -ChildPath 'invalid-executable.txt'

            Set-Content -LiteralPath $invalidExecutablePath `
                -Value 'This is not an executable program.' `
                -Encoding utf8 `
                -ErrorAction Stop

            $processParams = @{
                FilePath       = $invalidExecutablePath
                ArgumentList   = @()
                TimeoutSeconds = 10
            }

            {
                Invoke-ABNativeProcess @processParams
            } | Should -Throw
        }
    }

    Context 'Timeout handling' {

        It 'Should complete normally before the execution timeout' {

            $scriptContent = @'
Start-Sleep -Milliseconds 100
[Console]::Out.Write('Completed')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -TimeoutSeconds 10

            $result.Success | Should -BeTrue
            $result.TimedOut | Should -BeFalse
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -BeExactly 'Completed'
        }

        It 'Should return a timeout result for a long-running process' {

            $scriptContent = @'
Start-Sleep -Seconds 20
exit 0
'@

            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

            try {

                $result = Invoke-ABProcessTestScript `
                    -ScriptContent $scriptContent `
                    -TimeoutSeconds 2
            }
            finally {

                $stopwatch.Stop()
            }

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue

            ($null -eq $result.ExitCode) |
                Should -BeTrue

            $stopwatch.ElapsedMilliseconds |
                Should -BeLessThan 12000
        }

        It 'Should terminate the local process after a timeout' {

            $markerPath = Join-Path -Path $TestDrive `
                -ChildPath 'process-id.txt'

            $scriptContent = @'
Set-Content -LiteralPath $args[0] -Value $PID -Encoding utf8
Start-Sleep -Seconds 20
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -ScriptArguments @($markerPath) `
                -TimeoutSeconds 4

            $result.Success | Should -BeFalse
            $result.TimedOut | Should -BeTrue

            Test-Path -LiteralPath $markerPath `
                -PathType Leaf |
                Should -BeTrue

            $processId = [int](
                Get-Content -LiteralPath $markerPath -Raw
            )

            $remainingProcesses = @(
                Get-Process -Id $processId `
                    -ErrorAction SilentlyContinue
            )

            $remainingProcesses.Count |
                Should -Be 0
        }

        It 'Should preserve the result structure after a timeout' {

            $scriptContent = @'
Start-Sleep -Seconds 15
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -TimeoutSeconds 2

            $result |
                Should -BeOfType ([pscustomobject])

            $result.PSObject.Properties.Name |
                Should -Contain 'Success'

            $result.PSObject.Properties.Name |
                Should -Contain 'ExitCode'

            $result.PSObject.Properties.Name |
                Should -Contain 'StandardOutput'

            $result.PSObject.Properties.Name |
                Should -Contain 'StandardError'

            $result.PSObject.Properties.Name |
                Should -Contain 'TimedOut'

            $result.PSObject.Properties.Name |
                Should -Contain 'DurationMs'

            $result.TimedOut | Should -BeTrue
        }

        It 'Should reject an invalid timeout: <TimeoutSeconds>' -TestCases @(
            @{
                TimeoutSeconds = 0
            }
            @{
                TimeoutSeconds = -1
            }
            @{
                TimeoutSeconds = 601
            }
        ) {

            $processParams = @{
                FilePath       = [System.Environment]::ProcessPath
                ArgumentList   = @('-NoLogo')
                TimeoutSeconds = $TimeoutSeconds
            }

            {
                Invoke-ABNativeProcess @processParams
            } | Should -Throw
        }
    }

    Context 'Non-interactive execution' {

        It 'Should close standard input before waiting for completion' {

            $scriptContent = @'
$inputText = [Console]::In.ReadToEnd()

if ($inputText.Length -eq 0) {
    [Console]::Out.Write('EOF')
    exit 0
}

exit 1
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent `
                -TimeoutSeconds 10

            $result.Success | Should -BeTrue
            $result.TimedOut | Should -BeFalse
            $result.ExitCode | Should -Be 0

            $result.StandardOutput |
                Should -BeExactly 'EOF'
        }

        It 'Should support script paths containing spaces' {

            # The test helper deliberately creates script
            # file names that contain spaces.

            $scriptContent = @'
[Console]::Out.Write('Script path accepted')
exit 0
'@

            $result = Invoke-ABProcessTestScript `
                -ScriptContent $scriptContent

            $result.Success | Should -BeTrue

            $result.StandardOutput |
                Should -BeExactly 'Script path accepted'
        }
    }

    Context 'Execution isolation' {

        It 'Should keep results from consecutive processes independent' {

            $firstResult = Invoke-ABProcessTestScript `
                -ScriptContent "[Console]::Out.Write('First'); exit 0"

            $secondResult = Invoke-ABProcessTestScript `
                -ScriptContent "[Console]::Out.Write('Second'); exit 7"

            $firstResult.Success | Should -BeTrue
            $firstResult.ExitCode | Should -Be 0

            $firstResult.StandardOutput |
                Should -BeExactly 'First'

            $secondResult.Success | Should -BeFalse
            $secondResult.ExitCode | Should -Be 7

            $secondResult.StandardOutput |
                Should -BeExactly 'Second'
        }

        It 'Should execute a new process after a previous process failure' {

            $failedResult = Invoke-ABProcessTestScript `
                -ScriptContent 'exit 3'

            $successfulResult = Invoke-ABProcessTestScript `
                -ScriptContent 'exit 0'

            $failedResult.Success | Should -BeFalse
            $failedResult.ExitCode | Should -Be 3

            $successfulResult.Success | Should -BeTrue
            $successfulResult.ExitCode | Should -Be 0
        }

        It 'Should execute a new process after a previous timeout' {

            $timeoutResult = Invoke-ABProcessTestScript `
                -ScriptContent 'Start-Sleep -Seconds 15' `
                -TimeoutSeconds 2

            $successfulResult = Invoke-ABProcessTestScript `
                -ScriptContent 'exit 0'

            $timeoutResult.TimedOut | Should -BeTrue
            $timeoutResult.Success | Should -BeFalse

            $successfulResult.Success | Should -BeTrue
            $successfulResult.TimedOut | Should -BeFalse
            $successfulResult.ExitCode | Should -Be 0
        }
    }
}