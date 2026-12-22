BeforeAll {
    $projectRoot = Join-Path $PSScriptRoot '../..'

    $manifestPath = Join-Path $projectRoot `
        'src/AccessBroker/AccessBroker.psd1'

    $importParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @importParams

    function Invoke-TestInteractiveSession {

        # Execute the private function within the module scope.
        & $module {
            Test-ABInteractiveSession
        }
    }

    function Test-FunctionExported {

        [CmdletBinding()]
        [OutputType([bool])]
        param (
            [Parameter(Mandatory)]
            [ValidateNotNullOrEmpty()]
            [string]$FunctionName
        )

        # Inspect the module directly to avoid duplicated test state.
        return $module.ExportedFunctions.ContainsKey($FunctionName)
    }
}


Describe 'Test-ABInteractiveSession' {

    Context 'Available console input' {

        BeforeEach {
            Mock Test-ABConsoleInput `
                -ModuleName AccessBroker `
                -MockWith {
                    return $true
                }
        }

        It 'Accepts explicit interactive confirmation' {

            Mock Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -MockWith {
                    return $true
                }

            $result = Invoke-TestInteractiveSession

            $result | Should -BeTrue
        }

        It 'Rejects a declined interactive confirmation' {

            Mock Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -MockWith {
                    return $false
                }

            $result = Invoke-TestInteractiveSession

            $result | Should -BeFalse
        }

        It 'Rejects an unavailable interactive prompt' {

            Mock Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -MockWith {
                    throw [System.InvalidOperationException]::new(
                        'Interactive input is unavailable.'
                    )
                }

            $result = Invoke-TestInteractiveSession

            $result | Should -BeFalse
        }

        It 'Returns a Boolean result' {

            Mock Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -MockWith {
                    return $true
                }

            $result = Invoke-TestInteractiveSession

            $result | Should -BeOfType ([bool])
        }

        It 'Requests confirmation exactly once' {

            Mock Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -MockWith {
                    return $true
                }

            $null = Invoke-TestInteractiveSession

            Should -Invoke `
                -CommandName Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }
    }


    Context 'Redirected console input' {

        BeforeEach {
            Mock Test-ABConsoleInput `
                -ModuleName AccessBroker `
                -MockWith {
                    return $false
                }

            Mock Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Confirmation must not be requested.'
                }
        }

        It 'Rejects redirected console input' {

            $result = Invoke-TestInteractiveSession

            $result | Should -BeFalse
        }

        It 'Does not request confirmation with redirected input' {

            $null = Invoke-TestInteractiveSession

            Should -Invoke `
                -CommandName Request-ABInteractiveConfirmation `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }


    Context 'Module visibility' {

        It 'Keeps the interactive session check private' {

            $functionParams = @{
                FunctionName = 'Test-ABInteractiveSession'
            }

            Test-FunctionExported @functionParams |
                Should -BeFalse
        }

        It 'Keeps the console input check private' {

            $functionParams = @{
                FunctionName = 'Test-ABConsoleInput'
            }

            Test-FunctionExported @functionParams |
                Should -BeFalse
        }

        It 'Keeps the confirmation function private' {

            $functionParams = @{
                FunctionName = 'Request-ABInteractiveConfirmation'
            }

            Test-FunctionExported @functionParams |
                Should -BeFalse
        }
    }
}