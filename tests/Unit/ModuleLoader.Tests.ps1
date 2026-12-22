Describe 'AccessBroker module loader' {

    BeforeAll {

        # Share the imported module across Pester lifecycle blocks.
        $testState = @{}

        # Use an isolated copy to avoid modifying the production module.
        $sourcePath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/AccessBroker.psm1'

        $testModulePath = Join-Path -Path $TestDrive `
            -ChildPath 'AccessBrokerLoaderTest'

        $privatePath = Join-Path -Path $testModulePath -ChildPath 'Private'
        $publicPath = Join-Path -Path $testModulePath -ChildPath 'Public'

        $directoryParams = @{
            ItemType = 'Directory'
            Path     = @($testModulePath, $privatePath, $publicPath)
            Force    = $true
        }

        New-Item @directoryParams | Out-Null

        $copyParams = @{
            LiteralPath = $sourcePath
            Destination = Join-Path -Path $testModulePath `
                -ChildPath 'AccessBrokerLoaderTest.psm1'
            ErrorAction = 'Stop'
        }

        Copy-Item @copyParams

        # Create minimal functions to verify module visibility.
        $privateFunction = @'
function Get-ABTestPrivate {
    return 'Private helper works'
}
'@

        $publicFunction = @'
function Get-ABTestPublic {
    Get-ABTestPrivate
}
'@

        $privateFile = Join-Path -Path $privatePath `
            -ChildPath 'Get-ABTestPrivate.ps1'

        $publicFile = Join-Path -Path $publicPath `
            -ChildPath 'Get-ABTestPublic.ps1'

        Set-Content -LiteralPath $privateFile -Value $privateFunction
        Set-Content -LiteralPath $publicFile -Value $publicFunction

        $importParams = @{
            Name        = $copyParams.Destination
            Force       = $true
            PassThru    = $true
            ErrorAction = 'Stop'
        }

        $testState.Module = Import-Module @importParams
    }

    AfterAll {

        if ($testState.Module) {

            Remove-Module -ModuleInfo $testState.Module
        }
    }

    Context 'Function loading and visibility' {

        It 'Should export the public function' {

            $testState.Module.ExportedFunctions.Keys |
                Should -Contain 'Get-ABTestPublic'
        }

        It 'Should not export the private function' {

            $testState.Module.ExportedFunctions.Keys |
                Should -Not -Contain 'Get-ABTestPrivate'
        }

        It 'Should allow public functions to call private helpers' {

            Get-ABTestPublic | Should -Be 'Private helper works'
        }

        It 'Should export only the expected public function' {

            $testState.Module.ExportedFunctions.Count | Should -Be 1
        }
    }

    Context 'Manifest export restrictions' {

        It 'Should respect an empty manifest export list' {

            $manifestPath = Join-Path -Path $testModulePath `
                -ChildPath 'AccessBrokerLoaderTest.psd1'

            $manifestParams = @{
                Path              = $manifestPath
                RootModule        = 'AccessBrokerLoaderTest.psm1'
                ModuleVersion     = '0.1.0'
                FunctionsToExport = @()
                CmdletsToExport   = @()
                VariablesToExport = @()
                AliasesToExport   = @()
            }

            New-ModuleManifest @manifestParams

            $restrictedModule = $null

            try {

                $importParams = @{
                    Name        = $manifestPath
                    Force       = $true
                    PassThru    = $true
                    ErrorAction = 'Stop'
                }

                $restrictedModule = Import-Module @importParams

                $restrictedModule.ExportedFunctions.Count |
                    Should -Be 0
            }

            finally {

                if ($restrictedModule) {

                    Remove-Module -ModuleInfo $restrictedModule
                }
            }
        }
    }
}