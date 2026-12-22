Describe 'AccessBroker module foundation' {

    BeforeAll {
        # Share test data across the Pester lifecycle blocks.
        $testState = @{}

        $testState.ManifestPath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/AccessBroker.psd1'
    }

    Context 'Module manifest' {

        It 'Should have a module manifest' {

            Test-Path -LiteralPath $testState.ManifestPath -PathType Leaf |
                Should -BeTrue
        }

        It 'Should have a valid module manifest' {

            {
                Test-ModuleManifest -Path $testState.ManifestPath -ErrorAction Stop
            } | Should -Not -Throw
        }

        It 'Should reference the correct root module' {

            $manifest = Import-PowerShellDataFile -LiteralPath $testState.ManifestPath

            $manifest.RootModule | Should -Be 'AccessBroker.psm1'
        }
    }

    Context 'Module import' {

        BeforeAll {

            $testState.Module = Import-Module -Name $testState.ManifestPath `
                -Force -PassThru -ErrorAction Stop
        }

        AfterAll {

            if ($testState.Module) {

                Remove-Module -ModuleInfo $testState.Module
            }
        }

        It 'Should import AccessBroker successfully' {

            $testState.Module.Name | Should -Be 'AccessBroker'
        }

        It 'Should have the expected module version' {

            $testState.Module.Version | Should -Be ([version]'0.1.0')
        }

        It 'Should be a script module' {

            $testState.Module.ModuleType | Should -Be 'Script'
        }
    }
}