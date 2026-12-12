Describe 'AccessBroker module foundation' {

    BeforeAll {
        $manifestPath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/AccessBroker.psd1'
    }

    Context 'Module manifest' {

        It 'Should have a module manifest' {
            Test-Path -LiteralPath $manifestPath -PathType Leaf |
                Should -BeTrue
        }

        It 'Should have a valid module manifest' {
            {
                Test-ModuleManifest -Path $manifestPath -ErrorAction Stop
            } | Should -Not -Throw
        }

        It 'Should reference the correct root module' {
            $manifest = Import-PowerShellDataFile -LiteralPath $manifestPath

            $manifest.RootModule | Should -Be 'AccessBroker.psm1'
        }
    }
    Context 'Module import' {

    BeforeAll {
        $module = Import-Module -Name $manifestPath `
            -Force -PassThru -ErrorAction Stop
    }

    AfterAll {
        if ($module) {
            Remove-Module -ModuleInfo $module
        }
    }

    It 'Should import AccessBroker successfully' {
        $module.Name | Should -Be 'AccessBroker'
    }

    It 'Should have the expected module version' {
        $module.Version | Should -Be ([version]'0.1.0')
    }

    It 'Should be a script module' {
        $module.ModuleType | Should -Be 'Script'
    }
}
}