
Describe 'Get-ABRuntimePaths' {

    BeforeAll {
        $manifestPath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/AccessBroker.psd1'

        $importParams = @{
            Name        = $manifestPath
            Force       = $true
            PassThru    = $true
            ErrorAction = 'Stop'
        }

        $module = Import-Module @importParams

        function Invoke-TestRuntimePath {
            [CmdletBinding()]
            param (
                [Parameter()]
                [AllowNull()]
                [AllowEmptyString()]
                [string]$RuntimePath
            )

            # Preserve the distinction between an omitted path
            # and an explicitly supplied invalid path.
            $request = @{
                ErrorAction = 'Stop'
            }

            if ($PSBoundParameters.ContainsKey('RuntimePath')) {
                $request.RuntimePath = $RuntimePath
            }

            # Execute the private function without exporting it.
            & $module {
                param($Request)

                Get-ABRuntimePaths @Request
            } $request
        }

        function Get-TestStoragePath {
            [CmdletBinding()]
            param ()

            $request = @{
                RuntimePath = Join-Path -Path $TestDrive `
                    -ChildPath 'storage-structure'
                ErrorAction = 'Stop'
            }

            Invoke-TestRuntimePath @request
        }
    }

    AfterAll {
        if ($module) {
            Remove-Module -ModuleInfo $module
        }
    }

    Context 'Valid runtime paths' {

        It 'Returns the default runtime root path' {
            $paths = Invoke-TestRuntimePath

            $expectedPath = Join-Path -Path $HOME `
                -ChildPath '.accessbroker'

            $paths.RootPath | Should -Be $expectedPath
        }

        It 'Accepts a custom absolute runtime path' {
            $runtimePath = Join-Path -Path $TestDrive `
                -ChildPath 'custom-runtime'

            $request = @{
                RuntimePath = $runtimePath
                ErrorAction = 'Stop'
            }

            $paths = Invoke-TestRuntimePath @request

            $paths.RootPath | Should -Be $runtimePath
        }

        It 'Resolves a relative runtime path to an absolute path' {
            $runtimePath = './runtime-test'

            $expectedPath = [System.IO.Path]::GetFullPath(
                $runtimePath,
                (Get-Location).Path
            )

            $request = @{
                RuntimePath = $runtimePath
                ErrorAction = 'Stop'
            }

            $paths = Invoke-TestRuntimePath @request

            $paths.RootPath | Should -Be $expectedPath
        }
    }

    Context 'Runtime storage structure' {

        It 'Returns exactly the expected runtime path properties' {
            $paths = Get-TestStoragePath

            $expectedProperties = @(
                'RootPath'
                'CAPath'
                'CAPrivateKeyPath'
                'CAPublicKeyPath'
                'CertificatesPath'
                'RegistryPath'
                'RegistryFilePath'
                'RegistryLockPath'
                'LogsPath'
                'ConfigPath'
                'PolicyFilePath'
                'InventoryFilePath'
                'SSHPath'
                'KnownHostsPath'
            )

            $actualProperties = @(
                $paths.PSObject.Properties.Name
            )

            $actualProperties.Count | Should -Be 14

            foreach ($property in $expectedProperties) {
                $actualProperties | Should -Contain $property
            }
        }

        It 'Returns the correct CA directory and key paths' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.CAPath |
                Should -Be (Join-Path $runtimePath 'ca')

            $paths.CAPrivateKeyPath |
                Should -Be (Join-Path $runtimePath 'ca/ca_key')

            $paths.CAPublicKeyPath |
                Should -Be (Join-Path $runtimePath 'ca/ca_key.pub')
        }

        It 'Returns the correct certificates directory path' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.CertificatesPath |
                Should -Be (Join-Path $runtimePath 'certificates')
        }

        It 'Returns the correct registry directory and file paths' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.RegistryPath |
                Should -Be (Join-Path $runtimePath 'registry')

            $paths.RegistryFilePath |
                Should -Be (Join-Path $runtimePath 'registry/certificates.json')
        }

        It 'Returns the correct registry lock file path' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.RegistryLockPath |
                Should -Be (Join-Path $runtimePath 'registry/registry.lock')

            $paths.RegistryLockPath |
                Should -Not -Be $paths.RegistryFilePath

            Test-Path -LiteralPath $paths.RegistryLockPath |
                Should -BeFalse
        }

        It 'Returns the correct logs directory path' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.LogsPath |
                Should -Be (Join-Path $runtimePath 'logs')
        }

        It 'Returns the correct configuration directory and file paths' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.ConfigPath |
                Should -Be (Join-Path $runtimePath 'config')

            $paths.PolicyFilePath |
                Should -Be (Join-Path $runtimePath 'config/Policy.psd1')

            $paths.InventoryFilePath |
                Should -Be (Join-Path $runtimePath 'config/Inventory.csv')
        }

        It 'Returns the correct SSH directory and known hosts paths' {
            $paths = Get-TestStoragePath

            $runtimePath = Join-Path $TestDrive 'storage-structure'

            $paths.SSHPath |
                Should -Be (Join-Path $runtimePath 'ssh')

            $paths.KnownHostsPath |
                Should -Be (Join-Path $runtimePath 'ssh/known_hosts')
        }
    }

    Context 'Side effects' {

        It 'Does not create runtime directories or files' {
            $runtimePath = Join-Path -Path $TestDrive `
                -ChildPath 'nonexistent-runtime'

            Test-Path -LiteralPath $runtimePath |
                Should -BeFalse

            $request = @{
                RuntimePath = $runtimePath
                ErrorAction = 'Stop'
            }

            $null = Invoke-TestRuntimePath @request

            Test-Path -LiteralPath $runtimePath |
                Should -BeFalse
        }
    }

    Context 'Invalid runtime paths' {

        It 'Rejects an empty runtime path' {
            {
                & $module {
                    Get-ABRuntimePaths -RuntimePath ''
                }
            } | Should -Throw
        }

        It 'Rejects a null runtime path' {
            {
                & $module {
                    Get-ABRuntimePaths -RuntimePath $null
                }
            } | Should -Throw
        }

        It 'Rejects a whitespace-only runtime path' {
            {
                & $module {
                    Get-ABRuntimePaths -RuntimePath '   '
                }
            } | Should -Throw
        }
    }

    Context 'Invalid providers' {

        It 'Rejects the Environment provider' {
            {
                $request = @{
                    RuntimePath = 'Env:PATH'
                    ErrorAction = 'Stop'
                }

                Invoke-TestRuntimePath @request
            } | Should -Throw -ExpectedMessage 'RuntimePath must refer to a file system path.'
        }

        It 'Rejects the Variable provider' {
            {
                $request = @{
                    RuntimePath = 'Variable:HOME'
                    ErrorAction = 'Stop'
                }

                Invoke-TestRuntimePath @request
            } | Should -Throw -ExpectedMessage 'RuntimePath must refer to a file system path.'
        }
    }
}
