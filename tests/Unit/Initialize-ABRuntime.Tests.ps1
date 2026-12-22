Describe 'Initialize-ABRuntime' {

    BeforeAll {
        # Shared test state is reused across Pester lifecycle blocks.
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

        $testState.ExpectedDirectories = @(
            'ca'
            'certificates'
            'registry'
            'logs'
            'config'
            'ssh'
        )
    }

    BeforeEach {
        # Isolate each test from the real runtime and other tests.
        $testState.RuntimePath = Join-Path -Path $TestDrive `
            -ChildPath "runtime-$([guid]::NewGuid())"
    }

    AfterAll {
        if ($testState.Module) {
            Remove-Module -ModuleInfo $testState.Module
        }
    }

    #region Runtime creation

    Context 'Runtime creation' {

        It 'Creates the runtime root directory' {
            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse

            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            Test-Path -LiteralPath $testState.RuntimePath -PathType Container |
                Should -BeTrue
        }

        It 'Creates all six expected runtime subdirectories' {
            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $directories = @(
                Get-ChildItem -LiteralPath $testState.RuntimePath `
                    -Directory -Force
            )

            $directories.Count | Should -Be 6

            foreach ($name in $testState.ExpectedDirectories) {
                $directories.Name | Should -Contain $name
            }
        }

        It 'Returns the expected runtime path object' {
            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $expectedPaths = & $testState.Module {
                param($path)

                Get-ABRuntimePaths -RuntimePath $path
            } $testState.RuntimePath

            @($paths.PSObject.Properties).Count |
                Should -Be 14

            foreach ($property in $expectedPaths.PSObject.Properties) {
                $paths.($property.Name) |
                    Should -Be $property.Value
            }
        }

        It 'Does not create unexpected runtime files' {
            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $files = @(
                Get-ChildItem -LiteralPath $testState.RuntimePath `
                    -File -Recurse -Force
            )

            $files.Count | Should -Be 0
        }

        It 'Creates Unix directories with permissions 0700' `
            -Skip:($IsWindows) {

            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $requiredMode = [System.IO.UnixFileMode]::UserRead -bor
                [System.IO.UnixFileMode]::UserWrite -bor
                [System.IO.UnixFileMode]::UserExecute

            $directories = @(
                Get-Item -LiteralPath $testState.RuntimePath

                Get-ChildItem -LiteralPath $testState.RuntimePath `
                    -Directory -Force
            )

            $directories.Count | Should -Be 7

            foreach ($directory in $directories) {
                [System.IO.File]::GetUnixFileMode(
                    $directory.FullName
                ) | Should -Be $requiredMode
            }
        }
    }

    #endregion

    #region Existing runtime data

    Context 'Existing runtime data' {

        It 'Supports repeated initialization' {
            $firstResult = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $secondResult = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $secondResult.RootPath |
                Should -Be $firstResult.RootPath

            @(Get-ChildItem -LiteralPath $testState.RuntimePath -Force).Count |
                Should -Be 6
        }

        It 'Preserves existing runtime files' {
            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $contentParams = @{
                LiteralPath = $paths.CAPrivateKeyPath
                Value       = 'Synthetic test data - not a real key'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $hashBefore = Get-FileHash `
                -LiteralPath $paths.CAPrivateKeyPath `
                -Algorithm SHA256

            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $hashAfter = Get-FileHash `
                -LiteralPath $paths.CAPrivateKeyPath `
                -Algorithm SHA256

            $hashAfter.Hash | Should -Be $hashBefore.Hash

            Get-Content -LiteralPath $paths.CAPrivateKeyPath |
                Should -Be $contentParams.Value
        }

        It 'Recreates a missing runtime subdirectory' {
            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            Remove-Item -LiteralPath $paths.LogsPath `
                -ErrorAction Stop

            Test-Path -LiteralPath $paths.LogsPath |
                Should -BeFalse

            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            Test-Path -LiteralPath $paths.LogsPath -PathType Container |
                Should -BeTrue
        }
    }

    #endregion

    #region File system conflicts

    Context 'File system conflicts' {

        It 'Rejects an existing file at the runtime root' {
            Set-Content -LiteralPath $testState.RuntimePath `
                -Value 'Existing root file' `
                -ErrorAction Stop

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $testState.RuntimePath
            } | Should -Throw `
                -ExpectedMessage '*conflicts with an existing file*'

            Get-Content -LiteralPath $testState.RuntimePath |
                Should -Be 'Existing root file'
        }

        It 'Rejects a conflicting file without creating other directories' {
            $null = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            foreach ($name in $testState.ExpectedDirectories) {
                $directory = Join-Path $testState.RuntimePath $name

                Remove-Item -LiteralPath $directory `
                    -ErrorAction Stop
            }

            $conflictFile = Join-Path $testState.RuntimePath 'registry'

            Set-Content -LiteralPath $conflictFile `
                -Value 'Existing registry file' `
                -ErrorAction Stop

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $testState.RuntimePath
            } | Should -Throw `
                -ExpectedMessage '*conflicts with an existing file*'

            @(Get-ChildItem -LiteralPath $testState.RuntimePath -Force).Count |
                Should -Be 1

            Get-Content -LiteralPath $conflictFile |
                Should -Be 'Existing registry file'
        }

        It 'Rejects a symbolic link without modifying its target' `
            -Skip:($IsWindows) {

            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            Remove-Item -LiteralPath $paths.CAPath `
                -ErrorAction Stop

            $targetPath = Join-Path -Path $TestDrive `
                -ChildPath "target-$([guid]::NewGuid())"

            $null = [System.IO.Directory]::CreateDirectory(
                $targetPath
            )

            $linkParams = @{
                Path        = $paths.CAPath
                ItemType    = 'SymbolicLink'
                Target      = $targetPath
                ErrorAction = 'Stop'
            }

            $null = New-Item @linkParams

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $testState.RuntimePath
            } | Should -Throw `
                -ExpectedMessage '*must not be a symbolic link*'

            @(Get-ChildItem -LiteralPath $targetPath -Force).Count |
                Should -Be 0

            (Get-Item -LiteralPath $paths.CAPath -Force).LinkType |
                Should -Be 'SymbolicLink'
        }

        It 'Rejects a dangling symbolic link' `
            -Skip:($IsWindows) {

            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            Remove-Item -LiteralPath $paths.CAPath `
                -ErrorAction Stop

            $missingTarget = Join-Path -Path $TestDrive `
                -ChildPath "missing-$([guid]::NewGuid())"

            $null = [System.IO.Directory]::CreateSymbolicLink(
                $paths.CAPath,
                $missingTarget
            )

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $testState.RuntimePath
            } | Should -Throw `
                -ExpectedMessage '*must not be a symbolic link*'

            Test-Path -LiteralPath $missingTarget |
                Should -BeFalse

            $linkInfo = [System.IO.DirectoryInfo]::new(
                $paths.CAPath
            )

            $linkInfo.LinkTarget | Should -Be $missingTarget
        }
    }

    #endregion

    #region Unix permissions

    Context 'Unix permissions' {

        It 'Rejects insecure root permissions without changing them' `
            -Skip:($IsWindows) {

            $null = [System.IO.Directory]::CreateDirectory(
                $testState.RuntimePath
            )

            $insecureMode = [System.IO.UnixFileMode]493

            [System.IO.File]::SetUnixFileMode(
                $testState.RuntimePath,
                $insecureMode
            )

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $testState.RuntimePath
            } | Should -Throw `
                -ExpectedMessage '*must have permissions 0700*'

            [System.IO.File]::GetUnixFileMode(
                $testState.RuntimePath
            ) | Should -Be $insecureMode

            @(Get-ChildItem -LiteralPath $testState.RuntimePath -Force).Count |
                Should -Be 0
        }

        It 'Rejects insecure subdirectory permissions' `
            -Skip:($IsWindows) {

            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $testState.RuntimePath

            $insecureMode = [System.IO.UnixFileMode]493

            [System.IO.File]::SetUnixFileMode(
                $paths.CAPath,
                $insecureMode
            )

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $testState.RuntimePath
            } | Should -Throw `
                -ExpectedMessage '*must have permissions 0700*'

            [System.IO.File]::GetUnixFileMode(
                $paths.CAPath
            ) | Should -Be $insecureMode
        }
    }

    #endregion

    #region Input validation

    Context 'Input validation' {

        It 'Rejects a runtime path with a missing parent directory' {
            $nestedPath = Join-Path $testState.RuntimePath 'nested-runtime'

            {
                & $testState.Module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $nestedPath
            } | Should -Throw `
                -ExpectedMessage '*parent directory must already exist*'

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'Rejects an empty runtime path' {
            {
                & $testState.Module {
                    Initialize-ABRuntime -RuntimePath ''
                }
            } | Should -Throw `
                -ExpectedMessage '*must not be null, empty or whitespace*'
        }

        It 'Rejects a null runtime path' {
            {
                & $testState.Module {
                    Initialize-ABRuntime -RuntimePath $null
                }
            } | Should -Throw `
                -ExpectedMessage '*must not be null, empty or whitespace*'
        }

        It 'Rejects a whitespace-only runtime path' {
            {
                & $testState.Module {
                    Initialize-ABRuntime -RuntimePath '   '
                }
            } | Should -Throw `
                -ExpectedMessage '*must not be null, empty or whitespace*'
        }

        It 'Rejects a non-file-system provider' {
            {
                & $testState.Module {
                    Initialize-ABRuntime -RuntimePath 'Env:PATH'
                }
            } | Should -Throw `
                -ExpectedMessage '*must refer to a file system path*'
        }

        It 'Supports literal paths containing special characters' {
            $specialPath = Join-Path -Path $TestDrive `
                -ChildPath 'runtime [test] with spaces'

            $paths = & $testState.Module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $specialPath

            $paths.RootPath | Should -Be $specialPath

            Test-Path -LiteralPath $specialPath -PathType Container |
                Should -BeTrue

            @(Get-ChildItem -LiteralPath $specialPath -Force).Count |
                Should -Be 6
        }
    }

    #endregion
}