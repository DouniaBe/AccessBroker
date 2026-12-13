Describe 'Initialize-ABRuntime' {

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

        $expectedDirectories = @(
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
        $runtimePath = Join-Path -Path $TestDrive `
            -ChildPath "runtime-$([guid]::NewGuid())"
    }

    AfterAll {
        if ($module) {
            Remove-Module -ModuleInfo $module
        }
    }

    #region Runtime creation

    Context 'Runtime creation' {

        It 'Creates the runtime root directory' {
            Test-Path -LiteralPath $runtimePath |
                Should -BeFalse

            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            Test-Path -LiteralPath $runtimePath -PathType Container |
                Should -BeTrue
        }

        It 'Creates all six expected runtime subdirectories' {
            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $directories = @(
                Get-ChildItem -LiteralPath $runtimePath `
                    -Directory -Force
            )

            $directories.Count | Should -Be 6

            foreach ($name in $expectedDirectories) {
                $directories.Name | Should -Contain $name
            }
        }

        It 'Returns the expected runtime path object' {
            $paths = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $expectedPaths = & $module {
                param($path)

                Get-ABRuntimePaths -RuntimePath $path
            } $runtimePath

            @($paths.PSObject.Properties).Count |
                Should -Be 13

            foreach ($property in $expectedPaths.PSObject.Properties) {
                $paths.($property.Name) |
                    Should -Be $property.Value
            }
        }

        It 'Does not create unexpected runtime files' {
            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $files = @(
                Get-ChildItem -LiteralPath $runtimePath `
                    -File -Recurse -Force
            )

            $files.Count | Should -Be 0
        }

        It 'Creates Unix directories with permissions 0700' `
            -Skip:($IsWindows) {

            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $requiredMode = [System.IO.UnixFileMode]::UserRead -bor
                [System.IO.UnixFileMode]::UserWrite -bor
                [System.IO.UnixFileMode]::UserExecute

            $directories = @(
                Get-Item -LiteralPath $runtimePath

                Get-ChildItem -LiteralPath $runtimePath `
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
            $firstResult = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $secondResult = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $secondResult.RootPath |
                Should -Be $firstResult.RootPath

            @(Get-ChildItem -LiteralPath $runtimePath -Force).Count |
                Should -Be 6
        }

        It 'Preserves existing runtime files' {
            $paths = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $contentParams = @{
                LiteralPath = $paths.CAPrivateKeyPath
                Value       = 'Synthetic test data - not a real key'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $hashBefore = Get-FileHash `
                -LiteralPath $paths.CAPrivateKeyPath `
                -Algorithm SHA256

            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $hashAfter = Get-FileHash `
                -LiteralPath $paths.CAPrivateKeyPath `
                -Algorithm SHA256

            $hashAfter.Hash | Should -Be $hashBefore.Hash

            Get-Content -LiteralPath $paths.CAPrivateKeyPath |
                Should -Be $contentParams.Value
        }

        It 'Recreates a missing runtime subdirectory' {
            $paths = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            Remove-Item -LiteralPath $paths.LogsPath `
                -ErrorAction Stop

            Test-Path -LiteralPath $paths.LogsPath |
                Should -BeFalse

            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            Test-Path -LiteralPath $paths.LogsPath -PathType Container |
                Should -BeTrue
        }
    }

    #endregion

    #region File system conflicts

    Context 'File system conflicts' {

        It 'Rejects an existing file at the runtime root' {
            Set-Content -LiteralPath $runtimePath `
                -Value 'Existing root file' `
                -ErrorAction Stop

            {
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $runtimePath
            } | Should -Throw `
                -ExpectedMessage '*conflicts with an existing file*'

            Get-Content -LiteralPath $runtimePath |
                Should -Be 'Existing root file'
        }

        It 'Rejects a conflicting file without creating other directories' {
            $null = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            foreach ($name in $expectedDirectories) {
                $directory = Join-Path $runtimePath $name

                Remove-Item -LiteralPath $directory `
                    -ErrorAction Stop
            }

            $conflictFile = Join-Path $runtimePath 'registry'

            Set-Content -LiteralPath $conflictFile `
                -Value 'Existing registry file' `
                -ErrorAction Stop

            {
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $runtimePath
            } | Should -Throw `
                -ExpectedMessage '*conflicts with an existing file*'

            @(Get-ChildItem -LiteralPath $runtimePath -Force).Count |
                Should -Be 1

            Get-Content -LiteralPath $conflictFile |
                Should -Be 'Existing registry file'
        }

        It 'Rejects a symbolic link without modifying its target' `
            -Skip:($IsWindows) {

            $paths = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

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
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $runtimePath
            } | Should -Throw `
                -ExpectedMessage '*must not be a symbolic link*'

            @(Get-ChildItem -LiteralPath $targetPath -Force).Count |
                Should -Be 0

            (Get-Item -LiteralPath $paths.CAPath -Force).LinkType |
                Should -Be 'SymbolicLink'
        }

        It 'Rejects a dangling symbolic link' `
            -Skip:($IsWindows) {

            $paths = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            Remove-Item -LiteralPath $paths.CAPath `
                -ErrorAction Stop

            $missingTarget = Join-Path -Path $TestDrive `
                -ChildPath "missing-$([guid]::NewGuid())"

            $null = [System.IO.Directory]::CreateSymbolicLink(
                $paths.CAPath,
                $missingTarget
            )

            {
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $runtimePath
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
                $runtimePath
            )

            $insecureMode = [System.IO.UnixFileMode]493

            [System.IO.File]::SetUnixFileMode(
                $runtimePath,
                $insecureMode
            )

            {
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $runtimePath
            } | Should -Throw `
                -ExpectedMessage '*must have permissions 0700*'

            [System.IO.File]::GetUnixFileMode(
                $runtimePath
            ) | Should -Be $insecureMode

            @(Get-ChildItem -LiteralPath $runtimePath -Force).Count |
                Should -Be 0
        }

        It 'Rejects insecure subdirectory permissions' `
            -Skip:($IsWindows) {

            $paths = & $module {
                param($path)

                Initialize-ABRuntime -RuntimePath $path
            } $runtimePath

            $insecureMode = [System.IO.UnixFileMode]493

            [System.IO.File]::SetUnixFileMode(
                $paths.CAPath,
                $insecureMode
            )

            {
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $runtimePath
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
            $nestedPath = Join-Path $runtimePath 'nested-runtime'

            {
                & $module {
                    param($path)

                    Initialize-ABRuntime -RuntimePath $path
                } $nestedPath
            } | Should -Throw `
                -ExpectedMessage '*parent directory must already exist*'

            Test-Path -LiteralPath $runtimePath |
                Should -BeFalse
        }

        It 'Rejects an empty runtime path' {
            {
                & $module {
                    Initialize-ABRuntime -RuntimePath ''
                }
            } | Should -Throw `
                -ExpectedMessage '*must not be null, empty or whitespace*'
        }

        It 'Rejects a null runtime path' {
            {
                & $module {
                    Initialize-ABRuntime -RuntimePath $null
                }
            } | Should -Throw `
                -ExpectedMessage '*must not be null, empty or whitespace*'
        }

        It 'Rejects a whitespace-only runtime path' {
            {
                & $module {
                    Initialize-ABRuntime -RuntimePath '   '
                }
            } | Should -Throw `
                -ExpectedMessage '*must not be null, empty or whitespace*'
        }

        It 'Rejects a non-file-system provider' {
            {
                & $module {
                    Initialize-ABRuntime -RuntimePath 'Env:PATH'
                }
            } | Should -Throw `
                -ExpectedMessage '*must refer to a file system path*'
        }

        It 'Supports literal paths containing special characters' {
            $specialPath = Join-Path -Path $TestDrive `
                -ChildPath 'runtime [test] with spaces'

            $paths = & $module {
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