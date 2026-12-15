BeforeAll {
    $projectRoot = Join-Path -Path $PSScriptRoot -ChildPath '../..'

    $manifestPath = Join-Path -Path $projectRoot `
        -ChildPath 'src/AccessBroker/AccessBroker.psd1'

    $moduleParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @moduleParams

    $examplePath = Join-Path -Path $projectRoot `
        -ChildPath 'config/Policy.example.psd1'

    $exampleContent = Get-Content -LiteralPath $examplePath -Raw

    function Invoke-PolicyImport {
        param (
            [Parameter(Mandatory)]
            [string]$Path
        )

        # Execute the private function within the module scope
        # without exposing it through the public module interface.
        & $module {
            param ($FilePath)

            Import-ABPolicy -PolicyPath $FilePath
        } $Path
    }

    function New-TestPolicyFile {
        param (
            [Parameter(Mandatory)]
            [AllowEmptyString()]
            [string]$Content
        )

        # Use unique temporary files to isolate test scenarios
        # and protect the original example policy.
        $fileName = '{0}.psd1' -f [guid]::NewGuid()
        $filePath = Join-Path -Path $TestDrive -ChildPath $fileName

        $contentParams = @{
            LiteralPath = $filePath
            Value       = $Content
            Encoding    = 'utf8'
            ErrorAction = 'Stop'
        }

        Set-Content @contentParams

        return $filePath
    }
}

Describe 'Import-ABPolicy' {
    Context 'Valid policies' {
        It 'imports the example policy successfully' {
            $result = Invoke-PolicyImport -Path $examplePath

            $result | Should -BeOfType [hashtable]
            $result.SchemaVersion | Should -Be 1
        }

        It 'preserves authorized users' {
            $result = Invoke-PolicyImport -Path $examplePath

            $result.Users.Count | Should -Be 2
            $result.Users.ContainsKey('alice') | Should -BeTrue
            $result.Users.ContainsKey('bob') | Should -BeTrue
        }

        It 'preserves permission limits' {
            $result = Invoke-PolicyImport -Path $examplePath

            $result.Users.alice.Permissions[0].MaxValidityMinutes |
                Should -Be 60

            $result.Users.bob.Permissions[0].MaxValidityMinutes |
                Should -Be 120
        }

        It 'preserves server group mappings' {
            $result = Invoke-PolicyImport -Path $examplePath

            $result.ServerGroups['group-a'].Accounts.accessuser |
                Should -Contain 'team-a'

            $result.ServerGroups['group-b'].Accounts.accessuser |
                Should -Contain 'team-b'
        }

        It 'allows multiple accounts in the same server group' {
            $content = $exampleContent.Replace(
                "accessuser = @('team-a')",
                "accessuser = @('team-a'); anotheruser = @('team-a')"
            )

            $path = New-TestPolicyFile -Content $content
            $result = Invoke-PolicyImport -Path $path

            $result.ServerGroups['group-a'].Accounts.Count |
                Should -Be 2
        }
    }

    Context 'File validation' {
        It 'rejects a missing policy file' {
            $path = Join-Path $TestDrive 'missing.psd1'

            { Invoke-PolicyImport -Path $path } |
                Should -Throw
        }

        It 'rejects an incorrect file extension' {
            $path = Join-Path $TestDrive 'policy.txt'

            Set-Content -LiteralPath $path -Value $exampleContent

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*extension*'
        }

        It 'rejects a directory instead of a file' {
            $path = Join-Path $TestDrive 'directory.psd1'

            New-Item -Path $path -ItemType Directory | Out-Null

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*filesystem file*'
        }

        It 'rejects an empty policy file' {
            $path = New-TestPolicyFile -Content ''

            { Invoke-PolicyImport -Path $path } |
                Should -Throw
        }

        It 'rejects invalid PSD1 syntax' {
            $path = New-TestPolicyFile -Content '@{'

            { Invoke-PolicyImport -Path $path } |
                Should -Throw
        }

        It 'rejects executable expressions in a data file' {
            # Verify that policy files are treated as data
            # rather than executable PowerShell scripts.
            $path = New-TestPolicyFile -Content '@{ SchemaVersion = (Get-Date) }'

            { Invoke-PolicyImport -Path $path } |
                Should -Throw
        }
    }

    Context 'Schema validation' {
        It 'rejects an unsupported schema version' {
            $content = $exampleContent.Replace(
                'SchemaVersion = 1',
                'SchemaVersion = 2'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*schema version*'
        }

        It 'rejects a missing schema version' {
            $content = $exampleContent.Replace(
                'SchemaVersion = 1',
                ''
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*schema version*'
        }

        It 'rejects a string schema version' {
            $content = $exampleContent.Replace(
                'SchemaVersion = 1',
                "SchemaVersion = '1'"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*schema version*'
        }

        It 'rejects an empty user collection' {
            $content = @'
@{
    SchemaVersion = 1
    Users = @{}
    ServerGroups = @{}
}
'@

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*authorized user*'
        }

        It 'rejects an empty server group collection' {
            $content = @'
@{
    SchemaVersion = 1
    Users = @{ alice = @{} }
    ServerGroups = @{}
}
'@

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*server group*'
        }
    }

    Context 'User and fingerprint validation' {
        It 'rejects an invalid user name' {
            $content = $exampleContent.Replace(
                'alice = @{',
                "'invalid user' = @{"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*invalid user name*'
        }

        It 'rejects an invalid fingerprint' {
            $content = $exampleContent.Replace(
                'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                'invalid-fingerprint'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*invalid SHA256 fingerprint*'
        }

        It 'rejects an empty fingerprint collection' {
            $content = $exampleContent.Replace(
                "'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'",
                ''
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*public key fingerprints*'
        }

        It 'rejects a missing fingerprint property' {
            $content = $exampleContent.Replace(
                'PublicKeyFingerprints',
                'UnknownProperty'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*public key fingerprints*'
        }

        It 'rejects a missing permission collection' {
            $content = $exampleContent.Replace(
                'Permissions = @(',
                'UnknownPermissions = @('
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*must contain permissions*'
        }
    }

    Context 'Permission validation' {
        It 'rejects zero validity' {
            $content = $exampleContent.Replace(
                'MaxValidityMinutes = 60',
                'MaxValidityMinutes = 0'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*positive integer validity limit*'
        }

        It 'rejects negative validity' {
            $content = $exampleContent.Replace(
                'MaxValidityMinutes = 60',
                'MaxValidityMinutes = -60'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*positive integer validity limit*'
        }

        It 'rejects fractional validity' {
            $content = $exampleContent.Replace(
                'MaxValidityMinutes = 60',
                'MaxValidityMinutes = 60.5'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*positive integer validity limit*'
        }

        It 'rejects string validity' {
            $content = $exampleContent.Replace(
                'MaxValidityMinutes = 60',
                "MaxValidityMinutes = '60'"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*positive integer validity limit*'
        }

        It 'rejects an unknown server group' {
            $content = $exampleContent.Replace(
                "Group              = 'group-a'",
                "Group              = 'unknown-group'"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*unknown server group*'
        }

        It 'rejects a permission group with different letter casing' {
            # Regression test: policy validation must use the same
            # case-sensitive group comparison as request authorization.
            $content = $exampleContent.Replace(
                "Group              = 'group-a'",
                "Group              = 'Group-A'"
            )

            # Ensure the test fixture was actually modified.
            $content | Should -Not -BeExactly $exampleContent

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*unknown server group*'
        }

        It 'rejects an unauthorized principal and group combination' {
            $content = $exampleContent.Replace(
                "Principal          = 'team-a'",
                "Principal          = 'team-b'"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*principal not allowed*'
        }

        It 'rejects duplicate permission combinations' {
            $original = @'
                @{
                    Group              = 'group-a'
                    Principal          = 'team-a'
                    MaxValidityMinutes = 60
                }
'@

            $replacement = $original + "`n" + $original

            $content = $exampleContent.Replace(
                $original,
                $replacement
            )

            $content | Should -Not -Be $exampleContent

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*duplicate permission combinations*'
        }
    }

    Context 'Server group validation' {
        It 'rejects a missing account mapping' {
            $content = $exampleContent.Replace(
                'Accounts = @{',
                'UnknownAccounts = @{'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*account mappings*'
        }

        It 'rejects an invalid Linux account name' {
            $content = $exampleContent.Replace(
                'accessuser =',
                "'invalid account' ="
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*invalid account name*'
        }

        It 'rejects an empty principal collection' {
            $content = $exampleContent.Replace(
                "accessuser = @('team-a')",
                'accessuser = @()'
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*allowed principals*'
        }

        It 'rejects an invalid principal name' {
            $content = $exampleContent.Replace(
                "accessuser = @('team-a')",
                "accessuser = @('team,a')"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*invalid principal*'
        }

        It 'rejects a principal shared by multiple server groups' {
            # Prevent certificates from unintentionally granting
            # access to multiple server groups through a shared principal.
            $content = $exampleContent.Replace(
                "accessuser = @('team-b')",
                "accessuser = @('team-a')"
            )

            $path = New-TestPolicyFile -Content $content

            { Invoke-PolicyImport -Path $path } |
                Should -Throw -ExpectedMessage '*shared by multiple server groups*'
        }
    }
}