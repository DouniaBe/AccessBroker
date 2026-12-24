Describe 'Test-ABInventory' {

    BeforeAll {

        #region Load functions

        $moduleDirectory = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker'

        $privateDirectory = Join-Path -Path $moduleDirectory `
            -ChildPath 'Private'

        $publicDirectory = Join-Path -Path $moduleDirectory `
            -ChildPath 'Public'

        . (Join-Path -Path $privateDirectory `
                -ChildPath 'Import-ABPolicy.ps1')

        . (Join-Path -Path $privateDirectory `
                -ChildPath 'Import-ABInventory.ps1')

        . (Join-Path -Path $publicDirectory `
                -ChildPath 'Test-ABInventory.ps1')

        #endregion

        #region Prepare isolated test files

        $examplePolicyPath = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../config/Policy.example.psd1'

        $testPolicyPath = Join-Path -Path $TestDrive `
            -ChildPath 'Policy.psd1'

        Copy-Item -LiteralPath $examplePolicyPath `
            -Destination $testPolicyPath `
            -ErrorAction Stop

        $keyDirectory = Join-Path -Path $TestDrive `
            -ChildPath 'keys'

        New-Item -Path $keyDirectory `
            -ItemType Directory `
            -ErrorAction Stop |
            Out-Null

        $testKeyPath = Join-Path -Path $keyDirectory `
            -ChildPath 'admin_key'

        Set-Content -LiteralPath $testKeyPath `
            -Value 'Inventory validation test fixture' `
            -Encoding utf8 `
            -ErrorAction Stop

        #endregion

        #region Test helper

        function Invoke-ABInventoryValidationTest {

            [CmdletBinding()]
            param (
                [Parameter(Mandatory)]
                [AllowEmptyString()]
                [string]$Csv,

                [Parameter()]
                [string]$PolicyPath,

                [Parameter()]
                [ValidateSet('Real', 'Simulated')]
                [string]$TransportMode = 'Real'
            )

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'Inventory.csv'

            if (-not $PSBoundParameters.ContainsKey('PolicyPath')) {

                $PolicyPath = Join-Path -Path $TestDrive `
                    -ChildPath 'Policy.psd1'
            }

            Set-Content -LiteralPath $inventoryPath `
                -Value $Csv `
                -Encoding utf8 `
                -ErrorAction Stop

            $validationParams = @{
                InventoryPath = $inventoryPath
                PolicyPath    = $PolicyPath
                TransportMode = $TransportMode
            }

            Test-ABInventory @validationParams
        }

        #endregion
    }

    Context 'Successful inventory validation' {

        It 'Should return a successful result for a valid inventory' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeTrue
            $result.ServerCount | Should -Be 1
            $result.ServerGroupCount | Should -Be 1
            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 0
        }

        It 'Should count all servers in a valid inventory' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,22,abadmin,keys/admin_key,group-b
server-c.example.invalid,2222,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeTrue
            $result.ServerCount | Should -Be 3
            $result.ServerGroupCount | Should -Be 2
        }

        It 'Should count distinct server groups only' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,22,abadmin,keys/admin_key,group-a
server-c.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeTrue
            $result.ServerCount | Should -Be 3
            $result.ServerGroupCount | Should -Be 1
        }

        It 'Should support multiple ports for the same host' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-a.example.invalid,2222,abadmin,keys/admin_key,group-b
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeTrue
            $result.ServerCount | Should -Be 2
            $result.ServerGroupCount | Should -Be 2
        }
    }

    Context 'Validation result structure' {

        It 'Should return a single structured validation object' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,22,abadmin,keys/admin_key,group-b
'@

            $results = @(
                Invoke-ABInventoryValidationTest -Csv $csv
            )

            $results.Count | Should -Be 1

            $results[0] |
                Should -BeOfType ([pscustomobject])
        }

        It 'Should return all expected result properties' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $propertyNames = @(
                $result.PSObject.Properties.Name
            )

            $expectedProperties = @(
                'InventoryPath'
                'PolicyPath'
                'IsValid'
                'ServerCount'
                'ServerGroupCount'
                'ValidTargets'
                'InvalidTargets'
                'Errors'
                'Warnings'
            )

            $propertyNames.Count |
                Should -Be $expectedProperties.Count

            foreach ($propertyName in $expectedProperties) {

                $propertyNames |
                    Should -Contain $propertyName
            }
        }

        It 'Should return the expected property types' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.InventoryPath |
                Should -BeOfType ([string])

            $result.PolicyPath |
                Should -BeOfType ([string])

            $result.IsValid |
                Should -BeOfType ([bool])

            $result.ServerCount |
                Should -BeOfType ([int])

            $result.ServerGroupCount |
                Should -BeOfType ([int])

            ($result.ValidTargets -is [array]) |
                Should -BeTrue

            ($result.InvalidTargets -is [array]) |
                Should -BeTrue

            ($result.Errors -is [array]) |
                Should -BeTrue

            ($result.Warnings -is [array]) |
                Should -BeTrue
        }

        It 'Should preserve the supplied inventory and policy paths' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $expectedInventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'Inventory.csv'

            $expectedPolicyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.InventoryPath |
                Should -BeExactly $expectedInventoryPath

            $result.PolicyPath |
                Should -BeExactly $expectedPolicyPath
        }
    }

    Context 'Invalid inventory validation' {

        It 'Should return a failed result instead of throwing an import error' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,0,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryValidationTest -Csv $csv
            } | Should -Not -Throw

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1

            $result.Errors[0] |
                Should -Match 'SSH port between 1 and 65535'
        }

        It 'Should return a failed result for an invalid record: <Case>' -TestCases @(
            @{
                Case            = 'invalid host'
                Record          = '-server,22,abadmin,keys/admin_key,group-a'
                ExpectedMessage = 'invalid host name'
            }
            @{
                Case            = 'invalid administrative user'
                Record          = 'server-a.example.invalid,22,-admin,keys/admin_key,group-a'
                ExpectedMessage = 'invalid administrative user'
            }
            @{
                Case            = 'unknown server group'
                Record          = 'server-a.example.invalid,22,abadmin,keys/admin_key,group-c'
                ExpectedMessage = 'unknown or invalid server group'
            }
            @{
                Case            = 'missing SSH key file'
                Record          = 'server-a.example.invalid,22,abadmin,keys/missing_key,group-a'
                ExpectedMessage = 'SSH key file that does not exist'
            }
            @{
                Case            = 'empty required field'
                Record          = 'server-a.example.invalid,22,,keys/admin_key,group-a'
                ExpectedMessage = 'invalid.*field'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $csv = "$header`n$Record"

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1
            $result.Warnings.Count | Should -Be 0

            $result.Errors[0] |
                Should -Match $ExpectedMessage
        }

        It 'Should return a failed result for an empty inventory' {

            $result = Invoke-ABInventoryValidationTest -Csv ''

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.Errors.Count | Should -Be 1
        }

        It 'Should return a failed result for malformed CSV data' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
"server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0

            $result.Errors[0] |
                Should -Match 'malformed CSV data'
        }

        It 'Should return a failed result for duplicate endpoints' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-a.example.invalid,22,abadmin,keys/admin_key,group-b
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0

            $result.Errors[0] |
                Should -Match 'duplicate server endpoint'
        }

        It 'Should not report partial counts when a later record is invalid' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,22,abadmin,keys/admin_key,group-b
server-c.example.invalid,0,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1
        }

        It 'Should return the same result properties after failure' {

            $csv = 'InvalidHeader'

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $propertyNames = @(
                $result.PSObject.Properties.Name
            )

            $expectedProperties = @(
                'InventoryPath'
                'PolicyPath'
                'IsValid'
                'ServerCount'
                'ServerGroupCount'
                'ValidTargets'
                'InvalidTargets'
                'Errors'
                'Warnings'
            )

            $result.IsValid | Should -BeFalse

            $propertyNames.Count |
                Should -Be $expectedProperties.Count

            foreach ($propertyName in $expectedProperties) {

                $propertyNames |
                    Should -Contain $propertyName
            }
        }
    }

    Context 'Inventory and policy file failures' {

        It 'Should return a failed result for a missing inventory file' {

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'MissingInventory.csv'

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $result = Test-ABInventory `
                -InventoryPath $inventoryPath `
                -PolicyPath $policyPath

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1
        }

        It 'Should return a failed result for a missing policy file' {

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'MissingPolicy.psd1'

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest `
                -Csv $csv `
                -PolicyPath $policyPath

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1
        }

        It 'Should return a failed result for an invalid policy file' {

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'InvalidPolicy.psd1'

            Set-Content -LiteralPath $policyPath `
                -Value '@{}' `
                -Encoding utf8 `
                -ErrorAction Stop

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryValidationTest `
                -Csv $csv `
                -PolicyPath $policyPath

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1
        }

        It 'Should reject an empty inventory path' {

            {
                Test-ABInventory `
                    -InventoryPath '' `
                    -PolicyPath 'Policy.psd1'
            } | Should -Throw
        }

        It 'Should reject an empty policy path' {

            {
                Test-ABInventory `
                    -InventoryPath 'Inventory.csv' `
                    -PolicyPath ''
            } | Should -Throw
        }
    }

    Context 'Internal validator interaction' {

        It 'Should delegate validation to Import-ABInventory exactly once' {

            Mock Import-ABInventory {

                [pscustomobject]@{
                    ValidTargets = @(
                        [pscustomobject]@{
                            Host      = 'server-a.example.invalid'
                            Port      = 22
                            AdminUser = 'abadmin'
                            KeyPath   = 'test-key'
                            Group     = 'group-a'
                        }
                    )
                    InvalidTargets = @()
                }
            }

            $result = Test-ABInventory `
                -InventoryPath 'inventory-test.csv' `
                -PolicyPath 'policy-test.psd1'

            $result.IsValid | Should -BeTrue
            $result.ServerCount | Should -Be 1
            $result.ServerGroupCount | Should -Be 1

            Should -Invoke Import-ABInventory `
                -Times 1 `
                -Exactly

            Should -Invoke Import-ABInventory `
                -Times 1 `
                -Exactly `
                -ParameterFilter {
                    $InventoryPath -eq 'inventory-test.csv' -and
                    $PolicyPath -eq 'policy-test.psd1' -and
                    $Detailed -and
                    $TransportMode -eq 'Real' -and
                    $ErrorAction -eq 'Stop'
                }
        }

        It 'Should convert internal validation exceptions into structured errors' {

            Mock Import-ABInventory {

                throw 'Simulated inventory validation failure.'
            }

            $result = Test-ABInventory `
                -InventoryPath 'inventory-test.csv' `
                -PolicyPath 'policy-test.psd1'

            $result.IsValid | Should -BeFalse
            $result.ServerCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
            $result.Errors.Count | Should -Be 1

            $result.Errors[0] |
                Should -BeExactly 'Simulated inventory validation failure.'

            Should -Invoke Import-ABInventory `
                -Times 1 `
                -Exactly
        }
    }

    Context 'Detailed inventory and simulated transport' {

        It 'Should isolate invalid records and preserve valid targets' {

            $csv = @(
                'Host,Port,AdminUser,KeyPath,Group'
                'server-a.example.invalid,0,abadmin,keys/admin_key,group-a'
                'server-b.example.invalid,22,abadmin,keys/admin_key,group-b'
                'server-c.example.invalid,22,abadmin,keys/admin_key,unknown-group'
                'server-d.example.invalid,22,abadmin,keys/admin_key,group-a'
            ) -join "`n"

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ValidTargets.Count | Should -Be 2
            $result.InvalidTargets.Count | Should -Be 2
            $result.Errors.Count | Should -Be 2

            $result.ValidTargets[0].Host |
                Should -BeExactly 'server-b.example.invalid'

            $result.ValidTargets[1].Host |
                Should -BeExactly 'server-d.example.invalid'

            $result.InvalidTargets[0].RecordNumber |
                Should -Be 1

            $result.InvalidTargets[1].RecordNumber |
                Should -Be 3
        }

        It 'Should validate 100 simulated targets without existing SSH keys' {

            $rows = @(
                'Host,Port,AdminUser,KeyPath,Group'

                foreach ($number in 1..100) {
                    'server-{0}.example.invalid,22,abadmin,keys/missing-key,group-a' -f $number
                }
            )

            $csv = $rows -join "`n"

            $result = Invoke-ABInventoryValidationTest `
                -Csv $csv `
                -TransportMode Simulated

            $result.IsValid | Should -BeTrue
            $result.ServerCount | Should -Be 100
            $result.ServerGroupCount | Should -Be 1
            $result.ValidTargets.Count | Should -Be 100
            $result.InvalidTargets.Count | Should -Be 0

            $realResult = Invoke-ABInventoryValidationTest `
                -Csv $csv `
                -TransportMode Real

            $realResult.IsValid | Should -BeFalse
            $realResult.ValidTargets.Count | Should -Be 0
            $realResult.InvalidTargets.Count | Should -Be 100
        }

        It 'Should block duplicates even when another field is invalid' {

            $csv = @(
                'Host,Port,AdminUser,KeyPath,Group'
                'server-a.example.invalid,22,abadmin,keys/admin_key,unknown-group'
                'SERVER-A.example.invalid,22,abadmin,keys/admin_key,group-a'
                'server-b.example.invalid,22,abadmin,keys/admin_key,group-b'
            ) -join "`n"

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ValidTargets.Count | Should -Be 0
            $result.InvalidTargets.Count | Should -Be 0

            $result.Errors[0] |
                Should -Match 'duplicate server endpoint'
        }

        It 'Should discard valid targets when CSV parsing fails' {

            $csv = @(
                'Host,Port,AdminUser,KeyPath,Group'
                'server-a.example.invalid,22,abadmin,keys/admin_key,group-a'
                '"unclosed-quoted-field'
            ) -join "`n"

            $result = Invoke-ABInventoryValidationTest -Csv $csv

            $result.IsValid | Should -BeFalse
            $result.ValidTargets.Count | Should -Be 0
            $result.InvalidTargets.Count | Should -Be 0

            $result.Errors[0] |
                Should -Match 'malformed CSV'
        }
    }

    Context 'Read-only validation behavior' {

        It 'Should not modify inventory, policy or SSH key files' {

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'ReadOnlyInventory.csv'

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $keyPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin_key'

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            Set-Content -LiteralPath $inventoryPath `
                -Value $csv `
                -Encoding utf8 `
                -ErrorAction Stop

            $protectedPaths = @(
                $inventoryPath
                $policyPath
                $keyPath
            )

            $originalHashes = @{}

            foreach ($protectedPath in $protectedPaths) {

                $hashResult = Get-FileHash `
                    -LiteralPath $protectedPath `
                    -Algorithm SHA256

                $originalHashes[$protectedPath] = $hashResult.Hash
            }

            $result = Test-ABInventory `
                -InventoryPath $inventoryPath `
                -PolicyPath $policyPath

            $result.IsValid | Should -BeTrue

            foreach ($protectedPath in $protectedPaths) {

                $hashResult = Get-FileHash `
                    -LiteralPath $protectedPath `
                    -Algorithm SHA256

                $hashResult.Hash |
                    Should -BeExactly $originalHashes[$protectedPath]
            }
        }

        It 'Should not modify files when validation fails' {

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'InvalidReadOnlyInventory.csv'

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $keyPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin_key'

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,0,abadmin,keys/admin_key,group-a
'@

            Set-Content -LiteralPath $inventoryPath `
                -Value $csv `
                -Encoding utf8 `
                -ErrorAction Stop

            $protectedPaths = @(
                $inventoryPath
                $policyPath
                $keyPath
            )

            $originalHashes = @{}

            foreach ($protectedPath in $protectedPaths) {

                $hashResult = Get-FileHash `
                    -LiteralPath $protectedPath `
                    -Algorithm SHA256

                $originalHashes[$protectedPath] = $hashResult.Hash
            }

            $result = Test-ABInventory `
                -InventoryPath $inventoryPath `
                -PolicyPath $policyPath

            $result.IsValid | Should -BeFalse

            foreach ($protectedPath in $protectedPaths) {

                $hashResult = Get-FileHash `
                    -LiteralPath $protectedPath `
                    -Algorithm SHA256

                $hashResult.Hash |
                    Should -BeExactly $originalHashes[$protectedPath]
            }
        }
    }
}