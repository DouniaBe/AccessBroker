Describe 'Import-ABInventory' {

    BeforeAll {

        #region Load functions

        $sourceDirectory = Join-Path -Path $PSScriptRoot `
            -ChildPath '../../src/AccessBroker/Private'

        . (Join-Path -Path $sourceDirectory `
                -ChildPath 'Import-ABPolicy.ps1')

        . (Join-Path -Path $sourceDirectory `
                -ChildPath 'Import-ABInventory.ps1')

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

        $keyNames = @(
            'admin_key'
            'admin key'
            'admin,key'
            'admin[1]'
        )

        foreach ($keyName in $keyNames) {

            $testKeyPath = Join-Path -Path $keyDirectory `
                -ChildPath $keyName

            Set-Content -LiteralPath $testKeyPath `
                -Value 'Inventory test fixture' `
                -Encoding utf8 `
                -ErrorAction Stop
        }

        #endregion

        #region Test helper

        function Invoke-ABInventoryTestImport {

            [CmdletBinding()]
            param (
                [Parameter(Mandatory)]
                [AllowEmptyString()]
                [string]$Csv,

                [Parameter()]
                [string]$PolicyPath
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

            $importParams = @{
                InventoryPath = $inventoryPath
                PolicyPath    = $PolicyPath
                ErrorAction   = 'Stop'
            }

            Import-ABInventory @importParams
        }

        #endregion
    }

    Context 'Valid inventory records' {

        It 'Should import a valid inventory containing two servers' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,2222,abadmin,keys/admin_key,group-b
'@

            $result = @(Invoke-ABInventoryTestImport -Csv $csv)

            $result.Count | Should -Be 2

            $result[0].Host |
                Should -BeExactly 'server-a.example.invalid'

            $result[0].Port | Should -Be 22

            $result[0].AdminUser |
                Should -BeExactly 'abadmin'

            $result[0].Group |
                Should -BeExactly 'group-a'

            $result[1].Host |
                Should -BeExactly 'server-b.example.invalid'

            $result[1].Port | Should -Be 2222

            $result[1].Group |
                Should -BeExactly 'group-b'
        }

        It 'Should return a structured server object' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result | Should -BeOfType ([pscustomobject])

            $propertyNames = @(
                $result.PSObject.Properties.Name
            )

            $propertyNames.Count | Should -Be 5

            foreach ($propertyName in @(
                    'Host'
                    'Port'
                    'AdminUser'
                    'KeyPath'
                    'Group'
                )) {

                $propertyNames |
                    Should -Contain $propertyName
            }

            $result.Host | Should -BeOfType ([string])
            $result.Port | Should -BeOfType ([int])
            $result.AdminUser | Should -BeOfType ([string])
            $result.KeyPath | Should -BeOfType ([string])
            $result.Group | Should -BeOfType ([string])
        }

        It 'Should preserve the order of inventory records' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-c.example.invalid,22,abadmin,keys/admin_key,group-a
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,22,abadmin,keys/admin_key,group-b
'@

            $result = @(Invoke-ABInventoryTestImport -Csv $csv)

            $result.Count | Should -Be 3

            $result[0].Host |
                Should -BeExactly 'server-c.example.invalid'

            $result[1].Host |
                Should -BeExactly 'server-a.example.invalid'

            $result[2].Host |
                Should -BeExactly 'server-b.example.invalid'
        }

        It 'Should accept required columns in a different order' {

            $csv = @'
Group,AdminUser,KeyPath,Port,Host
group-a,abadmin,keys/admin_key,22,server-a.example.invalid
'@

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.Host |
                Should -BeExactly 'server-a.example.invalid'

            $result.Port | Should -Be 22

            $result.AdminUser |
                Should -BeExactly 'abadmin'

            $result.Group |
                Should -BeExactly 'group-a'
        }

        It 'Should accept quoted CSV fields' {

            $csv = @'
"Host","Port","AdminUser","KeyPath","Group"
"server-a.example.invalid","22","abadmin","keys/admin_key","group-a"
'@

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.Host |
                Should -BeExactly 'server-a.example.invalid'

            $result.Port | Should -Be 22
        }

        It 'Should accept different ports for the same host' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-a.example.invalid,2222,abadmin,keys/admin_key,group-b
'@

            $result = @(Invoke-ABInventoryTestImport -Csv $csv)

            $result.Count | Should -Be 2
            $result[0].Port | Should -Be 22
            $result[1].Port | Should -Be 2222
        }
    }

    Context 'Inventory file and CSV structure' {

        It 'Should reject a missing inventory file' {

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'Missing.csv'

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            {
                Import-ABInventory `
                    -InventoryPath $inventoryPath `
                    -PolicyPath $policyPath
            } | Should -Throw
        }

        It 'Should reject a directory used as the inventory path' {

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            {
                Import-ABInventory `
                    -InventoryPath $TestDrive `
                    -PolicyPath $policyPath
            } | Should -Throw
        }

        It 'Should reject an empty inventory file' {

            {
                Invoke-ABInventoryTestImport -Csv ''
            } | Should -Throw `
                -ExpectedMessage '*inventory file is empty*'
        }

        It 'Should reject an inventory without server records' {

            $csv = 'Host,Port,AdminUser,KeyPath,Group'

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*at least one server*'
        }

        It 'Should reject an invalid header: <Case>' -TestCases @(
            @{
                Case   = 'missing Host'
                Header = 'Port,AdminUser,KeyPath,Group'
            }
            @{
                Case   = 'missing Port'
                Header = 'Host,AdminUser,KeyPath,Group'
            }
            @{
                Case   = 'missing AdminUser'
                Header = 'Host,Port,KeyPath,Group'
            }
            @{
                Case   = 'missing KeyPath'
                Header = 'Host,Port,AdminUser,Group'
            }
            @{
                Case   = 'missing Group'
                Header = 'Host,Port,AdminUser,KeyPath'
            }
            @{
                Case   = 'additional column'
                Header = 'Host,Port,AdminUser,KeyPath,Group,Description'
            }
            @{
                Case   = 'duplicate column'
                Header = 'Host,Port,AdminUser,KeyPath,Host'
            }
            @{
                Case   = 'incorrect column name'
                Header = 'Hostname,Port,AdminUser,KeyPath,Group'
            }
            @{
                Case   = 'incorrect column casing'
                Header = 'host,Port,AdminUser,KeyPath,Group'
            }
            @{
                Case   = 'empty column name'
                Header = 'Host,Port,AdminUser,KeyPath,'
            }
        ) {

            $record = 'server-a.example.invalid,22,abadmin,keys/admin_key,group-a'

            $csv = "$Header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }

        It 'Should reject a record containing too few fields' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*invalid number of fields*'
        }

        It 'Should reject a record containing too many fields' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a,extra
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*invalid number of fields*'
        }

        It 'Should reject malformed CSV quoting' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
"server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*malformed CSV data*'
        }

        It 'Should reject an empty required field: <Column>' -TestCases @(
            @{
                Column = 'Host'
                Record = ',22,abadmin,keys/admin_key,group-a'
            }
            @{
                Column = 'Port'
                Record = 'server-a.example.invalid,,abadmin,keys/admin_key,group-a'
            }
            @{
                Column = 'AdminUser'
                Record = 'server-a.example.invalid,22,,keys/admin_key,group-a'
            }
            @{
                Column = 'KeyPath'
                Record = 'server-a.example.invalid,22,abadmin,,group-a'
            }
            @{
                Column = 'Group'
                Record = 'server-a.example.invalid,22,abadmin,keys/admin_key,'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $csv = "$header`n$Record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*invalid*field*'
        }
    }

    Context 'Host validation' {

        It 'Should accept and normalize host: <HostValue>' -TestCases @(
            @{
                HostValue = 'server-a.example.invalid'
                Expected  = 'server-a.example.invalid'
            }
            @{
                HostValue = 'SERVER-A.example.invalid'
                Expected  = 'server-a.example.invalid'
            }
            @{
                HostValue = 'server-a'
                Expected  = 'server-a'
            }
            @{
                HostValue = 'server-a.example.invalid.'
                Expected  = 'server-a.example.invalid.'
            }
            @{
                HostValue = '192.0.2.10'
                Expected  = '192.0.2.10'
            }
            @{
                HostValue = '2001:db8::1'
                Expected  = '2001:db8::1'
            }
            @{
                HostValue = '2001:0DB8:0000:0000:0000:0000:0000:0001'
                Expected  = '2001:db8::1'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "$HostValue,22,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.Host | Should -BeExactly $Expected
        }

        It 'Should reject invalid host: <HostValue>' -TestCases @(
            @{
                HostValue = '-server'
            }
            @{
                HostValue = '-oProxyCommand=invalid'
            }
            @{
                HostValue = 'server-'
            }
            @{
                HostValue = 'server..example.invalid'
            }
            @{
                HostValue = 'server.example.invalid..'
            }
            @{
                HostValue = 'server_name'
            }
            @{
                HostValue = 'server name'
            }
            @{
                HostValue = 'user@server'
            }
            @{
                HostValue = 'server;command'
            }
            @{
                HostValue = 'server/path'
            }
            @{
                HostValue = 'https://server.example.invalid'
            }
            @{
                HostValue = '999.0.0.1'
            }
            @{
                HostValue = '192.0.2'
            }
            @{
                HostValue = '192.000.2.10'
            }
            @{
                HostValue = '2001:db8:::1'
            }
            @{
                HostValue = '[2001:db8::1]'
            }
            @{
                HostValue = 'fe80::1%eth0'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "$HostValue,22,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }

        It 'Should reject a DNS label exceeding 63 characters' {

            $hostName = ('a' * 64) + '.example.invalid'

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "$hostName,22,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }

        It 'Should reject a DNS name exceeding 253 characters' {

            $labels = @(
                ('a' * 63)
                ('b' * 63)
                ('c' * 63)
                ('d' * 63)
            )

            $hostName = $labels -join '.'

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "$hostName,22,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }

        It 'Should reject a host containing a newline' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
"server-a
.example.invalid",22,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*invalid*Host*field*'
        }

        It 'Should reject a host containing a tab character' {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server`tname,22,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }

        It 'Should reject leading whitespace in a host field' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
" server-a.example.invalid",22,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }
    }

    Context 'SSH port validation' {

        It 'Should accept port <PortText> as integer <Expected>' -TestCases @(
            @{
                PortText = '1'
                Expected = 1
            }
            @{
                PortText = '22'
                Expected = 22
            }
            @{
                PortText = '2222'
                Expected = 2222
            }
            @{
                PortText = '65535'
                Expected = 65535
            }
            @{
                PortText = '00022'
                Expected = 22
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server-a.example.invalid,$PortText,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.Port | Should -BeOfType ([int])

            $result.Port | Should -Be $Expected
        }

        It 'Should reject invalid port: <PortText>' -TestCases @(
            @{
                PortText = '0'
            }
            @{
                PortText = '-1'
            }
            @{
                PortText = '65536'
            }
            @{
                PortText = '999999999999999999999'
            }
            @{
                PortText = 'abc'
            }
            @{
                PortText = '22.5'
            }
            @{
                PortText = '+22'
            }
            @{
                PortText = '0x16'
            }
            @{
                PortText = '2e1'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server-a.example.invalid,$PortText,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*SSH port between 1 and 65535*'
        }

        It 'Should reject trailing whitespace in a port field' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,"22 ",abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }
    }

    Context 'Administrative user validation' {

        It 'Should accept user name: <UserName>' -TestCases @(
            @{
                UserName = 'abadmin'
            }
            @{
                UserName = 'admin_user'
            }
            @{
                UserName = 'admin-user'
            }
            @{
                UserName = 'admin.user'
            }
            @{
                UserName = 'admin123'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server-a.example.invalid,22,$UserName,keys/admin_key,group-a"

            $csv = "$header`n$record"

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.AdminUser |
                Should -BeExactly $UserName
        }

        It 'Should reject invalid user name: <UserName>' -TestCases @(
            @{
                UserName = '-admin'
            }
            @{
                UserName = 'admin user'
            }
            @{
                UserName = 'admin@server'
            }
            @{
                UserName = 'admin;command'
            }
            @{
                UserName = 'admin/other'
            }
            @{
                UserName = 'admin$(command)'
            }
            @{
                UserName = 'admin|command'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server-a.example.invalid,22,$UserName,keys/admin_key,group-a"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*invalid administrative user*'
        }
    }

    Context 'Local SSH key path validation' {

        It 'Should resolve relative key paths against the inventory directory' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            $expectedPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin_key'

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.KeyPath |
                Should -BeExactly $expectedPath

            [System.IO.Path]::IsPathRooted(
                $result.KeyPath
            ) | Should -BeTrue
        }

        It 'Should accept an absolute local key path' {

            $expectedPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin_key'

            $escapedPath = $expectedPath.Replace('"', '""')

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = 'server-a.example.invalid,22,abadmin,"{0}",group-a' -f (
                $escapedPath
            )

            $csv = "$header`n$record"

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.KeyPath |
                Should -BeExactly $expectedPath
        }

        It 'Should expand a home directory key path' {

            $expectedPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin_key'

            $relativeKeyPath = [System.IO.Path]::GetRelativePath(
                $HOME,
                $expectedPath
            )

            $homeKeyPath = '~/' + $relativeKeyPath

            $escapedPath = $homeKeyPath.Replace('"', '""')

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = 'server-a.example.invalid,22,abadmin,"{0}",group-a' -f (
                $escapedPath
            )

            $csv = "$header`n$record"

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.KeyPath |
                Should -BeExactly $expectedPath
        }

        It 'Should accept a quoted local key path containing spaces' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,"keys/admin key",group-a
'@

            $expectedPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin key'

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.KeyPath |
                Should -BeExactly $expectedPath
        }

        It 'Should accept a quoted local key path containing a comma' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,"keys/admin,key",group-a
'@

            $expectedPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin,key'

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.KeyPath |
                Should -BeExactly $expectedPath
        }

        It 'Should treat square brackets in a key path literally' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin[1],group-a
'@

            $expectedPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin[1]'

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.KeyPath |
                Should -BeExactly $expectedPath
        }

        It 'Should reject a missing SSH key file' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/missing_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*SSH key file that does not exist*'
        }

        It 'Should reject a directory used as an SSH key file' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw
        }

        It 'Should reject unsupported home directory syntax' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,~other/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*unsupported home directory path*'
        }

        It 'Should not modify the SSH key fixture' {

            $keyPath = Join-Path -Path $TestDrive `
                -ChildPath 'keys/admin_key'

            $hashBefore = Get-FileHash -LiteralPath $keyPath `
                -Algorithm SHA256

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            Invoke-ABInventoryTestImport -Csv $csv |
                Out-Null

            $hashAfter = Get-FileHash -LiteralPath $keyPath `
                -Algorithm SHA256

            $hashAfter.Hash |
                Should -BeExactly $hashBefore.Hash
        }
    }

    Context 'Policy and server group validation' {

        It 'Should accept an existing policy group: <GroupName>' -TestCases @(
            @{
                GroupName = 'group-a'
            }
            @{
                GroupName = 'group-b'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server-a.example.invalid,22,abadmin,keys/admin_key,$GroupName"

            $csv = "$header`n$record"

            $result = Invoke-ABInventoryTestImport -Csv $csv

            $result.Group |
                Should -BeExactly $GroupName
        }

        It 'Should reject an invalid policy group: <GroupName>' -TestCases @(
            @{
                GroupName = 'group-c'
            }
            @{
                GroupName = 'GROUP-A'
            }
            @{
                GroupName = 'Group-b'
            }
            @{
                GroupName = '-group-a'
            }
            @{
                GroupName = 'group a'
            }
            @{
                GroupName = 'group-a;command'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $record = "server-a.example.invalid,22,abadmin,keys/admin_key,$GroupName"

            $csv = "$header`n$record"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*unknown or invalid server group*'
        }

        It 'Should reject a missing policy file' {

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'MissingPolicy.psd1'

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport `
                    -Csv $csv `
                    -PolicyPath $policyPath
            } | Should -Throw
        }

        It 'Should reject an invalid policy' {

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'InvalidPolicy.psd1'

            Set-Content -LiteralPath $policyPath `
                -Value '@{}' `
                -Encoding utf8

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport `
                    -Csv $csv `
                    -PolicyPath $policyPath
            } | Should -Throw
        }

        It 'Should not modify the policy file' {

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $hashBefore = Get-FileHash -LiteralPath $policyPath `
                -Algorithm SHA256

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            Invoke-ABInventoryTestImport -Csv $csv |
                Out-Null

            $hashAfter = Get-FileHash -LiteralPath $policyPath `
                -Algorithm SHA256

            $hashAfter.Hash |
                Should -BeExactly $hashBefore.Hash
        }
    }

    Context 'Duplicate server endpoint detection' {

        It 'Should reject identical server records' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*duplicate server endpoint*'
        }

        It 'Should reject duplicate endpoints with different administrative users' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,admin1,keys/admin_key,group-a
server-a.example.invalid,22,admin2,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*duplicate server endpoint*'
        }

        It 'Should reject duplicate endpoints with different groups' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-a.example.invalid,22,abadmin,keys/admin_key,group-b
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*duplicate server endpoint*'
        }

        It 'Should detect normalized duplicate endpoints: <Case>' -TestCases @(
            @{
                Case       = 'different DNS casing'
                FirstHost  = 'SERVER-A.example.invalid'
                SecondHost = 'server-a.example.invalid'
                FirstPort  = '22'
                SecondPort = '22'
            }
            @{
                Case       = 'DNS trailing dot'
                FirstHost  = 'server-a.example.invalid'
                SecondHost = 'server-a.example.invalid.'
                FirstPort  = '22'
                SecondPort = '22'
            }
            @{
                Case       = 'different port formatting'
                FirstHost  = 'server-a.example.invalid'
                SecondHost = 'server-a.example.invalid'
                FirstPort  = '22'
                SecondPort = '00022'
            }
            @{
                Case       = 'different IPv6 formatting'
                FirstHost  = '2001:db8::1'
                SecondHost = '2001:0DB8:0000:0000:0000:0000:0000:0001'
                FirstPort  = '22'
                SecondPort = '22'
            }
            @{
                Case       = 'IPv4 mapped IPv6 address'
                FirstHost  = '192.0.2.10'
                SecondHost = '::ffff:192.0.2.10'
                FirstPort  = '22'
                SecondPort = '22'
            }
        ) {

            $header = 'Host,Port,AdminUser,KeyPath,Group'

            $firstRecord = "$FirstHost,$FirstPort,abadmin,keys/admin_key,group-a"

            $secondRecord = "$SecondHost,$SecondPort,abadmin,keys/admin_key,group-a"

            $csv = "$header`n$firstRecord`n$secondRecord"

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw `
                -ExpectedMessage '*duplicate server endpoint*'
        }
    }

    Context 'Failure handling and read-only behavior' {

        It 'Should not return partial results when a later record is invalid' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
server-b.example.invalid,22,abadmin,keys/admin_key,group-c
'@

            $emittedObjects = (
                [System.Collections.Generic.List[object]]::new()
            )

            {
                Invoke-ABInventoryTestImport -Csv $csv |
                    ForEach-Object {
                        $emittedObjects.Add($_)
                    }
            } | Should -Throw

            $emittedObjects.Count | Should -Be 0
        }

        It 'Should not modify the inventory file during successful import' {

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'ReadOnlyInventory.csv'

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            Set-Content -LiteralPath $inventoryPath `
                -Value $csv `
                -Encoding utf8

            $hashBefore = Get-FileHash `
                -LiteralPath $inventoryPath `
                -Algorithm SHA256

            Import-ABInventory `
                -InventoryPath $inventoryPath `
                -PolicyPath $policyPath |
                Out-Null

            $hashAfter = Get-FileHash `
                -LiteralPath $inventoryPath `
                -Algorithm SHA256

            $hashAfter.Hash |
                Should -BeExactly $hashBefore.Hash
        }

        It 'Should release the inventory file after successful import' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            Invoke-ABInventoryTestImport -Csv $csv |
                Out-Null

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'Inventory.csv'

            $stream = $null

            try {

                $stream = [System.IO.File]::Open(
                    $inventoryPath,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::ReadWrite,
                    [System.IO.FileShare]::None
                )

                $stream.CanRead | Should -BeTrue
                $stream.CanWrite | Should -BeTrue
            }
            finally {

                if ($null -ne $stream) {
                    $stream.Dispose()
                }
            }
        }

        It 'Should release the inventory file after validation failure' {

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,0,abadmin,keys/admin_key,group-a
'@

            {
                Invoke-ABInventoryTestImport -Csv $csv
            } | Should -Throw

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'Inventory.csv'

            $stream = $null

            try {

                $stream = [System.IO.File]::Open(
                    $inventoryPath,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::ReadWrite,
                    [System.IO.FileShare]::None
                )

                $stream.CanRead | Should -BeTrue
                $stream.CanWrite | Should -BeTrue
            }
            finally {

                if ($null -ne $stream) {
                    $stream.Dispose()
                }
            }
        }

        It 'Should support a UTF8 inventory containing a BOM' {

            $inventoryPath = Join-Path -Path $TestDrive `
                -ChildPath 'InventoryWithBom.csv'

            $policyPath = Join-Path -Path $TestDrive `
                -ChildPath 'Policy.psd1'

            $csv = @'
Host,Port,AdminUser,KeyPath,Group
server-a.example.invalid,22,abadmin,keys/admin_key,group-a
'@

            Set-Content -LiteralPath $inventoryPath `
                -Value $csv `
                -Encoding utf8BOM

            $result = Import-ABInventory `
                -InventoryPath $inventoryPath `
                -PolicyPath $policyPath

            $result.Host |
                Should -BeExactly 'server-a.example.invalid'
        }
    }
}