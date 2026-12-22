BeforeAll {

    $projectRoot = Join-Path -Path $PSScriptRoot `
        -ChildPath '../..'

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

    $contentParams = @{
        LiteralPath = $examplePath
        Raw         = $true
        ErrorAction = 'Stop'
    }

    $exampleContent = Get-Content @contentParams

    function Get-TestExportedFunction {

        [CmdletBinding()]
        [OutputType([string])]
        param ()

        return $module.ExportedFunctions.Keys
    }

    function Get-TestExampleContent {

        [CmdletBinding()]
        [OutputType([string])]
        param ()

        return $exampleContent
    }

    function New-TestPolicyFile {

        [CmdletBinding(SupportsShouldProcess)]
        [OutputType([string])]
        param (

            [Parameter(Mandatory)]
            [AllowEmptyString()]
            [string]$Content
        )

        # Use unique temporary files so tests remain isolated
        # and never modify the repository's example policy.

        $fileName = '{0}.psd1' -f [guid]::NewGuid()

        $filePath = Join-Path -Path $TestDrive `
            -ChildPath $fileName

        $fileParams = @{
            LiteralPath = $filePath
            Value       = $Content
            Encoding    = 'utf8'
            ErrorAction = 'Stop'
        }

        if ($PSCmdlet.ShouldProcess($filePath, 'Create test policy')) {

            Set-Content @fileParams

            return $filePath
        }
    }
}

Describe 'Test-ABPolicy' {

    #region Public module interface

    Context 'Public module interface' {

        It 'exports Test-ABPolicy as a public function' {

            Get-TestExportedFunction |
                Should -Contain 'Test-ABPolicy'
        }

        It 'exports only the implemented public functions' {

            $expectedFunctions = @(
                'Test-ABPolicy'
                'New-ABCertificateAuthority'
                'New-ABCertificate'
                'Get-ABCertificate'
                'Test-ABInventory'
            )

            $exportedFunctions = @(
                Get-TestExportedFunction
            )

            # Check both the number and names of exported
            # functions to detect unintended public exports.

            $exportedFunctions.Count |
                Should -Be $expectedFunctions.Count

            foreach ($functionName in $expectedFunctions) {

                $exportedFunctions |
                    Should -Contain $functionName
            }
        }

        It 'does not export Import-ABPolicy' {

            Get-TestExportedFunction |
                Should -Not -Contain 'Import-ABPolicy'
        }

        It 'does not export Get-ABPublicKeyFingerprint' {

            Get-TestExportedFunction |
                Should -Not -Contain 'Get-ABPublicKeyFingerprint'
        }

        It 'does not export Test-ABCertificateRequest' {

            Get-TestExportedFunction |
                Should -Not -Contain 'Test-ABCertificateRequest'
        }

        It 'declares PolicyPath as a mandatory parameter' {

            $command = Get-Command `
                -Name 'AccessBroker\Test-ABPolicy'

            $parameterAttributes = @(
                $command.Parameters['PolicyPath'].Attributes |
                    Where-Object {
                        $_ -is [System.Management.Automation.ParameterAttribute]
                    }
            )

            $parameterAttributes.Mandatory |
                Should -Contain $true
        }
    }

    #endregion

    #region Valid policy results

    Context 'Valid policy results' {

        It 'validates the example policy successfully' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.IsValid | Should -BeTrue
        }

        It 'returns a structured object' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result | Should -BeOfType [pscustomobject]
        }

        It 'returns the supplied policy path' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.PolicyPath |
                Should -BeExactly $examplePath
        }

        It 'returns the supported schema version' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.SchemaVersion | Should -Be 1
        }

        It 'returns the number of authorized users' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.UserCount | Should -Be 2
        }

        It 'returns the number of server groups' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.ServerGroupCount | Should -Be 2
        }

        It 'returns no errors for a valid policy' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.Errors.Count | Should -Be 0
        }

        It 'returns no warnings for the example policy' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $result.Warnings.Count | Should -Be 0
        }

        It 'returns the expected result properties' {

            $result = Test-ABPolicy -PolicyPath $examplePath

            $expectedProperties = @(
                'PolicyPath'
                'IsValid'
                'SchemaVersion'
                'UserCount'
                'ServerGroupCount'
                'Errors'
                'Warnings'
            )

            $actualProperties = @(
                $result.PSObject.Properties.Name
            )

            $actualProperties.Count |
                Should -Be $expectedProperties.Count

            foreach ($property in $expectedProperties) {

                $actualProperties |
                    Should -Contain $property
            }
        }
    }

    #endregion

    #region Invalid policy results

    Context 'Invalid policy results' {

        It 'returns an invalid result for a missing file' {

            $path = Join-Path $TestDrive 'missing.psd1'

            $result = Test-ABPolicy -PolicyPath $path

            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }

        It 'returns an invalid result for an empty file' {

            $path = New-TestPolicyFile -Content ''

            $result = Test-ABPolicy -PolicyPath $path

            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }

        It 'returns an invalid result for malformed PSD1 syntax' {

            $path = New-TestPolicyFile -Content '@{'

            $result = Test-ABPolicy -PolicyPath $path

            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }

        It 'returns an error for an unsupported schema version' {

            $content = (Get-TestExampleContent).Replace(
                'SchemaVersion = 1',
                'SchemaVersion = 99'
            )

            $path = New-TestPolicyFile -Content $content

            $result = Test-ABPolicy -PolicyPath $path

            $result.IsValid | Should -BeFalse

            $result.Errors[0] |
                Should -Match 'schema version'
        }

        It 'rejects a policy with an unauthorized principal' {

            $content = (Get-TestExampleContent).Replace(
                "Principal          = 'team-a'",
                "Principal          = 'unknown-principal'"
            )

            $path = New-TestPolicyFile -Content $content

            $result = Test-ABPolicy -PolicyPath $path

            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }

        It 'does not expose policy summary data after failure' {

            $path = New-TestPolicyFile -Content '@{'

            $result = Test-ABPolicy -PolicyPath $path

            $result.IsValid | Should -BeFalse

            $result.SchemaVersion | Should -BeNullOrEmpty
            $result.UserCount | Should -Be 0
            $result.ServerGroupCount | Should -Be 0
        }

        It 'returns validation failures without throwing' {

            $path = Join-Path $TestDrive 'missing.psd1'

            {
                Test-ABPolicy -PolicyPath $path

            } | Should -Not -Throw
        }
    }

    #endregion

    #region Read-only behavior

    Context 'Read-only behavior' {

        It 'does not modify a valid policy file' {

            $path = New-TestPolicyFile `
                -Content (Get-TestExampleContent)

            $beforeHash = (
                Get-FileHash -LiteralPath $path
            ).Hash

            $null = Test-ABPolicy -PolicyPath $path

            $afterHash = (
                Get-FileHash -LiteralPath $path
            ).Hash

            $afterHash | Should -BeExactly $beforeHash
        }

        It 'does not modify an invalid policy file' {

            $path = New-TestPolicyFile -Content '@{'

            $beforeHash = (
                Get-FileHash -LiteralPath $path
            ).Hash

            $null = Test-ABPolicy -PolicyPath $path

            $afterHash = (
                Get-FileHash -LiteralPath $path
            ).Hash

            $afterHash | Should -BeExactly $beforeHash
        }

        It 'does not create a missing policy file' {

            $path = Join-Path $TestDrive 'missing.psd1'

            $null = Test-ABPolicy -PolicyPath $path

            Test-Path -LiteralPath $path |
                Should -BeFalse
        }
    }

    #endregion

    #region Command documentation

    Context 'Command documentation' {

        It 'provides comment-based help' {

            $help = Get-Help -Name 'AccessBroker\Test-ABPolicy'

            $help.Synopsis |
                Should -Match 'Validates an AccessBroker access policy'
        }

        It 'provides usage examples' {

            $help = Get-Help `
                -Name 'AccessBroker\Test-ABPolicy' `
                -Examples

            @($help.Examples.Example).Count |
                Should -BeGreaterThan 0
        }
    }

    #endregion
}