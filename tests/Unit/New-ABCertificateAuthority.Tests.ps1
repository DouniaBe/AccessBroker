BeforeAll {

    $projectRoot = Join-Path $PSScriptRoot '../..'

    $manifestPath = Join-Path $projectRoot `
        'src/AccessBroker/AccessBroker.psd1'

    $importParams = @{
        Name        = $manifestPath
        Force       = $true
        PassThru    = $true
        ErrorAction = 'Stop'
    }

    $module = Import-Module @importParams

    $testState = @{}

    function Initialize-TestCAState {

        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [ValidateNotNullOrEmpty()]
            [string]$RootPath
        )

        # Every test uses an independent runtime.
        $testState.RuntimePath = Join-Path $RootPath (
            'runtime-' + [guid]::NewGuid().ToString()
        )

        $caPath = Join-Path $testState.RuntimePath 'ca'

        # Synthetic result: no real CA keys are generated
        # during these public interface unit tests.
        $testState.Result = [pscustomobject]@{
            PrivateKeyPath = Join-Path $caPath 'ca_key'
            PublicKeyPath  = Join-Path $caPath 'ca_key.pub'
            Fingerprint    = 'SHA256:' + ('A' * 43)
            KeyType        = 'ed25519'
            IsEncrypted    = $true
        }
    }

    function Test-FunctionExported {

        [CmdletBinding()]
        [OutputType([bool])]
        param (
            [Parameter(Mandatory)]
            [ValidateNotNullOrEmpty()]
            [string]$FunctionName
        )

        return $module.ExportedFunctions.ContainsKey(
            $FunctionName
        )
    }

    function Invoke-TestCACreation {

        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [ValidateNotNullOrEmpty()]
            [string]$Path,

            [Parameter()]
            [switch]$Simulate
        )

        $requestParams = @{
            RuntimePath = $Path
            Confirm     = $false
            WhatIf      = $Simulate.IsPresent
            ErrorAction = 'Stop'
        }

        New-ABCertificateAuthority @requestParams
    }
}

Describe 'New-ABCertificateAuthority' {

    BeforeEach {

        $stateParams = @{
            RootPath = $TestDrive
        }

        Initialize-TestCAState @stateParams

        Mock -CommandName New-ABCAKeyPair `
            -ModuleName AccessBroker `
            -MockWith {
                return $testState.Result
            }

        Mock -CommandName Initialize-ABCertificateRegistry `
            -ModuleName AccessBroker `
            -MockWith {}

        Mock -CommandName Write-ABLogEvent `
            -ModuleName AccessBroker `
            -MockWith {
                return [pscustomobject]@{
                    Event = 'CertificateAuthorityCreated'
                }
            }
    }

    #region Public interface

    Context 'Public module interface' {

        It 'exports New-ABCertificateAuthority' {

            $visibilityParams = @{
                FunctionName = 'New-ABCertificateAuthority'
            }

            Test-FunctionExported @visibilityParams |
                Should -BeTrue
        }

        It 'does not export New-ABCAKeyPair' {

            $visibilityParams = @{
                FunctionName = 'New-ABCAKeyPair'
            }

            Test-FunctionExported @visibilityParams |
                Should -BeFalse
        }

        It 'supports WhatIf' {

            $command = Get-Command `
                -Name New-ABCertificateAuthority

            $command.Parameters.ContainsKey('WhatIf') |
                Should -BeTrue
        }

        It 'supports Confirm' {

            $command = Get-Command `
                -Name New-ABCertificateAuthority

            $command.Parameters.ContainsKey('Confirm') |
                Should -BeTrue
        }

        It 'does not expose a Force parameter' {

            $command = Get-Command `
                -Name New-ABCertificateAuthority

            $command.Parameters.ContainsKey('Force') |
                Should -BeFalse
        }

        It 'does not expose a Passphrase parameter' {

            $command = Get-Command `
                -Name New-ABCertificateAuthority

            $command.Parameters.ContainsKey('Passphrase') |
                Should -BeFalse
        }

        It 'rejects an empty runtime path' {

            {
                New-ABCertificateAuthority `
                    -RuntimePath '' `
                    -Confirm:$false `
                    -ErrorAction Stop
            } | Should -Throw

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    #endregion

    #region Successful generation

    Context 'Successful CA generation' {

        It 'returns a single structured CA result' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $result = @(Invoke-TestCACreation @requestParams)

            $result.Count | Should -Be 1

            $result[0] |
                Should -BeOfType [pscustomobject]
        }

        It 'returns the expected private key path' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $result = Invoke-TestCACreation @requestParams

            $result.PrivateKeyPath |
                Should -BeExactly $testState.Result.PrivateKeyPath
        }

        It 'returns the expected public key path' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $result = Invoke-TestCACreation @requestParams

            $result.PublicKeyPath |
                Should -BeExactly $testState.Result.PublicKeyPath
        }

        It 'returns the CA fingerprint' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $result = Invoke-TestCACreation @requestParams

            $result.Fingerprint |
                Should -BeExactly $testState.Result.Fingerprint
        }

        It 'returns the key type and encryption status' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $result = Invoke-TestCACreation @requestParams

            $result.KeyType | Should -BeExactly 'ed25519'

            $result.IsEncrypted | Should -BeTrue
        }

        It 'invokes the private generation function once' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }

        It 'passes the requested runtime to the private function' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $RuntimePath -ceq $testState.RuntimePath
                }
        }

        It 'suppresses duplicate ShouldProcess confirmation' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $Confirm -eq $false
                }
        }
    }

    #endregion

    #region Logging

    Context 'Successful operation logging' {

        It 'writes exactly one success event' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }

        It 'uses the expected event type and component' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $EventType -ceq 'CertificateAuthorityCreated' -and
                    $Component -ceq 'Certificate' -and
                    $Level -ceq 'Information'
                }
        }

        It 'writes the event to the requested runtime' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $RuntimePath -ceq $testState.RuntimePath
                }
        }

        It 'uses a valid operation identifier' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $OperationId -cmatch (
                        '^[0-9a-f]{8}-[0-9a-f]{4}-' +
                        '[0-9a-f]{4}-[0-9a-f]{4}-' +
                        '[0-9a-f]{12}$'
                    )
                }
        }

        It 'uses a fixed message without sensitive data' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $Message -ceq (
                        'SSH Certificate Authority created successfully.'
                    )
                }
        }
    }

    #endregion

    #region Generation failure

    Context 'CA generation failure' {

        BeforeEach {

            Mock -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated CA generation failure.'
                }
        }

        It 'propagates the original generation error' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            {
                Invoke-TestCACreation @requestParams
            } | Should -Throw `
                -ExpectedMessage '*Simulated CA generation failure*'
        }

        It 'does not log a successful generation after failure' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            {
                Invoke-TestCACreation @requestParams
            } | Should -Throw

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'does not retry generation automatically' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            {
                Invoke-TestCACreation @requestParams
            } | Should -Throw

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }
    }

    #endregion

    #region Logging failure

    Context 'Logging failure after successful generation' {

        BeforeEach {

            Mock -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated logging failure.'
                }
        }

        It 'still returns the successful generation result' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $result = Invoke-TestCACreation @requestParams

            $result.PrivateKeyPath |
                Should -BeExactly $testState.Result.PrivateKeyPath

            $result.IsEncrypted | Should -BeTrue
        }

        It 'warns that the CA was created but logging failed' {

            $requestParams = @{
                RuntimePath     = $testState.RuntimePath
                Confirm         = $false
                ErrorAction     = 'Stop'
                WarningVariable = 'operationWarnings'
            }

            $null = New-ABCertificateAuthority @requestParams

            ($operationWarnings -join ' ') |
                Should -Match (
                    'The Certificate Authority was created, ' +
                    'but the log event could not be persisted.'
                )
        }

        It 'does not retry key generation after a logging failure' {

            $requestParams = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }
    }

    #endregion

    #region WhatIf

    Context 'WhatIf protection' {

        It 'does not invoke private CA generation' {

            $requestParams = @{
                Path     = $testState.RuntimePath
                Simulate = $true
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'does not write a log event' {

            $requestParams = @{
                Path     = $testState.RuntimePath
                Simulate = $true
            }

            $null = Invoke-TestCACreation @requestParams

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'does not create the runtime directory' {

            $requestParams = @{
                Path     = $testState.RuntimePath
                Simulate = $true
            }

            $null = Invoke-TestCACreation @requestParams

            Test-Path -LiteralPath $testState.RuntimePath |
                Should -BeFalse
        }

        It 'does not return a successful generation result' {

            $requestParams = @{
                Path     = $testState.RuntimePath
                Simulate = $true
            }

            $result = @(Invoke-TestCACreation @requestParams)

            $result.Count | Should -Be 0
        }
    }

    #endregion

    #region Registry initialization

    Context 'Automatic registry initialization' {

        It 'initializes the registry exactly once' {

            $request = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @request

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It
        }

        It 'passes the requested runtime to registry initialization' {

            $request = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @request

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $RuntimePath -ceq $testState.RuntimePath
                }
        }

        It 'initializes a new CA with serial number one' {

            $request = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @request

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    $InitialSerial -eq 1
                }
        }

        It 'does not request duplicate ShouldProcess confirmation' {

            $request = @{
                Path = $testState.RuntimePath
            }

            $null = Invoke-TestCACreation @request

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It `
                -ParameterFilter {
                    -not $Confirm
                }
        }
    }

    #endregion

    #region Existing registry protection

    Context 'Existing registry protection' {

        BeforeEach {

            $testState.RegistryDirectory = Join-Path `
                $testState.RuntimePath 'registry'

            $testState.RegistryFilePath = Join-Path `
                $testState.RegistryDirectory 'certificates.json'

            $directoryParams = @{
                Path        = $testState.RegistryDirectory
                ItemType    = 'Directory'
                Force       = $true
                ErrorAction = 'Stop'
            }

            $null = New-Item @directoryParams
        }

        It 'rejects an existing registry before generating CA keys' {

            $contentParams = @{
                LiteralPath = $testState.RegistryFilePath
                Value       = '{"SchemaVersion":1,"NextSerial":6,"Certificates":[]}'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*registry already exists*'

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'preserves a malformed existing registry' {

            $contentParams = @{
                LiteralPath = $testState.RegistryFilePath
                Value       = '{invalid-json'
                ErrorAction = 'Stop'
            }

            Set-Content @contentParams

            $hashParams = @{
                LiteralPath = $testState.RegistryFilePath
                Algorithm   = 'SHA256'
                ErrorAction = 'Stop'
            }

            $hashBefore = (Get-FileHash @hashParams).Hash

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*registry already exists*'

            (Get-FileHash @hashParams).Hash |
                Should -BeExactly $hashBefore

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'rejects a directory at the registry file path' {

            $directoryParams = @{
                Path        = $testState.RegistryFilePath
                ItemType    = 'Directory'
                ErrorAction = 'Stop'
            }

            $null = New-Item @directoryParams

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*registry already exists*'

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'rejects a registry symbolic link' -Skip:$IsWindows {

            $targetPath = Join-Path `
                $testState.RegistryDirectory 'target.json'

            [System.IO.File]::WriteAllText(
                $targetPath,
                'test fixture'
            )

            $null = [System.IO.File]::CreateSymbolicLink(
                $testState.RegistryFilePath,
                $targetPath
            )

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*registry must not be a symbolic link*'

            [System.IO.File]::ReadAllText($targetPath) |
                Should -BeExactly 'test fixture'

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'rejects a dangling registry symbolic link' -Skip:$IsWindows {

            $targetPath = Join-Path `
                $testState.RegistryDirectory 'missing.json'

            $null = [System.IO.File]::CreateSymbolicLink(
                $testState.RegistryFilePath,
                $targetPath
            )

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*registry must not be a symbolic link*'

            Test-Path -LiteralPath $targetPath |
                Should -BeFalse

            Should -Invoke `
                -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    #endregion

    #region Registry initialization failure

    Context 'Registry initialization failure handling' {

        It 'does not initialize the registry after CA generation fails' {

            Mock -CommandName New-ABCAKeyPair `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated CA generation failure.'
                }

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*Simulated CA generation failure*'

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'returns no successful result after registry initialization fails' {

            Mock -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry initialization failure.'
                }

            $request = @{
                Path = $testState.RuntimePath
            }

            $output = [System.Collections.Generic.List[object]]::new()

            {
                Invoke-TestCACreation @request |
                    ForEach-Object {
                        $output.Add($_)
                    }

            } | Should -Throw '*Simulated registry initialization failure*'

            $output.Count | Should -Be 0
        }

        It 'does not log success after registry initialization fails' {

            Mock -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry initialization failure.'
                }

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*Simulated registry initialization failure*'

            Should -Invoke `
                -CommandName Write-ABLogEvent `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'preserves generated key files after registry initialization fails' {

            $caDirectory = Split-Path `
                -Parent $testState.Result.PrivateKeyPath

            $directoryParams = @{
                Path        = $caDirectory
                ItemType    = 'Directory'
                Force       = $true
                ErrorAction = 'Stop'
            }

            $null = New-Item @directoryParams

            # Synthetic files only: no real private keys are used.
            [System.IO.File]::WriteAllText(
                $testState.Result.PrivateKeyPath,
                'synthetic private key fixture'
            )

            [System.IO.File]::WriteAllText(
                $testState.Result.PublicKeyPath,
                'synthetic public key fixture'
            )

            Mock -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -MockWith {
                    throw 'Simulated registry initialization failure.'
                }

            $request = @{
                Path = $testState.RuntimePath
            }

            { Invoke-TestCACreation @request } |
                Should -Throw '*Simulated registry initialization failure*'

            [System.IO.File]::ReadAllText(
                $testState.Result.PrivateKeyPath
            ) | Should -BeExactly 'synthetic private key fixture'

            [System.IO.File]::ReadAllText(
                $testState.Result.PublicKeyPath
            ) | Should -BeExactly 'synthetic public key fixture'
        }
    }

    #endregion

    #region Registry WhatIf protection

    Context 'Registry WhatIf protection' {

        It 'does not initialize the registry in WhatIf mode' {

            $request = @{
                Path     = $testState.RuntimePath
                Simulate = $true
            }

            $null = Invoke-TestCACreation @request

            Should -Invoke `
                -CommandName Initialize-ABCertificateRegistry `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

    #endregion

}