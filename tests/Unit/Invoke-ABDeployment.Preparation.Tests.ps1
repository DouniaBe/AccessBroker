Describe 'Invoke-ABDeployment certificate preparation' -Skip:(-not ($IsMacOS -or $IsLinux)) {

    BeforeAll {

        $projectRoot = (
            Resolve-Path (Join-Path $PSScriptRoot '../..')
        ).Path

        $manifest = Join-Path `
            $projectRoot `
            'src/AccessBroker/AccessBroker.psd1'

        $script:preparationModule = Import-Module `
            -Name $manifest `
            -Force `
            -PassThru `
            -ErrorAction Stop
    }

    BeforeEach {

        $root = Join-Path $TestDrive (
            'preparation-' + [guid]::NewGuid().ToString('N')
        )

        $runtime = Join-Path $root 'runtime'
        $config = Join-Path $runtime 'config'
        $certificates = Join-Path $runtime 'certificates'

        foreach ($directory in @(
            $root
            $runtime
            $config
            $certificates
        )) {
            $null = [System.IO.Directory]::CreateDirectory(
                $directory
            )
        }

        $script:prepKey = Join-Path $root 'validation_key'
        $script:prepCompanion = "$script:prepKey-cert.pub"
        $script:prepCertificate = Join-Path $certificates 'issued.pub'

        $knownHosts = Join-Path $root 'known_hosts'
        $caPublicKey = Join-Path $root 'ca.pub'
        $inventory = Join-Path $root 'Inventory.csv'
        $policy = Join-Path $root 'Policy.psd1'

        foreach ($file in @(
            $script:prepKey
            "$script:prepKey.pub"
            $knownHosts
            $caPublicKey
            $inventory
            $policy
        )) {
            [System.IO.File]::WriteAllText(
                $file,
                'Synthetic fixture only.'
            )
        }

        $script:prepFingerprint = 'SHA256:synthetic-fingerprint'

        $script:prepIdentity = (
            'ssh-ed25519-cert-v01@openssh.com Y2VydGlmaWNhdGU='
        )

        $script:prepBaseline = @(
            'ssh-ed25519 cGxhaW4='
            'ssh-ed25519-cert-v01@openssh.com b3RoZXI='
        )

        [System.IO.File]::WriteAllText(
            $script:prepCertificate,
            $script:prepIdentity + "`n"
        )

        $script:prepAgent = @{
            Identities = [System.Collections.Generic.List[string]]::new()
            ThrowAfterAdd = $false
        }

        foreach ($identity in $script:prepBaseline) {
            $script:prepAgent.Identities.Add($identity)
        }

        $script:prepPaths = [pscustomobject]@{
            RootPath         = $runtime
            ConfigPath       = $config
            CertificatesPath = $certificates
            CAPublicKeyPath  = $caPublicKey
            KnownHostsPath   = $knownHosts
        }

        $script:prepParams = @{
            InventoryPath      = $inventory
            PolicyPath         = $policy
            RuntimePath        = $runtime
            TransportMode      = 'Real'
            ValidationUserName = 'abtest'
            ValidationAccount  = 'abtest'
            ValidationKeyPath  = $script:prepKey
            KnownHostsPath     = $knownHosts
            Confirm            = $false
            ErrorAction        = 'Stop'
        }

        $script:prepIssued = [pscustomobject]@{
            Serial               = 42
            UserName             = 'abtest'
            Principal            = 'team-a'
            Group                = 'group-a'
            PublicKeyFingerprint = $script:prepFingerprint
            CertificatePath      = $script:prepCertificate
            ValidFromUtc         = [datetimeoffset]::UtcNow.AddMinutes(-1)
            ValidToUtc           = [datetimeoffset]::UtcNow.AddMinutes(30)
        }

        Mock Import-ABPolicy -ModuleName AccessBroker {
            @{
                Users = @{
                    abtest = @{
                        PublicKeyFingerprints = @(
                            $script:prepFingerprint
                        )
                        Permissions = @(
                            @{
                                Group              = 'group-a'
                                Principal          = 'team-a'
                                MaxValidityMinutes = 30
                            }
                        )
                    }
                }
                ServerGroups = @{
                    'group-a' = @{
                        Accounts = @{
                            abtest = @('team-a')
                        }
                    }
                }
            }
        }

        Mock Import-ABInventory -ModuleName AccessBroker {
            [pscustomobject]@{
                ValidTargets = @(
                    [pscustomobject]@{
                        Host      = 'server-a.example.invalid'
                        Port      = 22
                        AdminUser = 'abadmin'
                        KeyPath   = $script:prepKey
                        Group     = 'group-a'
                    }
                )
                InvalidTargets = @()
            }
        }

        Mock Get-ABRuntimePaths -ModuleName AccessBroker {
            $script:prepPaths
        }

        Mock Initialize-ABRuntime -ModuleName AccessBroker {}

        Mock Write-ABLogEvent -ModuleName AccessBroker {}

        Mock Get-ABPublicKeyFingerprint -ModuleName AccessBroker {
            $script:prepFingerprint
        }

        Mock New-ABCertificate -ModuleName AccessBroker {
            $script:prepIssued
        }

        Mock Get-ABCertificate -ModuleName AccessBroker {
            throw 'Unexpected certificate registry lookup.'
        }

        Mock Invoke-ABNativeProcess -ModuleName AccessBroker {
            throw 'Unexpected native process during unit testing.'
        }

        Mock Invoke-ABDeploymentAgent -ModuleName AccessBroker {

            switch ($Action) {

                'List' {
                    [pscustomobject]@{
                        ExitCode   = 0
                        Identities = @(
                            $script:prepAgent.Identities.ToArray()
                        )
                    }
                }

                'Add' {

                    $companionIdentity = (
                        [System.IO.File]::ReadAllText(
                            "$Path-cert.pub"
                        )
                    ).Trim()

                    if ($companionIdentity -cne $script:prepIdentity) {
                        throw 'Unexpected companion certificate.'
                    }

                    $script:prepAgent.Identities.Add(
                        $companionIdentity
                    )

                    if ($script:prepAgent.ThrowAfterAdd) {
                        throw 'Synthetic failure after loading certificate.'
                    }

                    [pscustomobject]@{
                        ExitCode   = 0
                        Identities = @()
                    }
                }

                'Remove' {

                    $identity = (
                        [System.IO.File]::ReadAllText($Path)
                    ).Trim()

                    $null = $script:prepAgent.Identities.Remove(
                        $identity
                    )

                    [pscustomobject]@{
                        ExitCode   = 0
                        Identities = @()
                    }
                }
            }
        }

        # Preserve ordinary pipeline processing.
        Mock ForEach-Object -ModuleName AccessBroker {

            Microsoft.PowerShell.Core\ForEach-Object `
                -InputObject $InputObject `
                -Process $Process
        }

        # Stop real-mode workers before any remote connection.
        Mock ForEach-Object -ModuleName AccessBroker `
            -ParameterFilter {
                $null -ne $Parallel
            } `
            -MockWith {
                throw 'Synthetic worker interruption.'
            }
    }

    AfterAll {

        if ($script:preparationModule) {
            Remove-Module -ModuleInfo $script:preparationModule
        }
    }

    It 'Uses the certificate returned by issuance directly' {

        $results = @(Invoke-ABDeployment @prepParams)

        $results.Count | Should -Be 1
        $results[0].Stage | Should -BeExactly 'WorkerException'

        Should -Invoke New-ABCertificate `
            -ModuleName AccessBroker `
            -Times 1 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $UserName -eq 'abtest' -and
                $Group -eq 'group-a' -and
                $Principal -eq 'team-a' -and
                $ValidityMinutes -eq 30
            }

        Should -Invoke ForEach-Object `
            -ModuleName AccessBroker `
            -Times 1 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $null -ne $Parallel -and
                $InputObject.WorkerParams.CertificateValidToUtc -eq
                    $script:prepIssued.ValidToUtc
            }

        Should -Invoke Get-ABCertificate `
            -ModuleName AccessBroker `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke Invoke-ABDeploymentAgent `
            -ModuleName AccessBroker `
            -Times 1 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $Action -eq 'Add'
            }
    }

    It 'Removes its own certificate while preserving existing identities' {

        $results = @(Invoke-ABDeployment @prepParams)

        $results.Count | Should -Be 1
        $results[0].Stage | Should -BeExactly 'WorkerException'

        $script:prepAgent.Identities.Count | Should -Be 2

        foreach ($identity in $script:prepBaseline) {
            $script:prepAgent.Identities |
                Should -Contain $identity
        }

        $script:prepAgent.Identities |
            Should -Not -Contain $script:prepIdentity

        Test-Path -LiteralPath $script:prepCompanion |
            Should -BeFalse

        Test-Path -LiteralPath $script:prepCertificate |
            Should -BeTrue

        Should -Invoke Invoke-ABDeploymentAgent `
            -ModuleName AccessBroker `
            -Times 1 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $Action -eq 'Remove' -and
                $Path -eq $script:prepCertificate
            }
    }

    It 'Preserves a certificate that was already loaded' {

        $script:prepAgent.Identities.Add(
            $script:prepIdentity
        )

        $results = @(Invoke-ABDeployment @prepParams)

        $results.Count | Should -Be 1
        $results[0].Stage | Should -BeExactly 'WorkerException'

        $script:prepAgent.Identities.Count | Should -Be 3

        $script:prepAgent.Identities |
            Should -Contain $script:prepIdentity

        Should -Invoke Invoke-ABDeploymentAgent `
            -ModuleName AccessBroker `
            -Times 0 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $Action -in @('Add', 'Remove')
            }
    }

    It 'Cleans up when loading fails after modifying the agent' {

        $script:prepAgent.ThrowAfterAdd = $true

        $results = @(Invoke-ABDeployment @prepParams)

        $results.Count | Should -Be 1
        $results[0].Status | Should -BeExactly 'Failed'
        $results[0].Stage | Should -BeExactly 'Preparation'

        $results[0].ErrorMessage |
            Should -BeExactly `
                'Unable to load the validation certificate into the SSH agent.'

        $script:prepAgent.Identities.Count | Should -Be 2

        foreach ($identity in $script:prepBaseline) {
            $script:prepAgent.Identities |
                Should -Contain $identity
        }

        $script:prepAgent.Identities |
            Should -Not -Contain $script:prepIdentity

        Test-Path -LiteralPath $script:prepCompanion |
            Should -BeFalse

        Should -Invoke Invoke-ABDeploymentAgent `
            -ModuleName AccessBroker `
            -Times 1 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $Action -eq 'Remove'
            }
    }

    It 'Rejects certificate metadata that does not match the request' {

        $script:prepIssued.Group = 'wrong-group'

        $results = @(Invoke-ABDeployment @prepParams)

        $results.Count | Should -Be 1
        $results[0].Status | Should -BeExactly 'Failed'
        $results[0].Stage | Should -BeExactly 'Preparation'

        $results[0].ErrorMessage |
            Should -BeExactly 'The issued certificate result is invalid.'

        Should -Invoke Invoke-ABDeploymentAgent `
            -ModuleName AccessBroker `
            -Times 0 `
            -Exactly `
            -Scope It
    }

    It 'Reports a controlled issuance error without leaking diagnostics' {

        Mock New-ABCertificate -ModuleName AccessBroker {
            throw 'synthetic-sensitive-diagnostic'
        }

        $results = @(Invoke-ABDeployment @prepParams)

        $results.Count | Should -Be 1
        $results[0].Status | Should -BeExactly 'Failed'
        $results[0].Stage | Should -BeExactly 'Preparation'

        $results[0].ErrorMessage |
            Should -BeExactly 'Certificate issuance failed.'

        Should -Invoke Write-ABLogEvent `
            -ModuleName AccessBroker `
            -Times 1 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $EventType -eq 'DeploymentResult' -and
                $Message -match 'Reason=Certificate issuance failed'
            }

        Should -Invoke Write-ABLogEvent `
            -ModuleName AccessBroker `
            -Times 0 `
            -Exactly `
            -Scope It `
            -ParameterFilter {
                $Message -match 'synthetic-sensitive-diagnostic'
            }
    }

    It 'Refuses to overwrite a pre-existing companion certificate' {

        [System.IO.File]::WriteAllText(
            $script:prepCompanion,
            'Existing certificate fixture.'
        )

        {
            Invoke-ABDeployment @prepParams
        } | Should -Throw '*companion certificate already exists*'

        Get-Content -LiteralPath $script:prepCompanion -Raw |
            Should -BeExactly 'Existing certificate fixture.'

        Should -Invoke New-ABCertificate `
            -ModuleName AccessBroker `
            -Times 0 `
            -Exactly `
            -Scope It

        Should -Invoke Invoke-ABDeploymentAgent `
            -ModuleName AccessBroker `
            -Times 0 `
            -Exactly `
            -Scope It
    }


    Context 'Worker certificate validity' {

        BeforeEach {

            $principalsPath = Join-Path `
                $script:prepPaths.ConfigPath `
                'principals'

            [System.IO.File]::WriteAllText(
                $principalsPath,
                "abtest team-a`n"
            )

            $script:workerValidityParams = @{
                Server = [pscustomobject]@{
                    Host      = 'server-a.example.invalid'
                    Port      = 22
                    AdminUser = 'abadmin'
                    KeyPath   = $script:prepKey
                    Group     = 'group-a'
                }
                Transport         = 'OpenSsh'
                KnownHostsPath    = $script:prepPaths.KnownHostsPath
                CAPublicKeyPath   = $script:prepPaths.CAPublicKeyPath
                PrincipalsPath    = $principalsPath
                ValidationUser    = 'abtest'
                ValidationKeyPath = $script:prepKey
                CertificatePath   = $script:prepCertificate
                Confirm           = $false
                ErrorAction       = 'Stop'
            }

            Mock Get-ABServerPlatform -ModuleName AccessBroker {
                [pscustomobject]@{
                    Success = $false
                }
            }

            Mock Test-ABSudoAccess -ModuleName AccessBroker {
                throw 'Unexpected sudo validation.'
            }

            Mock Invoke-ABTransport -ModuleName AccessBroker {
                throw 'Unexpected transport execution.'
            }
        }

        It 'Rejects an expired certificate before contacting the server' {

            $params = $script:workerValidityParams.Clone()

            $params.CertificateValidToUtc = (
                [datetimeoffset]::UtcNow.AddMinutes(-5)
            )

            $result = & $script:preparationModule {

                param($Parameters)

                Invoke-ABServerDeployment @Parameters

            } $params

            $result.Status | Should -BeExactly 'Failed'

            $result.Stage |
                Should -BeExactly 'CertificateValidity'

            $result.ErrorMessage |
                Should -BeExactly 'Validation certificate expired before deployment started.'

            $result.RollbackStatus |
                Should -BeExactly 'NotRequired'

            $result.BackupCreated |
                Should -BeNullOrEmpty

            $result.CertificateLoginSucceeded |
                Should -BeNullOrEmpty

            $result.FinishedAtUtc |
                Should -Not -BeNullOrEmpty

            Should -Invoke Get-ABServerPlatform `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Test-ABSudoAccess `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABTransport `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }

        It 'Continues to platform validation with a valid certificate' {

            $params = $script:workerValidityParams.Clone()

            $params.CertificateValidToUtc = (
                [datetimeoffset]::UtcNow.AddMinutes(30)
            )

            $result = & $script:preparationModule {

                param($Parameters)

                Invoke-ABServerDeployment @Parameters

            } $params

            # Platform validation deliberately fails through the mock.

            $result.Status | Should -BeExactly 'Failed'

            $result.Stage |
                Should -BeExactly 'PlatformValidation'

            $result.RollbackStatus |
                Should -BeExactly 'NotRequired'

            Should -Invoke Get-ABServerPlatform `
                -ModuleName AccessBroker `
                -Times 1 `
                -Exactly `
                -Scope It

            Should -Invoke Invoke-ABTransport `
                -ModuleName AccessBroker `
                -Times 0 `
                -Exactly `
                -Scope It
        }
    }

}
