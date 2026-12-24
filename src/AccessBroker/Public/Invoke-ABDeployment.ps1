function Invoke-ABDeployment {

    <#
    .SYNOPSIS
        Deploys SSH certificate authentication to an AccessBroker inventory.

    .DESCRIPTION
        Validates inventory records and policy, prepares authorized
        validation certificates, deploys to eligible servers and
        returns one structured result per inventory record.

        Simulation does not contact remote servers or issue certificates.

    .PARAMETER InventoryPath
        Path to the CSV server inventory.

    .PARAMETER PolicyPath
        Path to the AccessBroker policy.

    .PARAMETER RuntimePath
        Optional AccessBroker runtime directory.

    .PARAMETER TransportMode
        Real or Simulated execution.

    .PARAMETER ValidationUserName
        Policy identity authorized to receive validation certificates.

    .PARAMETER ValidationAccount
        Existing non-privileged Linux account for certificate login.
        Defaults to ValidationUserName in real mode.

    .PARAMETER ValidationKeyPath
        Path to the validation private key. Its public key must exist
        beside it with the .pub extension.

    .PARAMETER KnownHostsPath
        Optional previously verified SSH known_hosts file.

    .EXAMPLE
        Invoke-ABDeployment -InventoryPath './Inventory.csv' `
            -PolicyPath './Policy.psd1' -WhatIf

    .EXAMPLE
        Invoke-ABDeployment -InventoryPath './Inventory.csv' `
            -PolicyPath './Policy.psd1' -TransportMode Simulated
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$InventoryPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath,

        [string]$RuntimePath,

        [ValidateSet('Real', 'Simulated')]
        [string]$TransportMode = 'Real',

        [Alias('ValidationUserId')]
        [string]$ValidationUserName,

        [ValidatePattern('\A[a-z_][a-z0-9_-]{0,31}\z')]
        [string]$ValidationAccount,

        [string]$ValidationKeyPath,

        [string]$KnownHostsPath,

        [ValidateSet('Ubuntu', 'AlmaLinux')]
        [string]$SimulatedPlatform = 'Ubuntu',

        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30,

        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds = 10
    )

    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false

    # Create consistent results for targets that cannot reach the worker.
    function Get-ABDeploymentOutcome {
        param (
            [object]$Target,
            [int]$RecordNumber,
            [string]$Status,
            [string]$Stage,
            [string]$Message
        )

        $timestamp = [datetime]::UtcNow.ToString('o')

        return [pscustomobject][ordered]@{
            RecordNumber              = $RecordNumber
            OperationId               = [guid]::NewGuid().ToString('N')
            Host                      = if ($Target) { $Target.Host }
            Port                      = if ($Target) { $Target.Port }
            Group                     = if ($Target) { $Target.Group }
            TransportMode             = $TransportMode
            Status                    = $Status
            Stage                     = $Stage
            BackupCreated             = $null
            ConfigurationValidated    = $null
            ReloadSucceeded           = $null
            CertificateLoginSucceeded = $null
            AdminConnectionVerified   = $null
            RollbackStatus            = 'NotRequired'
            CleanupSucceeded          = $null
            RecoveryConnectionClosed  = $null
            RecoveryControlPath       = $null
            ErrorMessage              = $Message
            StartedAtUtc              = $timestamp
            FinishedAtUtc             = $timestamp
            DurationMs                = 0
        }
    }

    # Validate global inputs without changing runtime or remote state.
    $policy = Import-ABPolicy -PolicyPath $PolicyPath

    $inventoryParams = @{
        InventoryPath = $InventoryPath
        PolicyPath    = $PolicyPath
        TransportMode = $TransportMode
        Detailed      = $true
    }

    $inventory = Import-ABInventory @inventoryParams

    $results = @{}
    $approvedTargets = [System.Collections.Generic.List[object]]::new()

    foreach ($invalid in $inventory.InvalidTargets) {

        $number = [int]$invalid.RecordNumber

        $results[$number] = Get-ABDeploymentOutcome `
            -RecordNumber $number `
            -Status 'Failed' `
            -Stage 'InventoryValidation' `
            -Message $invalid.ErrorMessage
    }

    $rowCount = (
        $inventory.ValidTargets.Count +
        $inventory.InvalidTargets.Count
    )

    $validIndex = 0

    # Resolve all confirmations before signing or remote execution.
    for ($number = 1; $number -le $rowCount; $number++) {

        if ($results.ContainsKey($number)) {
            continue
        }

        $target = $inventory.ValidTargets[$validIndex]
        $validIndex++

        if ($PSCmdlet.ShouldProcess(
            "$($target.Host):$($target.Port)",
            "Deploy SSH certificate authentication ($TransportMode)"
        )) {
            $approvedTargets.Add(
                [pscustomobject]@{
                    RecordNumber = $number
                    Target       = $target
                }
            )
        }
        else {
            $results[$number] = Get-ABDeploymentOutcome `
                -Target $target `
                -RecordNumber $number `
                -Status 'Skipped' `
                -Stage 'Confirmation'
        }
    }

    if ($approvedTargets.Count -eq 0) {

        foreach ($number in ($results.Keys | Sort-Object)) {
            $results[$number]
        }

        return
    }

    $paths = if ($PSBoundParameters.ContainsKey('RuntimePath')) {
        Get-ABRuntimePaths -RuntimePath $RuntimePath
    } else {
        Get-ABRuntimePaths
    }

    $transport = 'Fake'
    $workPath = $null
    $groupContexts = @{}

    if ($TransportMode -eq 'Real') {

        $transport = 'OpenSsh'

        if (-not ($IsMacOS -or $IsLinux)) {
            throw 'Real deployment requires Linux or macOS.'
        }

        if (
            [string]::IsNullOrWhiteSpace($ValidationUserName) -or
            [string]::IsNullOrWhiteSpace($ValidationKeyPath)
        ) {
            throw 'Real deployment requires a validation identity and key.'
        }

        if (-not $ValidationAccount) {
            $ValidationAccount = $ValidationUserName
        }

        if (
            $ValidationAccount -cnotmatch '\A[a-z_][a-z0-9_-]{0,31}\z' -or
            $ValidationAccount -eq 'root'
        ) {
            throw 'A non-privileged validation account is required.'
        }

        if ($policy.Users.Keys -cnotcontains $ValidationUserName) {
            throw 'Validation identity is not defined in the policy.'
        }

        $ValidationKeyPath = (
            Resolve-Path -LiteralPath $ValidationKeyPath
        ).Path

        $publicKeyPath = "$ValidationKeyPath.pub"
        $agentCertificatePath = "$ValidationKeyPath-cert.pub"

        if (
            -not [System.IO.File]::Exists($ValidationKeyPath) -or
            -not [System.IO.File]::Exists($publicKeyPath)
        ) {
            throw 'Validation key pair is incomplete.'
        }

        if (Get-Item -LiteralPath $agentCertificatePath `
                -Force -ErrorAction SilentlyContinue) {
            throw 'An existing companion certificate must not be overwritten.'
        }

        $fingerprint = Get-ABPublicKeyFingerprint `
            -PublicKeyPath $publicKeyPath

        $validationIdentity = $policy.Users[$ValidationUserName]

        if ($validationIdentity.PublicKeyFingerprints -cnotcontains $fingerprint) {
            throw 'Validation public key is not authorized by the policy.'
        }

        if (-not $KnownHostsPath) {
            $KnownHostsPath = $paths.KnownHostsPath
        }

        $KnownHostsPath = (
            Resolve-Path -LiteralPath $KnownHostsPath
        ).Path

        if (
            -not [System.IO.File]::Exists($KnownHostsPath) -or
            -not [System.IO.File]::Exists($paths.CAPublicKeyPath)
        ) {
            throw 'Trusted SSH prerequisites are missing.'
        }

        if (-not [System.IO.File]::Exists('/usr/bin/ssh-add')) {
            throw 'ssh-add is required for certificate authentication.'
        }
    }
    elseif ($PSBoundParameters.ContainsKey('KnownHostsPath')) {
        throw 'KnownHostsPath is not supported in simulation.'
    }

    $operationId = [guid]::NewGuid().ToString('N')

    try {

        # Verify logging is available before executing deployments.
        $null = Write-ABLogEvent `
            -OperationId $operationId `
            -Level Information `
            -Component Deployment `
            -EventType DeploymentStarted `
            -Message 'Deployment operation started.' `
            -TransportMode $TransportMode `
            -RuntimePath $paths.RootPath

        if ($transport -eq 'OpenSsh') {

            $null = Initialize-ABRuntime -RuntimePath $paths.RootPath

            $workPath = Join-Path $paths.ConfigPath "deployment-$operationId"

            $null = [System.IO.Directory]::CreateDirectory($workPath)

            [System.IO.File]::SetUnixFileMode(
                $workPath,
                [System.IO.UnixFileMode]448
            )
        }

        $groups = @(
            $approvedTargets |
                ForEach-Object { $_.Target.Group } |
                Sort-Object -Unique
        )

        # Prepare each group's validation context outside server workers.
        foreach ($group in $groups) {

            try {

                $accounts = $policy.ServerGroups[$group].Accounts

                if ($transport -eq 'Fake') {

                    $account = @(
                        $accounts.Keys | Where-Object {
                            $_ -cne 'root' -and
                            $_ -cmatch '\A[a-z_][a-z0-9_-]{0,31}\z'
                        } | Sort-Object
                    ) | Select-Object -First 1

                    if (-not $account) {
                        throw 'No suitable simulated validation account.'
                    }

                    $simulatedPath = Join-Path (
                        [System.IO.Path]::GetTempPath()
                    ) 'accessbroker-simulated'

                    $groupContexts[$group] = @{
                        CAPublicKeyPath   = "$simulatedPath/ca.pub"
                        PrincipalsPath    = "$simulatedPath/principals"
                        ValidationUser    = $account
                        ValidationKeyPath = "$simulatedPath/validation_key"
                        CertificatePath   = "$simulatedPath/validation-cert.pub"
                    }

                    continue
                }

                if ($accounts.Keys -cnotcontains $ValidationAccount) {
                    throw 'Validation account is not authorized for this group.'
                }

                $permissions = @(
                    $validationIdentity.Permissions |
                        Where-Object {
                            $_.Group -ceq $group -and
                            $accounts[$ValidationAccount] -ccontains $_.Principal
                        } |
                        Sort-Object Principal
                )

                if ($permissions.Count -eq 0) {
                    throw 'No authorized validation principal for this group.'
                }

                $permission = $permissions[0]

                $validity = [int][math]::Min(
                    60,
                    $permission.MaxValidityMinutes
                )

                $principalLines = @(
                    foreach ($account in ($accounts.Keys | Sort-Object)) {

                        if (
                            $account -eq 'root' -or
                            $account -cnotmatch '\A[a-z_][a-z0-9_-]{0,31}\z'
                        ) {
                            throw 'Unsupported Linux account in group policy.'
                        }

                        foreach ($principal in ($accounts[$account] | Sort-Object)) {
                            '{0} {1}' -f $account, $principal
                        }
                    }
                )

                $principalsPath = Join-Path $workPath (
                    '{0}.principals' -f [guid]::NewGuid().ToString('N')
                )

                [System.IO.File]::WriteAllText(
                    $principalsPath,
                    ($principalLines -join "`n") + "`n",
                    [System.Text.UTF8Encoding]::new($false)
                )

                [System.IO.File]::SetUnixFileMode(
                    $principalsPath,
                    [System.IO.UnixFileMode]384
                )

                $query = @{
                    RuntimePath = $paths.RootPath
                    UserName    = $ValidationUserName
                    Principal   = $permission.Principal
                    Group       = $group
                }

                $previousSerials = @(
                    Get-ABCertificate @query | ForEach-Object { $_.Serial }
                )

                $issueParams = @{
                    UserName        = $ValidationUserName
                    PublicKeyPath   = $publicKeyPath
                    Principal       = $permission.Principal
                    Group           = $group
                    ValidityMinutes = $validity
                    PolicyPath      = $PolicyPath
                    RuntimePath     = $paths.RootPath
                    Confirm         = $false
                }

                $null = New-ABCertificate @issueParams

                $records = @(
                    Get-ABCertificate @query -Status Active |
                        Where-Object {
                            $_.PublicKeyFingerprint -ceq $fingerprint -and
                            $previousSerials -notcontains $_.Serial
                        }
                )

                if ($records.Count -ne 1) {
                    throw 'Unable to identify the issued certificate.'
                }

                $certificatePath = [System.IO.Path]::GetFullPath(
                    [string]$records[0].CertificatePath,
                    $paths.RootPath
                )

                $certificateDirectory = (
                    $paths.CertificatesPath.TrimEnd(
                        [System.IO.Path]::DirectorySeparatorChar
                    ) + [System.IO.Path]::DirectorySeparatorChar
                )

                if (
                    -not $certificatePath.StartsWith(
                        $certificateDirectory,
                        [System.StringComparison]::Ordinal
                    ) -or
                    -not [System.IO.File]::Exists($certificatePath)
                ) {
                    throw 'Invalid issued certificate path.'
                }

                # Temporarily associate the public certificate with its key.
                # Never overwrite existing files or copy private keys.
                [System.IO.File]::Copy(
                    $certificatePath,
                    $agentCertificatePath,
                    $false
                )

                try {
                    & /usr/bin/ssh-add -C -t ($validity * 60) `
                        $ValidationKeyPath | Out-Host

                    $addExitCode = $LASTEXITCODE

                } finally {
                    Remove-Item -LiteralPath $agentCertificatePath `
                        -ErrorAction Stop
                }

                # Verify the exact certificate identity; ssh-add may return
                # a non-zero exit code even after adding the certificate.
                $certificateParts = (
                    Get-Content -LiteralPath $certificatePath -TotalCount 1
                ).Trim() -split '\s+'

                $certificateIdentity = '{0} {1}' -f (
                    $certificateParts[0],
                    $certificateParts[1]
                )

                $agentKeys = @(& /usr/bin/ssh-add -L)

                if ($LASTEXITCODE -ne 0) {
                    throw 'Unable to inspect the SSH agent.'
                }

                $loadedCertificates = @(
                    $agentKeys | Where-Object {
                        ($_.Trim() -split '\s+' |
                            Select-Object -First 2) -join ' ' -ceq
                            $certificateIdentity
                    }
                )

                if ($loadedCertificates.Count -ne 1) {
                    throw 'Validation certificate is unavailable in the SSH agent.'
                }

                if ($addExitCode -ne 0) {
                    Write-Verbose 'Certificate presence verified after ssh-add.'
                }

                $groupContexts[$group] = @{
                    CAPublicKeyPath   = $paths.CAPublicKeyPath
                    PrincipalsPath    = $principalsPath
                    ValidationUser    = $ValidationAccount
                    ValidationKeyPath = $ValidationKeyPath
                    CertificatePath   = $certificatePath
                }

            } catch {
                Write-Warning "Validation preparation failed for group '$group'."
            }
        }

        # Execute one server at a time using the existing secure worker.
        foreach ($entry in $approvedTargets) {

            $target = $entry.Target
            $number = $entry.RecordNumber

            if (-not $groupContexts.ContainsKey($target.Group)) {

                $results[$number] = Get-ABDeploymentOutcome `
                    -Target $target `
                    -RecordNumber $number `
                    -Status 'Failed' `
                    -Stage 'Preparation' `
                    -Message 'Group validation preparation failed.'

                continue
            }

            $workerParams = $groupContexts[$target.Group].Clone()

            $workerParams.Server = $target
            $workerParams.Transport = $transport
            $workerParams.TimeoutSeconds = $TimeoutSeconds
            $workerParams.ConnectTimeoutSeconds = $ConnectTimeoutSeconds
            $workerParams.Confirm = $false

            if ($transport -eq 'OpenSsh') {
                $workerParams.KnownHostsPath = $KnownHostsPath
            }
            else {
                $workerParams.SimulatedPlatform = $SimulatedPlatform
            }

            try {
                $workerResults = @(
                    Invoke-ABServerDeployment @workerParams
                )

                if ($workerResults.Count -ne 1) {
                    throw 'Unexpected worker result count.'
                }

                $result = $workerResults[0]

                $result | Add-Member `
                    -NotePropertyName RecordNumber `
                    -NotePropertyValue $number `
                    -Force

                $results[$number] = $result

            } catch {

                $failureStatus = if ($transport -eq 'OpenSsh') {
                    'RollbackFailed'
                } else {
                    'Failed'
                }

                $failure = Get-ABDeploymentOutcome `
                    -Target $target `
                    -RecordNumber $number `
                    -Status $failureStatus `
                    -Stage 'WorkerException' `
                    -Message 'Worker outcome could not be verified.'

                if ($transport -eq 'OpenSsh') {
                    $failure.RollbackStatus = 'Failed'
                }

                $results[$number] = $failure
            }
        }

    } finally {

        if ($workPath -and [System.IO.Directory]::Exists($workPath)) {

            try {
                Remove-Item -LiteralPath $workPath -Recurse -Force
            } catch {
                Write-Warning 'Unable to remove the deployment workspace.'
            }
        }
    }

    # Aggregate and log results in the parent execution context.
    foreach ($number in ($results.Keys | Sort-Object)) {

        $result = $results[$number]

        $level = switch ($result.Status) {
            'Succeeded' { 'Information' }
            'Skipped'   { 'Information' }
            'RolledBack' { 'Warning' }
            default     { 'Error' }
        }

        $logParams = @{
            OperationId   = $result.OperationId
            Level         = $level
            Component     = 'Deployment'
            EventType     = 'DeploymentResult'
            Message       = "Deployment ended with status $($result.Status)."
            TransportMode = $TransportMode
            RuntimePath   = $paths.RootPath
        }

        if ($result.Host) {
            $logParams.TargetHost = $result.Host
        }

        try {
            $null = Write-ABLogEvent @logParams

            $result | Add-Member `
                -NotePropertyName LogSucceeded `
                -NotePropertyValue $true `
                -Force

        } catch {
            Write-Warning 'Unable to write the deployment result log.'

            $result | Add-Member `
                -NotePropertyName LogSucceeded `
                -NotePropertyValue $false `
                -Force
        }

        $result
    }
}