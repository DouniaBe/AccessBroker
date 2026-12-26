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

    .PARAMETER ThrottleLimit
        Maximum number of concurrent deployment workers.
        Defaults to five.

    .PARAMETER SimulatedDelayMilliseconds
        Optional actual delay per simulated deployment transport action.

    .PARAMETER SimulatedFailureHosts
        Inventory host names for which the simulated apply action fails.
        Only supported in simulation mode.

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

        [ValidateRange(1, 32)]
        [int]$ThrottleLimit = 5,

        [ValidateRange(0, 1000)]
        [int]$SimulatedDelayMilliseconds = 0,

        [string[]]$SimulatedFailureHosts = @(),

        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 30,

        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds = 10
    )

    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false

    $operationId = [guid]::NewGuid().ToString('N')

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
            RunId                     = $operationId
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

    # Persist completed results only in the parent runspace.
    function Write-ABDeploymentOutcome {
        param ([pscustomobject]$Result)

        $Result | Add-Member `
            -NotePropertyName RunId `
            -NotePropertyValue $operationId `
            -Force

        $level = switch ($Result.Status) {
            'Succeeded' { 'Information' }
            'Skipped'   { 'Information' }
            'RolledBack' { 'Warning' }
            default     { 'Error' }
        }

        $messagePrefix = 'RecordNumber={0}; ResultId={1}' -f (
            $Result.RecordNumber,
            $Result.OperationId
        )

        $logParams = @{
            OperationId   = $operationId
            Level         = $level
            Component     = 'Deployment'
            EventType     = 'DeploymentResult'
            Message       = (
                '{0}; Status={1}; Stage={2}; RollbackStatus={3}' -f (
                    $messagePrefix,
                    $Result.Status,
                    $Result.Stage,
                    $Result.RollbackStatus
                )
            )
            TransportMode = $TransportMode
            RuntimePath   = $paths.RootPath
        }

        if ($Result.Host) {
            $logParams.TargetHost = $Result.Host
        }

        if (
            $Result.Stage -eq 'Preparation' -and
            $groupPreparationFailures.ContainsKey([string]$Result.Group)
        ) {

            $logParams.Message += '; Reason={0}' -f (
                $groupPreparationFailures[[string]$Result.Group]
            )
        }

        if ($Result.Stage -eq 'CertificateValidity') {

            $logParams.Message += '; Reason=Validation certificate expired before deployment started.'
        }

        $logSucceeded = $false

        try {
            $null = Write-ABLogEvent @logParams

            # Record the configuration outcome reported by the worker.
            if (
                $null -ne $Result.ConfigurationValidated -or
                $null -ne $Result.ReloadSucceeded
            ) {
                $logParams.EventType = 'DeploymentConfiguration'

                $logParams.Level = if (
                    $Result.ConfigurationValidated -and
                    $Result.ReloadSucceeded
                ) {
                    'Information'
                } else {
                    'Warning'
                }

                $logParams.Message = (
                    '{0}; BackupCreated={1}; ConfigurationValidated={2}; ReloadSucceeded={3}' -f (
                        $messagePrefix,
                        ($Result.BackupCreated ?? 'Unknown'),
                        ($Result.ConfigurationValidated ?? 'Unknown'),
                        ($Result.ReloadSucceeded ?? 'Unknown')
                    )
                )

                $null = Write-ABLogEvent @logParams
            }

            # Report recovery outcomes without exposing SSH diagnostics.
            if ($Result.RollbackStatus -in @('Succeeded', 'Failed')) {

                $logParams.EventType = 'DeploymentRollback'

                $logParams.Level = if (
                    $Result.RollbackStatus -eq 'Succeeded'
                ) {
                    'Warning'
                } else {
                    'Error'
                }

                $logParams.Message = (
                    '{0}; RollbackStatus={1}; Stage={2}' -f (
                        $messagePrefix,
                        $Result.RollbackStatus,
                        $Result.Stage
                    )
                )

                $null = Write-ABLogEvent @logParams
            }

            $logSucceeded = $true
        }
        catch {
            Write-Warning 'Unable to persist all deployment result events.'
        }

        $Result | Add-Member `
            -NotePropertyName LogSucceeded `
            -NotePropertyValue $logSucceeded `
            -Force
    }

    # Aggregate and log one worker outcome.
    function Complete-ABWorkerOutcome {
        param (
            [object]$Entry,
            [object]$Outcome
        )

        $number = [int]$Entry.RecordNumber

        if ($results.ContainsKey($number)) {
            return
        }

        if ($null -ne $Outcome -and $null -ne $Outcome.Result) {

            $result = $Outcome.Result

            $result | Add-Member `
                -NotePropertyName RecordNumber `
                -NotePropertyValue $number `
                -Force
        }
        else {
            $workerStarted = (
                $null -eq $Outcome -or $Outcome.WorkerStarted
            )

            $failureStatus = if (
                $transport -eq 'OpenSsh' -and $workerStarted
            ) {
                'RollbackFailed'
            } else {
                'Failed'
            }

            $failureStage = if ($workerStarted) {
                'WorkerException'
            } else {
                'WorkerInitialization'
            }

            $result = Get-ABDeploymentOutcome `
                -Target $Entry.Target `
                -RecordNumber $number `
                -Status $failureStatus `
                -Stage $failureStage `
                -Message 'Worker outcome could not be verified.'

            if ($failureStatus -eq 'RollbackFailed') {
                $result.RollbackStatus = 'Failed'
            }
        }

        $results[$number] = $result

        Write-ABDeploymentOutcome -Result $result
    }

    # Reject simulation-only options before any real execution.
    if (
        $TransportMode -eq 'Real' -and (
            $PSBoundParameters.ContainsKey('SimulatedDelayMilliseconds') -or
            $PSBoundParameters.ContainsKey('SimulatedFailureHosts')
        )
    ) {
        throw 'Simulation options are not supported in real mode.'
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

    $validHosts = @(
        $inventory.ValidTargets | ForEach-Object { $_.Host }
    )

    foreach ($failureHost in $SimulatedFailureHosts) {
        if ($validHosts -notcontains $failureHost) {
            throw 'Simulated failure host is not a valid inventory target.'
        }
    }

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
    $groupPreparationFailures = @{}
    $ownedAgentCertificates = [System.Collections.Generic.List[object]]::new()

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
            throw 'A companion certificate already exists. The validation key may be in use by another deployment.'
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

    $manifestPath = (
        Resolve-Path -LiteralPath (
            Join-Path $MyInvocation.MyCommand.Module.ModuleBase `
                'AccessBroker.psd1'
        )
    ).Path



    try {

        # Verify logging is available before executing deployments.
        $null = Write-ABLogEvent `
            -OperationId $operationId `
            -Level Information `
            -Component Deployment `
            -EventType DeploymentStarted `
            -Message "Deployment started. ThrottleLimit=$ThrottleLimit; Records=$rowCount." `
            -TransportMode $TransportMode `
            -RuntimePath $paths.RootPath

        # Log invalid and skipped records before launching workers.
        foreach ($number in ($results.Keys | Sort-Object)) {
            Write-ABDeploymentOutcome -Result $results[$number]
        }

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

            $preparationFailure = 'Group validation preparation failed.'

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

                $preparationFailure = 'Validation account or principal is not authorized.'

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

                $preparationFailure = 'Unable to prepare validation principals.'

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

                $preparationFailure = 'Certificate issuance failed.'

                $issueParams = @{
                    UserName        = $ValidationUserName
                    PublicKeyPath   = $publicKeyPath
                    Principal       = $permission.Principal
                    Group           = $group
                    ValidityMinutes = $validity
                    PolicyPath      = $PolicyPath
                    RuntimePath     = $paths.RootPath
                    Confirm         = $false
                    ErrorAction     = 'Stop'
                }

                $issued = @(New-ABCertificate @issueParams)

                $preparationFailure = 'The issued certificate result is invalid.'

                if (
                    $issued.Count -ne 1 -or
                    $null -eq $issued[0]
                ) {

                    throw 'Unexpected certificate issuance result.'
                }

                $issuedCertificate = $issued[0]
                $now = [datetimeoffset]::UtcNow

                if (
                    $issuedCertificate.Serial -le 0 -or
                    $issuedCertificate.UserName -cne $ValidationUserName -or
                    $issuedCertificate.Principal -cne $permission.Principal -or
                    $issuedCertificate.Group -cne $group -or
                    $issuedCertificate.PublicKeyFingerprint -cne $fingerprint -or
                    [string]::IsNullOrWhiteSpace($issuedCertificate.CertificatePath) -or
                    $null -eq $issuedCertificate.ValidFromUtc -or
                    $null -eq $issuedCertificate.ValidToUtc -or
                    [datetimeoffset]$issuedCertificate.ValidFromUtc -gt $now -or
                    [datetimeoffset]$issuedCertificate.ValidToUtc -le $now
                ) {

                    throw 'Issued certificate metadata does not match the request.'
                }

                $preparationFailure = 'Invalid issued certificate path.'

                $certificatePath = [System.IO.Path]::GetFullPath(
                    [string]$issuedCertificate.CertificatePath,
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

                $preparationFailure = 'Invalid issued certificate identity.'

                $certificateParts = (
                    Get-Content -LiteralPath $certificatePath -TotalCount 1
                ).Trim() -split '\s+'

                if (
                    $certificateParts.Count -lt 2 -or
                    $certificateParts[0] -cnotmatch '-cert-v01@openssh\.com$' -or
                    $certificateParts[1] -cnotmatch '^[A-Za-z0-9+/]+={0,2}$'
                ) {

                    throw 'Unexpected certificate identity format.'
                }

                $certificateIdentity = '{0} {1}' -f (
                    $certificateParts[0],
                    $certificateParts[1]
                )

                # Inspect the agent before modifying it.

                $preparationFailure = 'Unable to inspect the SSH agent.'

                $agentBefore = Invoke-ABDeploymentAgent -Action List

                $existingCount = @(
                    $agentBefore.Identities | Where-Object {
                        $_ -ceq $certificateIdentity
                    }
                ).Count

                if ($existingCount -gt 1) {

                    throw 'Unexpected duplicate certificate identity.'
                }

                if ($existingCount -eq 0) {

                    $preparationFailure = 'Unable to associate the validation certificate. The validation key may already be in use.'

                    # Never overwrite an existing companion certificate.

                    [System.IO.File]::Copy(
                        $certificatePath,
                        $agentCertificatePath,
                        $false
                    )

                    try {

                        # Register ownership before attempting ssh-add.
                        # The command can fail after modifying the agent.

                        $ownedAgentCertificates.Add(
                            [pscustomobject]@{
                                Path     = $certificatePath
                                Identity = $certificateIdentity
                            }
                        )

                        $preparationFailure = 'Unable to load the validation certificate into the SSH agent.'

                        $addResult = Invoke-ABDeploymentAgent `
                            -Action Add `
                            -Path $ValidationKeyPath `
                            -LifetimeSeconds ($validity * 60)

                    } finally {

                        try {

                            Remove-Item `
                                -LiteralPath $agentCertificatePath `
                                -ErrorAction Stop

                        } catch {

                            $preparationFailure = 'Unable to remove the temporary companion certificate.'

                            throw
                        }
                    }

                    $preparationFailure = 'Unable to verify the validation certificate in the SSH agent.'

                    $agentAfter = Invoke-ABDeploymentAgent -Action List

                    $loadedCertificates = @(
                        $agentAfter.Identities | Where-Object {
                            $_ -ceq $certificateIdentity
                        }
                    )

                    if ($loadedCertificates.Count -ne 1) {

                        throw 'Validation certificate is unavailable in the SSH agent.'
                    }

                    if ($addResult.ExitCode -ne 0) {

                        Write-Verbose 'Certificate presence verified after ssh-add.'
                    }
                }

                # A pre-existing agent identity is never owned by this run.

                $groupContexts[$group] = @{
                    CAPublicKeyPath   = $paths.CAPublicKeyPath
                    PrincipalsPath    = $principalsPath
                    ValidationUser    = $ValidationAccount
                    ValidationKeyPath = $ValidationKeyPath
                    CertificatePath   = $certificatePath
                    CertificateValidToUtc = [datetimeoffset]$issuedCertificate.ValidToUtc
                }

            } catch {
                $groupPreparationFailures[$group] = $preparationFailure

                Write-Warning (
                    "Validation preparation failed for group '$group': $preparationFailure"
                )
            }
        }

        # Prepare independent worker parameters in the parent runspace.
        $workItems = [System.Collections.Generic.List[object]]::new()

        foreach ($entry in $approvedTargets) {

            $target = $entry.Target
            $number = $entry.RecordNumber

            if (-not $groupContexts.ContainsKey($target.Group)) {
                $results[$number] = Get-ABDeploymentOutcome `
                    -Target $target `
                    -RecordNumber $number `
                    -Status 'Failed' `
                    -Stage 'Preparation' `
                    -Message (
                        $groupPreparationFailures[$target.Group] ??
                        'Group validation preparation failed.'
                    )

                Write-ABDeploymentOutcome -Result $results[$number]

                continue
            }

            $workerParams = $groupContexts[$target.Group].Clone()

            $workerParams.Server = $target
            $workerParams.Transport = $transport
            $workerParams.TimeoutSeconds = $TimeoutSeconds
            $workerParams.ConnectTimeoutSeconds = $ConnectTimeoutSeconds
            $workerParams.Confirm = $false
            $workerParams.ErrorAction = 'Stop'

            if ($transport -eq 'OpenSsh') {
                $workerParams.KnownHostsPath = $KnownHostsPath
            }
            else {
                $workerParams.SimulatedPlatform = $SimulatedPlatform

                if ($SimulatedDelayMilliseconds -gt 0) {
                    $workerParams.SimulatedDelayMilliseconds = $SimulatedDelayMilliseconds
                }

                if ($SimulatedFailureHosts -contains $target.Host) {
                    $workerParams.SimulateApplyFailure = $true
                }
            }

            $workItems.Add(
                [pscustomobject]@{
                    RecordNumber = $number
                    Target       = $target
                    WorkerParams = $workerParams
                }
            )
        }

        # Each worker imports the module in its own runspace.


        try {
            $workItems |
                ForEach-Object -Parallel {

                    $ErrorActionPreference = 'Stop'

                    $entry = $_
                    $workerStarted = $false
                    $workerResult = $null

                    try {
                        $workerModule = Import-Module `
                            -Name $using:manifestPath `
                            -PassThru `
                            -ErrorAction Stop

                        if (@($workerModule).Count -ne 1) {
                            throw 'Unable to initialize deployment worker.'
                        }

                        $workerStarted = $true
                        $parameters = $entry.WorkerParams

                        $workerResults = @(
                            & $workerModule {
                                param ($parameters)

                                Invoke-ABServerDeployment @parameters
                            } $parameters
                        )

                        if ($workerResults.Count -ne 1) {
                            throw 'Unexpected worker result count.'
                        }

                        if ($null -eq $workerResults[0]) {
                            throw 'Empty worker result.'
                        }

                        $workerResult = $workerResults[0]
                    }
                    catch {
                        $workerResult = $null
                    }

                    [pscustomobject]@{
                        RecordNumber  = $entry.RecordNumber
                        Target        = $entry.Target
                        WorkerStarted = $workerStarted
                        Result        = $workerResult
                    }

                } -ThrottleLimit $ThrottleLimit |

                ForEach-Object {
                    Complete-ABWorkerOutcome -Entry $_ -Outcome $_
                }
        }
        catch {
            Write-Warning 'Parallel worker execution could not be completed.'
        }

        # Missing outcomes must never be treated as successful.
        foreach ($entry in $workItems) {
            if (-not $results.ContainsKey([int]$entry.RecordNumber)) {
                Complete-ABWorkerOutcome -Entry $entry -Outcome $null
            }
        }

    } finally {

        foreach ($ownedCertificate in $ownedAgentCertificates) {

            try {

                $agentState = Invoke-ABDeploymentAgent -Action List

                if ($agentState.Identities -cnotcontains $ownedCertificate.Identity) {

                    continue
                }

                # Verify that the certificate file still describes
                # the same identity before requesting removal.

                $currentParts = (
                    Get-Content -LiteralPath $ownedCertificate.Path -TotalCount 1
                ).Trim() -split '\s+'

                if (
                    $currentParts.Count -lt 2 -or
                    ('{0} {1}' -f $currentParts[0], $currentParts[1]) -cne
                        $ownedCertificate.Identity
                ) {

                    throw 'Owned certificate identity has changed.'
                }

                $null = Invoke-ABDeploymentAgent `
                    -Action Remove `
                    -Path $ownedCertificate.Path

                $agentState = Invoke-ABDeploymentAgent -Action List

                if ($agentState.Identities -ccontains $ownedCertificate.Identity) {

                    throw 'Owned certificate remains present in the SSH agent.'
                }

            } catch {

                Write-Warning `
                    -Message 'Unable to remove a validation certificate loaded by this deployment.' `
                    -WarningAction Continue
            }
        }

        if ($workPath -and [System.IO.Directory]::Exists($workPath)) {

            try {
                Remove-Item -LiteralPath $workPath -Recurse -Force
            } catch {
                Write-Warning 'Unable to remove the deployment workspace.'
            }
        }
    }

    try {
        $null = Write-ABLogEvent `
            -OperationId $operationId `
            -Level Information `
            -Component Deployment `
            -EventType DeploymentFinished `
            -Message "Deployment processing finished. Results=$($results.Count); Records=$rowCount." `
            -TransportMode $TransportMode `
            -RuntimePath $paths.RootPath
    }
    catch {
        Write-Warning 'Unable to write the deployment completion event.'
    }

    # Preserve the original inventory record order.
    foreach ($number in ($results.Keys | Sort-Object)) {
        $results[$number]
    }
}