function Register-ABHostKey {

    <#
    .SYNOPSIS
        Registers an independently verified SSH host key.

    .DESCRIPTION
        Retrieves and verifies a server host key before storing
        it in the AccessBroker known_hosts file.

        Existing matching registrations are preserved.
        Conflicting host keys and duplicate endpoint records
        are rejected instead of being overwritten.

        Uses a persistent exclusive lock and a temporary file
        in the same directory to protect trust store updates.

        Requires initialized runtime storage on Linux or macOS.

        The known_hosts file is reserved for AccessBroker-managed
        literal endpoint records. Hashed hosts, wildcard entries,
        multiple host aliases and special markers are unsupported.

        The runtime directory and its ancestors must be trusted.
        Concurrent AccessBroker writers must use the same lock.

        This function does not modify remote servers.

    .PARAMETER Server
        A validated inventory server object.

    .PARAMETER ExpectedFingerprint
        An independently verified OpenSSH SHA256 fingerprint.

    .PARAMETER RuntimePath
        The initialized AccessBroker runtime directory.

    .PARAMETER KeyType
        The requested SSH host key algorithm.

    .PARAMETER TimeoutSeconds
        The host key retrieval timeout.

    .PARAMETER LockTimeoutSeconds
        The maximum time to wait for an unavailable lock.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        $registrationParams = @{
            Server              = $server
            ExpectedFingerprint = $trustedFingerprint
            RuntimePath         = $runtimePath
        }

        Register-ABHostKey @registrationParams

    .EXAMPLE
        Register-ABHostKey @registrationParams -WhatIf

        Displays the intended operation without retrieving
        or registering a host key.
    #>

    [CmdletBinding(
        SupportsShouldProcess,
        ConfirmImpact = 'Medium'
    )]
    [OutputType([pscustomobject])]
    param (

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscustomobject]$Server,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ExpectedFingerprint,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$RuntimePath = (
            Join-Path $HOME '.accessbroker'
        ),

        [Parameter()]
        [ValidateSet('ed25519', 'rsa', 'ecdsa')]
        [string]$KeyType = 'ed25519',

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$TimeoutSeconds = 15,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$LockTimeoutSeconds = 10

    )

    #region Local validation helpers

    function Get-ABHostTrustFile {

        [CmdletBinding()]
        [OutputType([System.IO.FileInfo])]
        param (

            [Parameter(Mandatory)]
            [string]$FilePath,

            [Parameter(Mandatory)]
            [string]$TestExecutable,

            [Parameter(Mandatory)]
            [System.IO.UnixFileMode]$RequiredMode

        )

        $fileInfo = [System.IO.FileInfo]::new(
            $FilePath
        )

        # Detect symbolic links before checking existence.
        # This also rejects links with missing targets.

        if ($null -ne $fileInfo.LinkTarget) {

            throw 'Host trust files must not be symbolic links.'

        }

        try {

            $item = Get-Item `
                -LiteralPath $FilePath `
                -Force `
                -ErrorAction Stop

        }
        catch [System.Management.Automation.ItemNotFoundException] {

            return

        }

        if (
            $item -isnot [System.IO.FileInfo] -or
            ($item.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint)
        ) {

            throw 'Host trust storage must contain regular files.'

        }

        # Check the native file type before opening the file.
        # FileInfo alone is not sufficient to reject special
        # Unix files such as named pipes.

        $PSNativeCommandUseErrorActionPreference = $false

        $null = & $TestExecutable '-f' $FilePath

        if ($LASTEXITCODE -ne 0) {

            throw 'Host trust storage must contain regular files.'

        }

        # Require ownership by the effective user.

        $null = & $TestExecutable '-O' $FilePath

        if ($LASTEXITCODE -ne 0) {

            throw 'Host trust files must be owned by the current user.'

        }

        $actualMode = [System.IO.File]::GetUnixFileMode(
            $FilePath
        )

        if ($actualMode -ne $RequiredMode) {

            throw 'Host trust files must have 0600 permissions.'

        }

        return $item

    }

    function ConvertTo-ABHostTrustEndpoint {

        [CmdletBinding()]
        [OutputType([string])]
        param (

            [Parameter(Mandatory)]
            [string]$Endpoint

        )

        $endpointHost = $Endpoint

        $endpointPort = 22

        if ($Endpoint.StartsWith('[')) {

            $endpointMatch = [regex]::Match(
                $Endpoint,
                '\A\[(?<Host>[^\[\]]+)\]:(?<Port>[1-9][0-9]{0,4})\z'
            )

            if (-not $endpointMatch.Success) {

                throw 'The known_hosts file contains an invalid endpoint.'

            }

            $endpointHost =
                $endpointMatch.Groups['Host'].Value

            $endpointPort =
                [int]$endpointMatch.Groups['Port'].Value

            if (
                $endpointPort -gt 65535 -or
                $endpointPort -eq 22
            ) {

                throw 'The known_hosts file contains an invalid endpoint port.'

            }

        }

        [System.Net.IPAddress]$parsedAddress = $null

        if ($endpointHost.Contains(':')) {

            if (
                $endpointHost -cnotmatch '\A[0-9A-Fa-f:.]+\z' -or
                -not (
                    [System.Net.IPAddress]::TryParse(
                        $endpointHost,
                        [ref]$parsedAddress
                    )
                ) -or
                $parsedAddress.AddressFamily -ne
                    [System.Net.Sockets.AddressFamily]::InterNetworkV6
            ) {

                throw 'The known_hosts file contains an invalid IPv6 endpoint.'

            }

        }
        elseif (
            $endpointHost -cnotmatch
                '\A[A-Za-z0-9][A-Za-z0-9.-]{0,253}\z'
        ) {

            throw 'The known_hosts file contains an invalid host identifier.'

        }

        # Normalize endpoint identities for duplicate detection.
        # Keep the original entry when writing the trust file.

        if (
            [System.Net.IPAddress]::TryParse(
                $endpointHost,
                [ref]$parsedAddress
            )
        ) {

            if ($parsedAddress.IsIPv4MappedToIPv6) {

                $parsedAddress = $parsedAddress.MapToIPv4()

            }

            $normalizedHost = $parsedAddress.ToString()

        }
        else {

            $normalizedHost = $endpointHost.TrimEnd(
                '.'
            ).ToLowerInvariant()

        }

        return '[{0}]:{1}' -f (
            $normalizedHost,
            $endpointPort
        )

    }

    #endregion

    #region Resolve secure runtime storage

    if (-not ($IsLinux -or $IsMacOS)) {

        throw 'Secure host key registration requires Linux or macOS.'

    }

    $runtimeParams = @{
        RuntimePath = $RuntimePath
        ErrorAction = 'Stop'
    }

    $paths = Get-ABRuntimePaths @runtimeParams

    $knownHostsPath = $paths.KnownHostsPath

    $lockPath = Join-Path `
        -Path $paths.SSHPath `
        -ChildPath 'known_hosts.lock'

    $requiredDirectoryMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::UserExecute
    )

    $requiredFileMode = (
        [System.IO.UnixFileMode]::UserRead -bor
        [System.IO.UnixFileMode]::UserWrite
    )

    #endregion

    #region Confirm registration

    # Confirm before performing network activity or creating
    # a lock file.

    if (
        -not $PSCmdlet.ShouldProcess(
            $knownHostsPath,
            'Register independently verified SSH host key'
        )
    ) {

        return

    }

    #endregion

    #region Validate runtime directory security

    $commandParams = @{
        Name        = 'test'
        CommandType = 'Application'
        ErrorAction = 'Stop'
    }

    $testCommand = Get-Command @commandParams |
        Select-Object -First 1

    $PSNativeCommandUseErrorActionPreference = $false

    $requiredDirectories = @(
        $paths.RootPath
        $paths.SSHPath
    )

    foreach ($directoryPath in $requiredDirectories) {

        $directoryInfo = [System.IO.DirectoryInfo]::new(
            $directoryPath
        )

        if ($null -ne $directoryInfo.LinkTarget) {

            throw 'Host trust directories must not be symbolic links.'

        }

        if (-not $directoryInfo.Exists) {

            throw 'Host trust runtime directories must be initialized first.'

        }

        if (
            $directoryInfo.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint
        ) {

            throw 'Host trust directories must not be symbolic links.'

        }

        $null = & $testCommand.Source '-O' $directoryPath

        if ($LASTEXITCODE -ne 0) {

            throw 'Host trust directories must be owned by the current user.'

        }

        $actualMode = [System.IO.File]::GetUnixFileMode(
            $directoryPath
        )

        if ($actualMode -ne $requiredDirectoryMode) {

            throw 'Host trust directories must have 0700 permissions.'

        }

    }

    #endregion

    #region Prepare file validation

    $knownHostsFileParams = @{
        FilePath       = $knownHostsPath
        TestExecutable = $testCommand.Source
        RequiredMode   = $requiredFileMode
    }

    $lockFileParams = @{
        FilePath       = $lockPath
        TestExecutable = $testCommand.Source
        RequiredMode   = $requiredFileMode
    }

    # Reject insecure existing storage before contacting
    # the remote server.

    $null = Get-ABHostTrustFile @knownHostsFileParams

    $null = Get-ABHostTrustFile @lockFileParams

    #endregion

    #region Retrieve verified host key

    $verificationParams = @{
        Server              = $Server
        ExpectedFingerprint = $ExpectedFingerprint
        KeyType             = $KeyType
        TimeoutSeconds      = $TimeoutSeconds
        ErrorAction         = 'Stop'
    }

    $verifiedKey = Get-ABVerifiedHostKey @verificationParams

    if (
        $null -eq $verifiedKey -or
        $verifiedKey.Verified -isnot [bool] -or
        -not $verifiedKey.Verified
    ) {

        throw 'Host key registration requires a verified host key.'

    }

    if (
        -not [string]::Equals(
            $verifiedKey.Fingerprint,
            $ExpectedFingerprint,
            [System.StringComparison]::Ordinal
        )
    ) {

        throw 'The verified host key fingerprint is inconsistent.'

    }

    if (
        $verifiedKey.Host -cne $Server.Host -or
        $verifiedKey.Port -ne $Server.Port
    ) {

        throw 'The verified host key destination is inconsistent.'

    }

    $hostIdentifier = if ($Server.Port -eq 22) {

        $Server.Host

    }
    else {

        '[{0}]:{1}' -f $Server.Host, $Server.Port

    }

    $recordPattern =
        '\A(?<Endpoint>[^ \t\r\n]+)[ \t]+(?<KeyType>ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+(?<KeyData>[A-Za-z0-9+/]+={0,2})\z'

    $candidateMatch = [regex]::Match(
        $verifiedKey.KnownHostsEntry,
        $recordPattern
    )

    if (
        -not $candidateMatch.Success -or
        $candidateMatch.Groups['Endpoint'].Value -cne $hostIdentifier -or
        $candidateMatch.Groups['KeyType'].Value -cne $verifiedKey.KeyType
    ) {

        throw 'Host key verification returned an invalid known_hosts entry.'

    }

    $candidateIdentity = ConvertTo-ABHostTrustEndpoint `
        -Endpoint $hostIdentifier

    #endregion

    #region Prepare exclusive trust store lock

    $lockOptions = [System.IO.FileStreamOptions]::new()

    $lockOptions.Mode =
        [System.IO.FileMode]::OpenOrCreate

    $lockOptions.Access =
        [System.IO.FileAccess]::ReadWrite

    $lockOptions.Share =
        [System.IO.FileShare]::None

    $lockOptions.UnixCreateMode =
        $requiredFileMode

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $lockStream = $null

    $temporaryPath = $null

    $temporaryCreated = $false

    #endregion

    try {

        #region Acquire exclusive lock

        while ($null -eq $lockStream) {

            $null = Get-ABHostTrustFile @lockFileParams

            try {

                $lockStream = [System.IO.FileStream]::new(
                    $lockPath,
                    $lockOptions
                )

            }
            catch [System.IO.IOException] {

                if (
                    $stopwatch.Elapsed.TotalSeconds -ge
                        $LockTimeoutSeconds
                ) {

                    throw [System.TimeoutException]::new(
                        'Unable to acquire the host trust lock within the configured timeout.',
                        $_.Exception
                    )

                }

                $remainingMilliseconds = (
                    ($LockTimeoutSeconds * 1000) -
                    $stopwatch.Elapsed.TotalMilliseconds
                )

                $delayMilliseconds = [int](
                    [Math]::Max(
                        0,
                        [Math]::Min(
                            100,
                            $remainingMilliseconds
                        )
                    )
                )

                Start-Sleep -Milliseconds $delayMilliseconds

            }

        }

        $lockInfo = Get-ABHostTrustFile @lockFileParams

        if ($null -eq $lockInfo) {

            throw 'The acquired host trust lock is missing.'

        }

        #endregion

        #region Read existing known_hosts content

        # Revalidate the trust file while holding the lock.

        $knownHostsInfo = Get-ABHostTrustFile `
            @knownHostsFileParams

        $knownHostsExists = $null -ne $knownHostsInfo

        $maximumTrustFileSize = 1048576

        $utf8Encoding = [System.Text.UTF8Encoding]::new(
            $false,
            $true
        )

        $existingContent = ''

        if ($knownHostsExists) {

            if (
                $knownHostsInfo.Length -gt
                    $maximumTrustFileSize
            ) {

                throw 'The known_hosts file exceeds the supported size limit.'

            }

            $existingContent = [System.IO.File]::ReadAllText(
                $knownHostsPath,
                $utf8Encoding
            )

        }

        if ($existingContent -cmatch '\x00') {

            throw 'The known_hosts file contains invalid characters.'

        }

        #endregion

        #region Validate existing host trust records

        $registeredEndpoints =
            [System.Collections.Generic.HashSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase
            )

        $matchingEntryFound = $false

        foreach ($line in ($existingContent -split '\r?\n')) {

            if (
                [string]::IsNullOrWhiteSpace($line) -or
                $line.StartsWith('#')
            ) {

                continue

            }

            $recordMatch = [regex]::Match(
                $line,
                $recordPattern
            )

            if (-not $recordMatch.Success) {

                throw 'The known_hosts file contains an unsupported or malformed record.'

            }

            $recordEndpoint =
                $recordMatch.Groups['Endpoint'].Value

            $recordKeyType =
                $recordMatch.Groups['KeyType'].Value

            $recordKeyData =
                $recordMatch.Groups['KeyData'].Value

            $recordIdentity = ConvertTo-ABHostTrustEndpoint `
                -Endpoint $recordEndpoint

            if (-not $registeredEndpoints.Add($recordIdentity)) {

                throw 'The known_hosts file contains duplicate endpoint records.'

            }

            try {

                $decodedRecordKey =
                    [Convert]::FromBase64String(
                        $recordKeyData
                    )

            }
            catch [System.FormatException] {

                throw 'The known_hosts file contains invalid Base64 key data.'

            }

            if (
                $decodedRecordKey.Length -eq 0 -or
                [Convert]::ToBase64String(
                    $decodedRecordKey
                ) -cne $recordKeyData
            ) {

                throw 'The known_hosts file contains non-canonical key data.'

            }

            if (
                -not [string]::Equals(
                    $recordIdentity,
                    $candidateIdentity,
                    [System.StringComparison]::OrdinalIgnoreCase
                )
            ) {

                continue

            }

            # Reject alternate endpoint representations rather
            # than reporting success for an entry OpenSSH might
            # not match to the requested connection.

            if (
                -not [string]::Equals(
                    $recordEndpoint,
                    $hostIdentifier,
                    [System.StringComparison]::OrdinalIgnoreCase
                )
            ) {

                throw 'An alternate host identifier is already registered for this endpoint.'

            }

            if (
                $recordKeyType -cne $verifiedKey.KeyType -or
                $recordKeyData -cne
                    $candidateMatch.Groups['KeyData'].Value
            ) {

                throw 'A conflicting host key is already registered. Automatic replacement is not permitted.'

            }

            $matchingEntryFound = $true

        }

        #endregion

        #region Preserve an existing matching registration

        if ($matchingEntryFound) {

            return [pscustomobject][ordered]@{

                Host           = $verifiedKey.Host
                Port           = $verifiedKey.Port
                KeyType        = $verifiedKey.KeyType
                Fingerprint    = $verifiedKey.Fingerprint
                KnownHostsPath = $knownHostsPath
                Verified       = $true
                Changed        = $false
                Status         = 'Unchanged'

            }

        }

        #endregion

        #region Prepare updated trust file

        $updatedContent = $existingContent

        if (
            $updatedContent.Length -gt 0 -and
            -not $updatedContent.EndsWith("`n")
        ) {

            $updatedContent += "`n"

        }

        $updatedContent += (
            $verifiedKey.KnownHostsEntry + "`n"
        )

        $updatedBytes = $utf8Encoding.GetBytes(
            $updatedContent
        )

        if (
            $updatedBytes.Length -gt
                $maximumTrustFileSize
        ) {

            throw 'The updated known_hosts file exceeds the supported size limit.'

        }

        $temporaryName =
            'known_hosts.{0}.tmp' -f [guid]::NewGuid()

        $temporaryPath = Join-Path `
            -Path $paths.SSHPath `
            -ChildPath $temporaryName

        $fileOptions = [System.IO.FileStreamOptions]::new()

        $fileOptions.Mode =
            [System.IO.FileMode]::CreateNew

        $fileOptions.Access =
            [System.IO.FileAccess]::Write

        $fileOptions.Share =
            [System.IO.FileShare]::None

        $fileOptions.UnixCreateMode =
            $requiredFileMode

        #endregion

        #region Write temporary trust file

        $temporaryStream = $null

        try {

            $temporaryStream =
                [System.IO.FileStream]::new(
                    $temporaryPath,
                    $fileOptions
                )

            $temporaryCreated = $true

            $temporaryStream.Write(
                $updatedBytes,
                0,
                $updatedBytes.Length
            )

            $temporaryStream.Flush($true)

        }
        finally {

            if ($null -ne $temporaryStream) {

                $temporaryStream.Dispose()

            }

        }

        $temporaryFileParams = @{
            FilePath       = $temporaryPath
            TestExecutable = $testCommand.Source
            RequiredMode   = $requiredFileMode
        }

        $temporaryInfo = Get-ABHostTrustFile `
            @temporaryFileParams

        if (
            $null -eq $temporaryInfo -or
            $temporaryInfo.Length -ne $updatedBytes.Length
        ) {

            throw 'The temporary host trust file could not be verified.'

        }

        #endregion

        #region Commit trust file update

        $currentKnownHostsInfo = Get-ABHostTrustFile `
            @knownHostsFileParams

        if (
            ($null -ne $currentKnownHostsInfo) -ne
                $knownHostsExists
        ) {

            throw 'The known_hosts file changed during registration.'

        }

        # Keep the temporary file on the same filesystem
        # and avoid modifying the original file in place.

        [System.IO.File]::Move(
            $temporaryPath,
            $knownHostsPath,
            $knownHostsExists
        )

        $temporaryCreated = $false

        #endregion

        #region Return registration result

        return [pscustomobject][ordered]@{

            Host           = $verifiedKey.Host
            Port           = $verifiedKey.Port
            KeyType        = $verifiedKey.KeyType
            Fingerprint    = $verifiedKey.Fingerprint
            KnownHostsPath = $knownHostsPath
            Verified       = $true
            Changed        = $true
            Status         = 'Registered'

        }

        #endregion

    }
    finally {

        # Always release the lock, including when temporary
        # file cleanup encounters an error.

        try {

            if (
                $temporaryCreated -and
                $null -ne $temporaryPath
            ) {

                [System.IO.File]::Delete(
                    $temporaryPath
                )

            }

        }
        finally {

            if ($null -ne $lockStream) {

                $lockStream.Dispose()

            }

        }

        # The persistent lock file must not be deleted.

    }

}