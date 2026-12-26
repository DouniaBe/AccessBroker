function Write-ABLogEvent {

    <#
    .SYNOPSIS
        Persists a structured AccessBroker log event.

    .DESCRIPTION
        Appends one JSON object per line to the AccessBroker log file.
        Uses UTC timestamps and a consistent event structure.
        Existing log entries are preserved.

        Callers must provide sanitized messages and metadata.
        Raw transport output, credentials and private key material
        must never be passed to this function.

        Uses exclusive file access during persistence and bounded
        retries when independent writers encounter file contention.

        Deployment workers must still use centralized logging.
        Tamper-proof storage is not supported.

    .PARAMETER OperationId
        Identifies the operation associated with the event.

    .PARAMETER Level
        The severity of the event.

    .PARAMETER Component
        The AccessBroker component producing the event.

    .PARAMETER EventType
        The type of event occurring.

    .PARAMETER Message
        A sanitized description of the event.

    .PARAMETER TargetHost
        The optional target server.

    .PARAMETER Serial
        The optional SSH certificate serial number.

    .PARAMETER TransportMode
        The optional real or simulated transport mode.

    .PARAMETER RuntimePath
        The root directory for AccessBroker runtime data.

    .EXAMPLE
        Write-ABLogEvent -OperationId 'example-001' `
            -Level Information -Component Certificate `
            -EventType CertificateIssued `
            -Message 'Certificate issued successfully.'

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>

    [CmdletBinding()]
    param (

        [Parameter(Mandatory)]
        [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$')]
        [string]$OperationId,

        [Parameter(Mandatory)]
        [ValidateSet('Information', 'Warning', 'Error')]
        [string]$Level,

        [Parameter(Mandatory)]
        [ValidateSet(
            'Runtime',
            'Certificate',
            'Policy',
            'Registry',
            'Inventory',
            'Transport',
            'Deployment'
        )]
        [string]$Component,

        [Parameter(Mandatory)]
        [ValidatePattern('^[a-zA-Z][a-zA-Z0-9]{0,63}$')]
        [string]$EventType,

        [Parameter(Mandatory)]
        [ValidateScript(
            { -not [string]::IsNullOrWhiteSpace($_) },
            ErrorMessage = 'Message must not be empty or whitespace.'
        )]
        [ValidateLength(1, 1024)]
        [string]$Message,

        [Parameter()]
        [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.:%_-]{0,252}$')]
        [string]$TargetHost,

        [Parameter()]
        [uint64]$Serial,

        [Parameter()]
        [ValidateSet('Real', 'Simulated')]
        [string]$TransportMode,

        [Parameter()]
        [ValidateScript(
            { -not [string]::IsNullOrWhiteSpace($_) },
            ErrorMessage = 'RuntimePath must not be null, empty or whitespace.'
        )]
        [string]$RuntimePath = (
            Join-Path -Path $HOME -ChildPath '.accessbroker'
        )
    )

    #region Event preparation

    # Reject common private key markers as an additional safeguard.
    # This check does not replace caller-side sanitization.

    if ($Message -match '-----BEGIN [^-]*PRIVATE KEY-----') {
        throw 'Log message contains prohibited private key material.'
    }

    # Preserve null values for metadata that was not supplied.

    $hostValue = $null
    $serialValue = $null
    $transportValue = $null

    if ($PSBoundParameters.ContainsKey('TargetHost')) {
        $hostValue = $TargetHost
    }

    if ($PSBoundParameters.ContainsKey('Serial')) {
        $serialValue = $Serial
    }

    if ($PSBoundParameters.ContainsKey('TransportMode')) {
        $transportValue = $TransportMode
    }

    $logEvent = [PSCustomObject][ordered]@{
        TimestampUtc  = [DateTime]::UtcNow.ToString('o')
        OperationId   = $OperationId
        Level         = $Level
        Component     = $Component
        Event         = $EventType
        Host          = $hostValue
        Serial        = $serialValue
        TransportMode = $transportValue
        Message       = $Message
    }

    $jsonParams = @{
        InputObject = $logEvent
        Compress    = $true
        Depth       = 3
        ErrorAction = 'Stop'
    }

    $jsonLine = ConvertTo-Json @jsonParams

    #endregion

    #region Log file preparation

    $paths = Initialize-ABRuntime -RuntimePath $RuntimePath

    $logFilePath = Join-Path -Path $paths.LogsPath `
        -ChildPath 'accessbroker.jsonl'

    $isUnix = $IsLinux -or $IsMacOS

    if ($isUnix) {
        $requiredMode = [System.IO.UnixFileMode]::UserRead -bor
            [System.IO.UnixFileMode]::UserWrite
    }

    function Get-ABValidatedLogFile {

        # Reject symbolic links, including missing targets.

        $fileInfo = [System.IO.FileInfo]::new($logFilePath)

        if ($null -ne $fileInfo.LinkTarget) {
            throw "Log file must not be a symbolic link: $logFilePath"
        }

        $existingItem = $null

        try {

            $existingItem = Get-Item `
                -LiteralPath $logFilePath `
                -Force `
                -ErrorAction Stop

        }
        catch [System.Management.Automation.ItemNotFoundException] {
            return $null
        }

        if ($existingItem.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint) {

            throw "Log file must not be a symbolic link: $logFilePath"
        }

        if ($existingItem.PSIsContainer) {
            throw "Log file path conflicts with a directory: $logFilePath"
        }

        if ($isUnix) {

            $currentMode = [System.IO.File]::GetUnixFileMode(
                $logFilePath
            )

            if ($currentMode -ne $requiredMode) {
                throw "Log file must have permissions 0600: $logFilePath"
            }
        }

        return $existingItem
    }

    #endregion

    #region Log persistence

    $maxAttempts = 40
    $retryDelayMilliseconds = 50
    $stream = $null

    try {

        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {

            # Revalidate the file before every opening attempt.

            $existingItem = Get-ABValidatedLogFile

            $streamOptions = [System.IO.FileStreamOptions]::new()

            $streamOptions.Access = [System.IO.FileAccess]::Write
            $streamOptions.Share = [System.IO.FileShare]::None

            if ($null -eq $existingItem) {

                # CreateNew prevents overwriting an existing file.

                $streamOptions.Mode = [System.IO.FileMode]::CreateNew

                if ($isUnix) {
                    $streamOptions.UnixCreateMode = $requiredMode
                }

            }
            else {

                # Open an existing file without creating or truncating it.

                $streamOptions.Mode = [System.IO.FileMode]::Open
            }

            try {

                $stream = [System.IO.FileStream]::new(
                    $logFilePath,
                    $streamOptions
                )

                break

            }
            catch [System.IO.IOException] {

                # Another writer may have created or opened the file.
                # Never retry without validating the existing file.

                $retryItem = Get-ABValidatedLogFile

                if (
                    $attempt -ge $maxAttempts -or
                    $null -eq $retryItem
                ) {
                    throw
                }

                Start-Sleep -Milliseconds $retryDelayMilliseconds
            }
        }

        if ($null -eq $stream) {
            throw 'Unable to acquire exclusive access to the log file.'
        }

        # Validate the file again before persisting event data.

        $validatedItem = Get-ABValidatedLogFile

        if ($null -eq $validatedItem) {
            throw 'Log file is no longer available.'
        }

        # Seek to the end while holding exclusive file access.

        $null = $stream.Seek(
            0,
            [System.IO.SeekOrigin]::End
        )

        # Write one UTF-8 JSON object followed by a line feed.
        # Do not retry writes because data may already be persisted.

        $encoding = [System.Text.UTF8Encoding]::new($false)
        $bytes = $encoding.GetBytes("$jsonLine`n")

        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()

    }
    finally {

        # Release the file handle even when writing fails.

        if ($null -ne $stream) {
            $stream.Dispose()
        }
    }

    #endregion

    # Return the event only after successful persistence.

    return $logEvent
}