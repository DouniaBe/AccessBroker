function Test-ABConsoleInput {

    <#
    .SYNOPSIS
        Checks whether console input is available.
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param ()

    return (-not [Console]::IsInputRedirected)
}


function Request-ABInteractiveConfirmation {

    <#
    .SYNOPSIS
        Requests confirmation for interactive passphrase entry.
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param ()

    $choices = [System.Management.Automation.Host.ChoiceDescription[]]@(
        [System.Management.Automation.Host.ChoiceDescription]::new(
            '&Yes',
            'Continue with interactive passphrase entry.'
        )

        [System.Management.Automation.Host.ChoiceDescription]::new(
            '&No',
            'Cancel the interactive operation.'
        )
    )

    # Default to No to avoid accidental confirmation.
    $selection = $Host.UI.PromptForChoice(
        'AccessBroker interactive operation',
        'Continue with interactive OpenSSH passphrase entry?',
        $choices,
        1
    )

    return ($selection -eq 0)
}


function Test-ABInteractiveSession {

    <#
    .SYNOPSIS
        Checks whether interactive passphrase entry is permitted.

    .DESCRIPTION
        Rejects redirected console input and requests explicit
        confirmation before an interactive OpenSSH operation.

        This check does not collect or store passphrases and
        does not guarantee that native terminal input will succeed.

    .OUTPUTS
        System.Boolean
    #>

    [CmdletBinding()]
    [OutputType([bool])]
    param ()

    # Avoid prompting when console input is redirected.
    if (-not (Test-ABConsoleInput)) {
        return $false
    }

    try {
        return (Request-ABInteractiveConfirmation)
    }
    catch {
        # NonInteractive hosts may reject interactive prompts.
        Write-Verbose 'Interactive confirmation is unavailable.'

        return $false
    }
}