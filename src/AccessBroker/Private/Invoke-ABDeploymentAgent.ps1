function Invoke-ABDeploymentAgent {

    <#
    .SYNOPSIS
        Executes deployment-specific SSH agent operations.

    .DESCRIPTION
        Lists exact public identities, loads a validation
        certificate or removes a specific certificate identity.

        Native SSH agent diagnostics are not persisted.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]

    param (
        [Parameter(Mandatory)]
        [ValidateSet('List', 'Add', 'Remove')]
        [string]$Action,

        [string]$Path,

        [ValidateRange(1, 3600)]
        [int]$LifetimeSeconds = 3600
    )

    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false

    if (-not [System.IO.File]::Exists('/usr/bin/ssh-add')) {

        throw 'ssh-add is required for certificate authentication.'
    }

    if ($Action -ne 'List') {

        if (
            [string]::IsNullOrWhiteSpace($Path) -or
            -not [System.IO.Path]::IsPathFullyQualified($Path) -or
            -not [System.IO.File]::Exists($Path)
        ) {

            throw 'Invalid SSH agent identity path.'
        }
    }

    switch ($Action) {

        'List' {

            $nativeOutput = @(
                & /usr/bin/ssh-add -L 2>&1
            )

            $exitCode = $LASTEXITCODE

            # An empty agent is valid. Other listing failures
            # must not be interpreted as an empty agent.
            if (
                $exitCode -eq 1 -and
                ($nativeOutput -join "`n").Trim() -ceq
                    'The agent has no identities.'
            ) {

                return [pscustomobject]@{
                    ExitCode   = $exitCode
                    Identities = @()
                }
            }

            if ($exitCode -ne 0) {

                throw 'Unable to inspect the SSH agent.'
            }

            $identities = @(

                foreach ($line in $nativeOutput) {

                    $parts = ([string]$line).Trim() -split '\s+'

                    if (
                        $parts.Count -lt 2 -or
                        $parts[1] -cnotmatch '^[A-Za-z0-9+/]+={0,2}$'
                    ) {

                        throw 'Unexpected SSH agent identity format.'
                    }

                    '{0} {1}' -f $parts[0], $parts[1]
                }
            )

            return [pscustomobject]@{
                ExitCode   = $exitCode
                Identities = $identities
            }
        }

        'Add' {

            # Keep passphrase entry interactive.
            # Load the companion certificate only.
            & /usr/bin/ssh-add `
                -C `
                -t $LifetimeSeconds `
                $Path | Out-Host

            return [pscustomobject]@{
                ExitCode   = $LASTEXITCODE
                Identities = @()
            }
        }

        'Remove' {

            # Remove only the supplied certificate identity.
            # Never clear the complete SSH agent.
            & /usr/bin/ssh-add -d $Path 2>$null |
                Out-Null

            return [pscustomobject]@{
                ExitCode   = $LASTEXITCODE
                Identities = @()
            }
        }
    }
}