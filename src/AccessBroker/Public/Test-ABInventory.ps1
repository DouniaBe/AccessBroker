function Test-ABInventory {
    <#
    .SYNOPSIS
        Validates an AccessBroker server inventory.

    .DESCRIPTION
        Validates CSV inventory records against the AccessBroker
        policy and returns valid targets, invalid targets,
        errors, warnings and inventory summary information.

        IsValid is true only when the complete inventory is valid.

        Invalid individual records are reported separately.
        Fatal inventory errors prevent deployment of all targets.

        Simulated transport does not require existing SSH keys.

        This command is read-only and does not establish
        SSH connections.

    .PARAMETER InventoryPath
        Path to the CSV inventory file.

    .PARAMETER PolicyPath
        Path to the AccessBroker PSD1 policy file.

    .PARAMETER TransportMode
        Selects real or simulated transport validation.

    .EXAMPLE
        Test-ABInventory -InventoryPath './Inventory.csv' `
            -PolicyPath './Policy.psd1'

    .EXAMPLE
        Test-ABInventory -InventoryPath './Inventory.csv' `
            -PolicyPath './Policy.psd1' `
            -TransportMode Simulated
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$InventoryPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath,

        [Parameter()]
        [ValidateSet('Real', 'Simulated')]
        [string]$TransportMode = 'Real'
    )

    $result = [ordered]@{
        InventoryPath    = $InventoryPath
        PolicyPath       = $PolicyPath
        IsValid          = $false
        ServerCount      = 0
        ServerGroupCount = 0
        ValidTargets     = @()
        InvalidTargets   = @()
        Errors           = @()
        Warnings         = @()
    }

    $inventoryParams = @{
        InventoryPath = $InventoryPath
        PolicyPath    = $PolicyPath
        TransportMode = $TransportMode
        Detailed      = $true
        ErrorAction   = 'Stop'
    }

    try {

        $inventory = Import-ABInventory @inventoryParams

        $result.ValidTargets = @($inventory.ValidTargets)
        $result.InvalidTargets = @($inventory.InvalidTargets)

        $result.Errors = @(
            foreach ($target in $result.InvalidTargets) {
                $target.ErrorMessage
            }
        )

        $result.IsValid = (
            $result.InvalidTargets.Count -eq 0 -and
            $result.ValidTargets.Count -gt 0
        )

        # Preserve the existing complete-inventory summary.

        if ($result.IsValid) {

            $result.ServerCount = $result.ValidTargets.Count

            $result.ServerGroupCount = @(
                $result.ValidTargets |
                    Select-Object -ExpandProperty Group -Unique
            ).Count
        }
    }
    catch {

        # Fatal inventory errors must never expose deployable targets.

        $result.IsValid = $false
        $result.ValidTargets = @()
        $result.InvalidTargets = @()
        $result.Errors = @($_.Exception.Message)
    }

    return [pscustomobject]$result
}