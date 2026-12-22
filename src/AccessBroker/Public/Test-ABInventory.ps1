function Test-ABInventory {

    <#
    .SYNOPSIS
        Validates an AccessBroker server inventory.

    .DESCRIPTION
        Checks whether a CSV server inventory satisfies
        the supported inventory format and references
        valid server groups in an AccessBroker policy.

        Returns a structured validation result containing
        the inventory status, server count, server group
        count, errors and warnings.

        This command is read-only. It does not initialize
        runtime storage, issue certificates, establish SSH
        connections or modify local or remote configuration.

    .PARAMETER InventoryPath
        Path to the CSV file containing the server inventory.

    .PARAMETER PolicyPath
        Path to the AccessBroker PSD1 policy file.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .EXAMPLE
        Test-ABInventory -InventoryPath './config/Inventory.csv' `
            -PolicyPath './config/Policy.psd1'

        Validates the server inventory against its policy.

    .EXAMPLE
        $result = Test-ABInventory `
            -InventoryPath './config/Inventory.csv' `
            -PolicyPath './config/Policy.psd1'

        if ($result.IsValid) {
            $result.ServerCount
        }
        else {
            $result.Errors
        }

        Uses the structured result to determine whether
        the inventory is valid before starting deployment.
    #>

    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$InventoryPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyPath
    )

    #region Initialize validation result

    $result = [ordered]@{
        InventoryPath    = $InventoryPath
        PolicyPath       = $PolicyPath
        IsValid          = $false
        ServerCount      = 0
        ServerGroupCount = 0
        Errors           = @()
        Warnings         = @()
    }

    #endregion

    #region Import and validate inventory

    $inventoryParams = @{
        InventoryPath = $InventoryPath
        PolicyPath    = $PolicyPath
        ErrorAction   = 'Stop'
    }

    try {

        # Reuse the internal inventory validator to ensure
        # that validation and deployment apply the same rules.

        $servers = @(
            Import-ABInventory @inventoryParams
        )

        $serverCount = $servers.Count

        $serverGroupCount = @(
            $servers |
                Select-Object -ExpandProperty Group -Unique
        ).Count

        # Populate summary information only after the
        # complete inventory has been imported successfully.

        $result.ServerCount = $serverCount
        $result.ServerGroupCount = $serverGroupCount
        $result.IsValid = $true
    }
    catch {

        # Return structured validation errors without
        # continuing with remote deployment activities.

        $result.Errors = @($_.Exception.Message)
    }

    #endregion

    #region Return structured result

    return [pscustomobject]$result

    #endregion
}