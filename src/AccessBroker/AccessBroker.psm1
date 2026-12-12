#region Discover function files

$privatePath = Join-Path -Path $PSScriptRoot -ChildPath 'Private'
$publicPath = Join-Path -Path $PSScriptRoot -ChildPath 'Public'

$privateParams = @{
    Path   = $privatePath
    Filter = '*.ps1'
    File   = $true
}

$publicParams = @{
    Path   = $publicPath
    Filter = '*.ps1'
    File   = $true
}

$privateFiles = Get-ChildItem @privateParams
$publicFiles = Get-ChildItem @publicParams

#endregion

#region Load functions

# Load internal helpers first so public functions can use them.
foreach ($file in $privateFiles) {
    . $file.FullName
}

foreach ($file in $publicFiles) {
    . $file.FullName
}

#endregion


#region Export public functions

# Expose only public functions to keep internal helpers private.
$publicFunctions = @(
    foreach ($file in $publicFiles) {
        $file.BaseName
    }
)

Export-ModuleMember -Function $publicFunctions

#endregion