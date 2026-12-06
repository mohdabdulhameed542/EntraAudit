foreach ($directory in 'Private', 'Public') {
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $directory) -Filter '*.ps1' -File) {
        . $file.FullName
    }
}

$checkCommands = @($script:CheckScopes.Keys | ForEach-Object { "Get-EA$_" })
Export-ModuleMember -Function (@('Connect-EntraAudit', 'Invoke-EntraAudit') + $checkCommands)

