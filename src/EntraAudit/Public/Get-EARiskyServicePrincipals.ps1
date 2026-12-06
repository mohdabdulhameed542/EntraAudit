function Get-EARiskyServicePrincipals {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name RiskyServicePrincipals -Collect {
        $principals = Get-MgRiskyServicePrincipal -All -ErrorAction Stop
        foreach ($principal in $principals) {
            ConvertTo-EARiskRow -Identity $principal -Code RiskyServicePrincipal -Name $principal.DisplayName
        }
    }
}

