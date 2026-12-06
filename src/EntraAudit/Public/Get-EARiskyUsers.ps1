function Get-EARiskyUsers {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name RiskyUsers -Collect {
        $users = Get-MgRiskyUser -All -ErrorAction Stop
        foreach ($user in $users) {
            ConvertTo-EARiskRow -Identity $user -Code RiskyUser -Name $user.UserPrincipalName
        }
    }
}

