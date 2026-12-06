function Get-EATenantOverview {
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name TenantOverview -Collect {
        $organization = Get-MgOrganization -Property Id,DisplayName -ErrorAction Stop
        $users = @(Get-MgUser -All -Property Id,UserType,AccountEnabled -ErrorAction Stop)
        $groups = @(Get-MgGroup -All -Property Id -ErrorAction Stop)
        $applications = @(Get-MgApplication -All -Property Id -ErrorAction Stop)
        $principals = @(Get-MgServicePrincipal -All -Property Id -ErrorAction Stop)

        Get-EAMetric -Name 'Tenant' -Value $organization.DisplayName
        Get-EAMetric -Name 'Users' -Value $users.Count
        Get-EAMetric -Name 'Enabled users' -Value @($users | Where-Object AccountEnabled -EQ $true).Count
        Get-EAMetric -Name 'Guests' -Value @($users | Where-Object UserType -EQ Guest).Count
        Get-EAMetric -Name 'Groups' -Value $groups.Count
        Get-EAMetric -Name 'App registrations' -Value $applications.Count
        Get-EAMetric -Name 'Service principals' -Value $principals.Count
    }
}

