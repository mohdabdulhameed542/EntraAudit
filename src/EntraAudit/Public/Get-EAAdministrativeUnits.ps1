function Get-EAAdministrativeUnits {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name AdministrativeUnits -Collect {
        $units = @(Get-MgDirectoryAdministrativeUnit -All -Property Id,DisplayName,IsMemberManagementRestricted -ErrorAction Stop)
        Get-EAMetric -Name 'Administrative units' -Value $units.Count
        foreach ($unit in $units) {
            Get-EARow -Code RestrictedManagement -ObjectId $unit.Id -Name $unit.DisplayName -Value $unit.IsMemberManagementRestricted -Detail 'Restricted management setting.'
        }
    }
}

