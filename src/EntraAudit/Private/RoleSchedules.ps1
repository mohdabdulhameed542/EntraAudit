function Test-EAScheduleCurrent {
    param($Schedule, [datetimeoffset]$AsOf)

    (!$Schedule.StartDateTime -or [datetimeoffset]$Schedule.StartDateTime -le $AsOf) -and
        (!$Schedule.EndDateTime -or [datetimeoffset]$Schedule.EndDateTime -gt $AsOf)
}

function Get-EAActivationKey {
    param($Audit)

    $roles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $principals = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($target in $Audit.TargetResources) {
        if ($target.Type -in 'Role', 'RoleDefinition' -and $target.Id) {
            $null = $roles.Add($target.Id)
        }
        if ($target.Type -in 'User', 'Group', 'ServicePrincipal' -and $target.Id) {
            $null = $principals.Add($target.Id)
        }
        foreach ($property in $target.ModifiedProperties) {
            if ($property.DisplayName -in 'Role.Id', 'Role.TemplateId', 'RoleDefinitionId' -and $property.NewValue) {
                $null = $roles.Add($property.NewValue.Trim('"'))
            }
        }
    }
    foreach ($principal in $principals) {
        foreach ($role in $roles) {
            "$principal/$role"
        }
    }
}

