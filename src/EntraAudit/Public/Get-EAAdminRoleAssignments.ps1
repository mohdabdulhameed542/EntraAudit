function Get-EAAdminRoleAssignments {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 10000)]
        [int]$GlobalAdminThreshold = 5,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name AdminRoleAssignments -Collect {
        $globalAdminTemplate = '62e90394-69f5-4237-9190-012177145e10'
        $roles = @{}
        foreach ($role in Get-MgRoleManagementDirectoryRoleDefinition -All -Property Id,DisplayName,TemplateId -ErrorAction Stop) {
            $roles[$role.Id] = $role
        }
        $active = @(Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -All -ErrorAction Stop |
            Where-Object { Test-EAScheduleCurrent -Schedule $_ -AsOf $AsOf })
        $eligible = @(Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -All -ErrorAction Stop |
            Where-Object { Test-EAScheduleCurrent -Schedule $_ -AsOf $AsOf })
        $permanent = @($active | Where-Object { $_.AssignmentType -eq 'Assigned' -and !$_.EndDateTime })
        $globalAdmins = @($active |
            Where-Object { $_.DirectoryScopeId -eq '/' -and ($roles[$_.RoleDefinitionId].TemplateId -eq $globalAdminTemplate -or $_.RoleDefinitionId -eq $globalAdminTemplate) } |
            Select-Object -ExpandProperty PrincipalId -Unique)

        Get-EAMetric -Name 'Permanent active assignments' -Value $permanent.Count
        Get-EAMetric -Name 'Time-limited active assignments' -Value ($active.Count - $permanent.Count)
        Get-EAMetric -Name 'Eligible assignments' -Value $eligible.Count
        Get-EAMetric -Name 'Active Global Administrator principals' -Value $globalAdmins.Count

        if ($globalAdmins.Count -gt $GlobalAdminThreshold) {
            Get-EARow -Code ManyGlobalAdmins -ObjectId 'tenant' -Name 'Global Administrator' -Severity High -Value $globalAdmins.Count -Detail "Active principals exceed the review threshold of $GlobalAdminThreshold."
        }

        foreach ($assignment in $active) {
            $kind = 'TimeLimitedActiveRole'
            if ($assignment.AssignmentType -eq 'Assigned' -and !$assignment.EndDateTime) {
                $kind = 'PermanentActiveRole'
            }
            Get-EARow -Code $kind -ObjectId $assignment.Id -Name $roles[$assignment.RoleDefinitionId].DisplayName -Value $assignment.PrincipalId -Detail $assignment.DirectoryScopeId
        }
        foreach ($assignment in $eligible) {
            Get-EARow -Code EligibleRole -ObjectId $assignment.Id -Name $roles[$assignment.RoleDefinitionId].DisplayName -Value $assignment.PrincipalId -Detail $assignment.DirectoryScopeId
        }
    }
}

