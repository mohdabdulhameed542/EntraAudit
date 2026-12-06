function Get-EAUnusedPimRoles {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 30)]
        [int]$LookbackDays = 30,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name UnusedPimRoles -Collect {
        $eligible = @(Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -All -ErrorAction Stop)
        Get-EAMetric -Name 'Lookback days' -Value $LookbackDays
        $cutoff = $AsOf.AddDays(-$LookbackDays)
        $candidates = @($eligible | Where-Object {
                $_.StartDateTime -and [datetimeoffset]$_.StartDateTime -le $cutoff -and
                (Test-EAScheduleCurrent -Schedule $_ -AsOf $AsOf)
            })
        Get-EAMetric -Name 'Current eligibilities old enough to review' -Value $candidates.Count
        if (!$candidates.Count) {
            return
        }

        $since = $cutoff.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $until = $AsOf.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $activation = 'Add member to role completed (PIM activation)'
        $filter = "activityDateTime ge $since and activityDateTime le $until and activityDisplayName eq '$activation'"
        $events = Get-MgAuditLogDirectoryAudit -All -Filter $filter -ErrorAction Stop

        $roleIds = @{}
        $roles = Get-MgRoleManagementDirectoryRoleDefinition -All -Property Id,DisplayName,TemplateId -ErrorAction Stop
        foreach ($role in $roles) {
            $roleIds[$role.Id] = $role
        }

        $activated = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($audit in $events | Where-Object Result -EQ success) {
            $keys = @(Get-EAActivationKey -Audit $audit)
            if (!$keys.Count) {
                throw 'A successful PIM activation event did not contain a recognizable principal and role, so unused eligibilities could not be determined.'
            }
            foreach ($key in $keys) {
                $null = $activated.Add($key)
            }
        }

        foreach ($schedule in $candidates) {
            $role = $roleIds[$schedule.RoleDefinitionId]
            if (!$activated.Contains("$($schedule.PrincipalId)/$($schedule.RoleDefinitionId)") -and
                !$activated.Contains("$($schedule.PrincipalId)/$($role.TemplateId)")) {
                Get-EARow -Code UnusedPimEligibility -ObjectId $schedule.Id -Name $role.DisplayName -Severity Low -Value $schedule.PrincipalId -Detail "No successful activation was observed in the last $LookbackDays days of available audit data."
            }
        }
    }
}

