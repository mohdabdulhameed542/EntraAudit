function Get-EAConditionalAccess {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 100000)]
        [int]$ExcludedUserThreshold = 10
    )

    Invoke-EACheck -Name ConditionalAccess -Collect {
        $policies = @(Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop)
        foreach ($state in 'enabled', 'enabledForReportingButNotEnforced', 'disabled') {
            Get-EAMetric -Name "$state policies" -Value @($policies | Where-Object State -EQ $state).Count
        }

        # Microsoft recommends excluding at least one emergency access account, so a small exclusion list still counts as broad.
        $broadExclusionLimit = 5
        $legacyBlockPolicies = 0
        $blocksActiveSync = $false
        $blocksOtherLegacy = $false
        foreach ($policy in $policies) {
            Get-EARow -Code PolicyState -ObjectId $policy.Id -Name $policy.DisplayName -Value $policy.State
            $conditions = $policy.Conditions
            $users = $conditions.Users
            $apps = $conditions.Applications
            $excluded = @($users.ExcludeUsers | Where-Object { $_ } | Sort-Object -Unique).Count
            if ($policy.State -ne 'disabled' -and $excluded -ge $ExcludedUserThreshold) {
                Get-EARow -Code ManyUserExclusions -ObjectId $policy.Id -Name $policy.DisplayName -Severity Medium -Value $excluded -Detail "Policy directly excludes at least $ExcludedUserThreshold users."
            }

            $clients = $conditions.ClientAppTypes
            $activeSync = 'all' -in $clients -or 'exchangeActiveSync' -in $clients
            $otherLegacy = 'all' -in $clients -or 'other' -in $clients
            if ($policy.State -ne 'enabled' -or 'block' -notin $policy.GrantControls.BuiltInControls -or
                !($activeSync -or $otherLegacy)) {
                continue
            }
            $legacyBlockPolicies++

            $excludedUsers = @($users.ExcludeUsers | Where-Object { $_ })
            $excludedGroups = @($users.ExcludeGroups | Where-Object { $_ })
            $exclusionCount = $excludedUsers.Count + $excludedGroups.Count
            if ('All' -in $users.IncludeUsers -and 'All' -in $apps.IncludeApplications -and
                $exclusionCount -le $broadExclusionLimit -and !$users.ExcludeRoles -and
                !$users.ExcludeGuestsOrExternalUsers.GuestOrExternalUserTypes -and !$apps.ExcludeApplications -and
                !$apps.ApplicationFilter -and
                (!$conditions.Locations.IncludeLocations -or 'All' -in $conditions.Locations.IncludeLocations) -and
                (!$conditions.Platforms.IncludePlatforms -or 'all' -in $conditions.Platforms.IncludePlatforms) -and
                !$conditions.Locations.ExcludeLocations -and !$conditions.Platforms.ExcludePlatforms -and
                !$conditions.Devices.DeviceFilter.Rule -and !$conditions.UserRiskLevels -and
                !$conditions.SignInRiskLevels -and !$conditions.AuthenticationFlows.TransferMethods -and
                !$conditions.InsiderRiskLevels) {
                if ($exclusionCount) {
                    $userIds = if ($excludedUsers.Count) { $excludedUsers -join ', ' } else { 'none' }
                    $groupIds = if ($excludedGroups.Count) { $excludedGroups -join ', ' } else { 'none' }
                    $detail = "Excluded user IDs: $userIds; excluded group IDs: $groupIds."
                    Get-EARow -Code LegacyBlockExclusions -ObjectId $policy.Id -Name $policy.DisplayName -Value $exclusionCount -Detail $detail
                }
                $blocksActiveSync = $blocksActiveSync -or $activeSync
                $blocksOtherLegacy = $blocksOtherLegacy -or $otherLegacy
            }
        }
        Get-EAMetric -Name 'Enabled policies blocking a legacy client category' -Value $legacyBlockPolicies
        if (!$blocksActiveSync -or !$blocksOtherLegacy) {
            Get-EARow -Code NoBroadLegacyBlock -ObjectId 'tenant' -Name 'Legacy authentication' -Severity High -Detail "At least one legacy client category has no enabled policy blocking it for all users and apps. Up to $broadExclusionLimit excluded users and groups are tolerated; role or guest exclusions and narrower conditions are not."
        }
    }
}

