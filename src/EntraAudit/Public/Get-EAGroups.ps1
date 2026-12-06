function Get-EAGroups {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name Groups -Collect {
        $groups = Get-MgGroup -All -Property Id,DisplayName,GroupTypes,IsAssignableToRole,MembershipRule,MembershipRuleProcessingState,MailEnabled,OnPremisesSyncEnabled -ErrorAction Stop
        foreach ($group in $groups) {
            if ($group.OnPremisesSyncEnabled -or ($group.MailEnabled -and 'Unified' -notin $group.GroupTypes)) {
                Get-EARow -Code OwnersUnavailable -ObjectId $group.Id -Name $group.DisplayName -Detail 'Ownership is unavailable for synchronized and Exchange-managed group types.'
            } elseif (!(Get-MgGroupOwner -GroupId $group.Id -All -ErrorAction Stop)) {
                $severity = 'Medium'
                if ($group.IsAssignableToRole) {
                    $severity = 'High'
                }
                Get-EARow -Code OwnerlessGroup -ObjectId $group.Id -Name $group.DisplayName -Severity $severity -Detail 'Graph returned no group owners.'
            }
            if ($group.IsAssignableToRole) {
                Get-EARow -Code RoleAssignableGroup -ObjectId $group.Id -Name $group.DisplayName -Detail 'Group can hold Microsoft Entra directory roles.'
            }
            if ('DynamicMembership' -in $group.GroupTypes) {
                Get-EARow -Code DynamicGroup -ObjectId $group.Id -Name $group.DisplayName -Value $group.MembershipRuleProcessingState -Detail $group.MembershipRule
            }
        }
    }
}

