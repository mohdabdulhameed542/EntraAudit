function Get-EAExternalCollaboration {
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name ExternalCollaboration -Collect {
        $authorization = Get-MgPolicyAuthorizationPolicy -ErrorAction Stop
        $default = Get-MgPolicyCrossTenantAccessPolicyDefault -ErrorAction Stop

        Get-EAMetric -Name 'Guest user role ID' -Value $authorization.GuestUserRoleId
        Get-EAMetric -Name 'Who can invite guests' -Value $authorization.AllowInvitesFrom
        Get-EAMetric -Name 'Email-verified users can join' -Value $authorization.AllowEmailVerifiedUsersToJoinOrganization
        if ($authorization.AllowInvitesFrom -eq 'everyone') {
            Get-EARow -Code AnyoneCanInvite -ObjectId 'tenant' -Name 'Guest invitation policy' -Severity Medium -Value $authorization.AllowInvitesFrom -Detail 'Members and guests can invite external users.'
        }
        if ($authorization.GuestUserRoleId -eq 'a0b1b346-7cdb-41b6-89f0-59a4b99cafd7') {
            Get-EARow -Code GuestMemberAccess -ObjectId 'tenant' -Name 'Guest directory permissions' -Severity Medium -Detail 'Guests have the same default directory access as members.'
        }

        Get-EAMetric -Name 'Uses service cross-tenant default' -Value $default.IsServiceDefault
        Get-EAMetric -Name 'Trust external MFA' -Value $default.InboundTrust.IsMfaAccepted
        Get-EAMetric -Name 'Trust compliant devices' -Value $default.InboundTrust.IsCompliantDeviceAccepted
        Get-EAMetric -Name 'Trust hybrid joined devices' -Value $default.InboundTrust.IsHybridAzureADJoinedDeviceAccepted
        foreach ($rule in 'B2bCollaborationInbound', 'B2bCollaborationOutbound', 'B2bDirectConnectInbound', 'B2bDirectConnectOutbound') {
            $settings = $default.$rule
            $targets = foreach ($target in $settings.UsersAndGroups.Targets) { $target.Target }
            $apps = foreach ($target in $settings.Applications.Targets) { $target.Target }
            $detail = "Users and groups $($settings.UsersAndGroups.AccessType) [$($targets -join ', ')]. Applications $($settings.Applications.AccessType) [$($apps -join ', ')]."
            Get-EARow -Code CrossTenantAccessDefault -ObjectId $rule -Name $rule -Detail $detail
        }
    }
}

