function Get-EAPrivilegedAppPermissions {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name PrivilegedAppPermissions -Collect {
        $resource = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'" -Property Id,AppRoles -ErrorAction Stop
        if (!$resource.Id) {
            throw 'The Microsoft Graph resource service principal was unavailable.'
        }

        $privileged = 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All', 'Directory.ReadWrite.All',
            'RoleManagement.ReadWrite.Directory', 'DelegatedPermissionGrant.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess',
            'UserAuthenticationMethod.ReadWrite.All', 'Group.ReadWrite.All', 'User.ReadWrite.All',
            'Mail.ReadWrite', 'Mail.Send', 'Sites.FullControl.All', 'DeviceManagementManagedDevices.PrivilegedOperations.All'
        $roles = @{}
        foreach ($role in $resource.AppRoles) {
            if ($role.Value -in $privileged) {
                $roles[[string]$role.Id] = $role.Value
            }
        }

        $assignments = Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $resource.Id -All -ErrorAction Stop
        foreach ($assignment in $assignments) {
            $permission = $roles[[string]$assignment.AppRoleId]
            if ($assignment.PrincipalType -eq 'ServicePrincipal' -and $permission) {
                Get-EARow -Code PrivilegedAppPermission -ObjectId "$($assignment.PrincipalId)/$($assignment.AppRoleId)" -Name $assignment.PrincipalDisplayName -Severity High -Value $permission -Detail 'Microsoft Graph application permission.'
            }
        }
    }
}

