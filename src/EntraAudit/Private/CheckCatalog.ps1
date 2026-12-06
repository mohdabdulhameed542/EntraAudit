$script:CheckScopes = [ordered]@{
    TenantOverview           = @('User.Read', 'User.Read.All', 'GroupMember.Read.All', 'Application.Read.All')
    StaleAccounts            = @('User.Read.All', 'AuditLog.Read.All')
    Guests                   = @('User.Read.All', 'AuditLog.Read.All')
    AppCredentialExpiry      = @('Application.Read.All')
    PrivilegedAppPermissions = @('Application.Read.All')
    UnusedPimRoles           = @('RoleEligibilitySchedule.Read.Directory', 'RoleManagement.Read.Directory', 'AuditLog.Read.All')
    LegacyAuthSignIns        = @('AuditLog.Read.All')
    WeakMfaMethods           = @('AuditLog.Read.All')
    Groups                   = @('Group.Read.All')
    AdministrativeUnits      = @('AdministrativeUnit.Read.All')
    ConditionalAccess        = @('Policy.Read.All')
    RiskyUsers               = @('IdentityRiskyUser.Read.All')
    RiskyServicePrincipals   = @('IdentityRiskyServicePrincipal.Read.All')
    Devices                  = @('Device.Read.All')
    LicenseSummary           = @('LicenseAssignment.Read.All')
    ExternalCollaboration    = @('Policy.Read.All')
    AdminRoleAssignments     = @('RoleManagement.Read.Directory', 'RoleAssignmentSchedule.Read.Directory', 'RoleEligibilitySchedule.Read.Directory')
}

function Resolve-EACheck {
    param([string[]]$Check)

    foreach ($name in $Check) {
        if (!$script:CheckScopes.Contains($name)) {
            throw "Unknown audit check '$name'. Valid checks are $($script:CheckScopes.Keys -join ', ')."
        }
    }

    $script:CheckScopes.Keys | Where-Object { $_ -in $Check }
}

