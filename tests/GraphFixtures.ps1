function Initialize-EAGraphMock {
    Mock Connect-MgGraph -ModuleName EntraAudit
    Mock Get-MgContext -ModuleName EntraAudit { [pscustomobject]@{ TenantId = 'example-tenant' } }
    Mock Get-MgUser -ModuleName EntraAudit
    Mock Get-MgOrganization -ModuleName EntraAudit { [pscustomobject]@{ DisplayName = 'Example research tenant' } }
    Mock Get-MgGroup -ModuleName EntraAudit
    Mock Get-MgGroupOwner -ModuleName EntraAudit { [pscustomobject]@{ Id = 'owner-1' } }
    Mock Get-MgApplication -ModuleName EntraAudit
    Mock Get-MgServicePrincipal -ModuleName EntraAudit
    Mock Get-MgServicePrincipal -ModuleName EntraAudit -ParameterFilter { $Filter -like 'appId eq*' } {
        [pscustomobject]@{ Id = 'graph'; AppRoles = @([pscustomobject]@{ Id = 'powerful'; Value = 'Directory.ReadWrite.All' }) }
    }
    Mock Get-MgServicePrincipalAppRoleAssignedTo -ModuleName EntraAudit {
        [pscustomobject]@{ PrincipalType = 'ServicePrincipal'; AppRoleId = 'ordinary'; PrincipalId = 'ordinary-app' }
    }
    Mock Get-MgDirectoryAdministrativeUnit -ModuleName EntraAudit
    Mock Get-MgIdentityConditionalAccessPolicy -ModuleName EntraAudit {
        [pscustomobject]@{
            Id = 'baseline'
            DisplayName = 'Block legacy authentication'
            State = 'enabled'
            Conditions = @{
                ClientAppTypes = 'exchangeActiveSync', 'other'
                Users = @{ IncludeUsers = @('All') }
                Applications = @{ IncludeApplications = @('All') }
            }
            GrantControls = @{ BuiltInControls = @('block') }
        }
    }
    Mock Get-MgRiskyUser -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'past-user-risk'; RiskState = 'remediated'; RiskLevel = 'high' }
    }
    Mock Get-MgRiskyServicePrincipal -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'past-app-risk'; RiskState = 'dismissed'; RiskLevel = 'high' }
    }
    Mock Get-MgDevice -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'new-device'; DisplayName = 'New device'; IsCompliant = $null }
    }
    Mock Get-MgSubscribedSku -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'sku'; SkuPartNumber = 'EXAMPLE'; PrepaidUnits = @{ Enabled = 50 }; ConsumedUnits = 45; CapabilityStatus = 'Enabled' }
    }
    Mock Get-MgPolicyAuthorizationPolicy -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'authorization'; AllowInvitesFrom = 'adminsAndGuestInviters'; GuestUserRoleId = 'restricted' }
    }
    Mock Get-MgPolicyCrossTenantAccessPolicyDefault -ModuleName EntraAudit {
        $allow = @{
            UsersAndGroups = @{ AccessType = 'allowed'; Targets = @(@{ Target = 'AllUsers' }) }
            Applications = @{ AccessType = 'allowed'; Targets = @(@{ Target = 'AllApplications' }) }
        }
        $block = @{
            UsersAndGroups = @{ AccessType = 'blocked'; Targets = @(@{ Target = 'AllUsers' }) }
            Applications = @{ AccessType = 'blocked'; Targets = @(@{ Target = 'AllApplications' }) }
        }
        [pscustomobject]@{
            IsServiceDefault = $true
            InboundTrust = @{ IsMfaAccepted = $false; IsCompliantDeviceAccepted = $false; IsHybridAzureADJoinedDeviceAccepted = $false }
            B2bCollaborationInbound = $allow
            B2bCollaborationOutbound = $allow
            B2bDirectConnectInbound = $block
            B2bDirectConnectOutbound = $block
        }
    }
    Mock Get-MgRoleManagementDirectoryRoleDefinition -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'ga'; DisplayName = 'Global Administrator'; TemplateId = '62e90394-69f5-4237-9190-012177145e10' }
    }
    Mock Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -ModuleName EntraAudit
    Mock Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -ModuleName EntraAudit
    Mock Get-MgAuditLogDirectoryAudit -ModuleName EntraAudit
    Mock Get-MgAuditLogSignIn -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'modern-event'; ClientAppUsed = 'Browser'; Status = @{ ErrorCode = 0 } }
    }
    Mock Get-MgReportAuthenticationMethodUserRegistrationDetail -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'registered'; IsMfaRegistered = $true; MethodsRegistered = @('fido2') }
    }
}

function Initialize-EAExampleGraphMock {
    Mock Get-MgUser -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'u1'; UserType = 'Member'; AccountEnabled = $true; UserPrincipalName = 'alex@example.test'; CreatedDateTime = '2026-01-01Z' }
        [pscustomobject]@{ Id = 'g1'; UserType = 'Guest'; AccountEnabled = $true; UserPrincipalName = 'sam@example.test'; CreatedDateTime = '2026-01-01Z' }
    }
    Mock Get-MgUser -ModuleName EntraAudit -ParameterFilter { $Filter -like '*Member*' } {
        [pscustomobject]@{ Id = 'u1'; UserPrincipalName = 'alex@example.test'; CreatedDateTime = '2026-01-01Z' }
        [pscustomobject]@{ Id = 'u2'; UserPrincipalName = 'active@example.test'; CreatedDateTime = '2026-01-01Z'; SignInActivity = @{ LastSuccessfulSignInDateTime = '2026-11-30Z' } }
    }
    Mock Get-MgUser -ModuleName EntraAudit -ParameterFilter { $Filter -like '*Guest*' } {
        [pscustomobject]@{ Id = 'g1'; UserPrincipalName = 'sam@example.test'; AccountEnabled = $true; ExternalUserState = 'PendingAcceptance'; CreatedDateTime = '2026-01-01Z' }
        [pscustomobject]@{ Id = 'g2'; UserPrincipalName = 'disabled@example.test'; AccountEnabled = $false; CreatedDateTime = '2026-01-01Z' }
        [pscustomobject]@{ Id = 'g3'; UserPrincipalName = 'partner@example.test'; AccountEnabled = $true; ExternalUserState = 'Accepted'; CreatedDateTime = '2026-01-01Z'; SignInActivity = @{ LastSuccessfulSignInDateTime = '2026-06-15Z' } }
    }
    Mock Get-MgApplication -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'app1'; DisplayName = 'Research & Analytics'; PasswordCredentials = @(@{ KeyId = 'secret1'; EndDateTime = '2026-12-23Z' }); KeyCredentials = @(@{ KeyId = 'future'; EndDateTime = '2028-12-01Z' }) }
    }
    Mock Get-MgServicePrincipal -ModuleName EntraAudit -ParameterFilter { !$Filter } {
        [pscustomobject]@{ Id = 'app2'; DisplayName = 'Research gateway'; KeyCredentials = @(@{ KeyId = 'cert1'; EndDateTime = '2026-11-30Z' }) }
    }
    Mock Get-MgServicePrincipalAppRoleAssignedTo -ModuleName EntraAudit {
        [pscustomobject]@{ PrincipalType = 'ServicePrincipal'; PrincipalId = 'app1'; PrincipalDisplayName = 'Research & Analytics'; AppRoleId = 'powerful' }
        [pscustomobject]@{ PrincipalType = 'User'; PrincipalId = 'u2'; PrincipalDisplayName = 'Active user'; AppRoleId = 'powerful' }
    }
    Mock Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'eligibility1'; PrincipalId = 'u1'; RoleDefinitionId = 'ga'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01Z' }
        [pscustomobject]@{ Id = 'eligibility2'; PrincipalId = 'u2'; RoleDefinitionId = 'ga'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01Z' }
        [pscustomobject]@{ Id = 'future'; PrincipalId = 'u3'; RoleDefinitionId = 'ga'; DirectoryScopeId = '/'; StartDateTime = '2027-01-01Z' }
    }
    Mock Get-MgAuditLogDirectoryAudit -ModuleName EntraAudit {
        [pscustomobject]@{
            Result = 'success'
            TargetResources = @(
                @{ Id = 'u2'; Type = 'User' }
                @{ Id = 'role-instance'; Type = 'Role'; ModifiedProperties = @(@{ DisplayName = 'Role.TemplateId'; NewValue = '"62e90394-69f5-4237-9190-012177145e10"' }) }
            )
        }
    }
    Mock Get-MgAuditLogSignIn -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'legacy'; UserPrincipalName = 'alex@example.test'; ClientAppUsed = 'IMAP4'; Status = @{ ErrorCode = 0 } }
        [pscustomobject]@{ Id = 'legacy-failed'; UserPrincipalName = 'alex@example.test'; ClientAppUsed = 'POP3'; Status = @{ ErrorCode = 50126 } }
    }
    Mock Get-MgReportAuthenticationMethodUserRegistrationDetail -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'u1'; UserPrincipalName = 'alex@example.test'; IsMfaRegistered = $true; MethodsRegistered = @('mobilePhone') }
        [pscustomobject]@{ Id = 'u2'; UserPrincipalName = 'active@example.test'; IsMfaRegistered = $false }
    }
    Mock Get-MgGroup -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'group1'; DisplayName = '<Lab admins>'; IsAssignableToRole = $true }
        [pscustomobject]@{ Id = 'group2'; DisplayName = 'Research team'; GroupTypes = @('DynamicMembership'); MembershipRule = '(user.department -eq "Research")'; MembershipRuleProcessingState = 'On' }
    }
    Mock Get-MgGroupOwner -ModuleName EntraAudit -ParameterFilter { $GroupId -eq 'group1' }
    Mock Get-MgDirectoryAdministrativeUnit -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'au-1'; DisplayName = 'Research'; IsMemberManagementRestricted = $true }
        [pscustomobject]@{ Id = 'au-2'; DisplayName = 'Support'; IsMemberManagementRestricted = $false }
    }
    Mock Get-MgIdentityConditionalAccessPolicy -ModuleName EntraAudit {
        [pscustomobject]@{
            Id = 'report-only'
            DisplayName = 'Legacy client block pilot'
            State = 'enabledForReportingButNotEnforced'
            Conditions = @{
                ClientAppTypes = 'exchangeActiveSync', 'other'
                Users = @{ IncludeUsers = @('All'); ExcludeUsers = @(1..10) }
                Applications = @{ IncludeApplications = @('All') }
            }
            GrantControls = @{ BuiltInControls = @('block') }
        }
    }
    Mock Get-MgRiskyUser -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'u1'; UserPrincipalName = 'alex@example.test'; RiskState = 'atRisk'; RiskLevel = 'high' }
    }
    Mock Get-MgRiskyServicePrincipal -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'app1'; DisplayName = 'Research & Analytics'; RiskState = 'confirmedCompromised'; RiskLevel = 'high' }
    }
    Mock Get-MgDevice -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'device1'; DisplayName = 'Research laptop'; IsCompliant = $false; OperatingSystem = 'Windows'; ApproximateLastSignInDateTime = '2026-01-01Z' }
    }
    Mock Get-MgSubscribedSku -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'sku'; SkuPartNumber = 'EXAMPLE'; PrepaidUnits = @{ Enabled = 50 }; ConsumedUnits = 51; CapabilityStatus = 'Enabled' }
    }
    Mock Get-MgPolicyAuthorizationPolicy -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'authorization'; AllowInvitesFrom = 'everyone'; GuestUserRoleId = 'a0b1b346-7cdb-41b6-89f0-59a4b99cafd7'; AllowEmailVerifiedUsersToJoinOrganization = $false }
    }
    Mock Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -ModuleName EntraAudit {
        [pscustomobject]@{ Id = 'active-1'; PrincipalId = 'u1'; RoleDefinitionId = 'ga'; DirectoryScopeId = '/'; AssignmentType = 'Assigned' }
        [pscustomobject]@{ Id = 'active-2'; PrincipalId = 'u2'; RoleDefinitionId = 'ga'; DirectoryScopeId = '/'; AssignmentType = 'Activated'; EndDateTime = '2026-12-07Z' }
        [pscustomobject]@{ Id = 'expired'; PrincipalId = 'u3'; RoleDefinitionId = 'ga'; DirectoryScopeId = '/'; AssignmentType = 'Assigned'; EndDateTime = '2026-11-01Z' }
    }
}
