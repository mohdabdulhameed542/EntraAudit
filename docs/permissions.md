# Microsoft Graph permissions

Consent to the permissions for the checks you run. Delegated sign-in also requires a signed-in user with the Entra directory access shown below. Global Reader covers broad read access and is supported by many of these endpoints. Where an endpoint documents a different role, use a supported role such as Directory Readers or Reports Reader. Application permissions are granted to the app registration and require administrator consent.

## Cmdlets and delegated access

The table lists the least-privileged **read** permissions for the v1.0 operations and properties EntraAudit uses. The role column lists a supported role or directory access level for a delegated run.

| Cmdlet and usage | Delegated | Application | Entra role or access | Reference |
| --- | --- | --- | --- | --- |
| `Connect-MgGraph` | Selected check scopes | App registration grants for selected checks | See the selected checks | [Authentication](https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/connect-mggraph) |
| `Get-MgContext` | None | None | None. Reads local session context. | [Context](https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/get-mgcontext) |
| `Get-MgOrganization` for ID and display name | `User.Read` | `Organization.Read.All` | Member user or Global Reader | [List organizations](https://learn.microsoft.com/graph/api/organization-list?view=graph-rest-1.0) |
| `Get-MgUser` for directory list, user type, account state and sign-in activity | `User.Read.All`, plus `AuditLog.Read.All` for sign-in activity | `User.Read.All`, plus `AuditLog.Read.All` for sign-in activity | Member user for directory data. Global Reader or Reports Reader for activity. | [List users](https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0#example-11-get-users-including-their-last-sign-in-time) |
| `Get-MgApplication` | `Application.Read.All` | `Application.Read.All` | Global Reader | [List applications](https://learn.microsoft.com/graph/api/application-list?view=graph-rest-1.0) |
| `Get-MgServicePrincipal` | `Application.Read.All` | `Application.Read.All` | Global Reader | [List service principals](https://learn.microsoft.com/graph/api/serviceprincipal-list?view=graph-rest-1.0) |
| `Get-MgServicePrincipalAppRoleAssignedTo` | `Application.Read.All` | `Application.Read.All` | Directory Readers | [List assignments to a service principal](https://learn.microsoft.com/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0) |
| `Get-MgGroup` | `GroupMember.Read.All` for inventory. `Group.Read.All` for the detailed group check. | `GroupMember.Read.All` for inventory. `Group.Read.All` for the detailed group check. | Member user or Directory Readers | [List groups](https://learn.microsoft.com/graph/api/group-list?view=graph-rest-1.0) |
| `Get-MgGroupOwner` | `GroupMember.Read.All` or `Group.Read.All` already required by the detailed group check | `GroupMember.Read.All` or `Group.Read.All` already required by the detailed group check | Member user or Directory Readers | [List group owners](https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0) |
| `Get-MgDirectoryAdministrativeUnit` | `AdministrativeUnit.Read.All` | `AdministrativeUnit.Read.All` | Member user | [List administrative units](https://learn.microsoft.com/graph/api/directory-list-administrativeunits?view=graph-rest-1.0) |
| `Get-MgIdentityConditionalAccessPolicy` | `Policy.Read.All` | `Policy.Read.All` | Global Reader or Security Reader | [List Conditional Access policies](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0) |
| `Get-MgRiskyUser` | `IdentityRiskyUser.Read.All` | `IdentityRiskyUser.Read.All` | Global Reader or Security Reader | [List risky users](https://learn.microsoft.com/graph/api/riskyuser-list?view=graph-rest-1.0) |
| `Get-MgRiskyServicePrincipal` | `IdentityRiskyServicePrincipal.Read.All` | `IdentityRiskyServicePrincipal.Read.All` | Global Reader or Security Reader | [List risky service principals](https://learn.microsoft.com/graph/api/identityprotectionroot-list-riskyserviceprincipals?view=graph-rest-1.0) |
| `Get-MgDevice` | `Device.Read.All` | `Device.Read.All` | Member user or Directory Readers | [List devices](https://learn.microsoft.com/graph/api/device-list?view=graph-rest-1.0) |
| `Get-MgSubscribedSku` | `LicenseAssignment.Read.All` | `LicenseAssignment.Read.All` | Global Reader or Directory Readers | [List subscribed SKUs](https://learn.microsoft.com/graph/api/subscribedsku-list?view=graph-rest-1.0) |
| `Get-MgPolicyAuthorizationPolicy` | `Policy.Read.All` | `Policy.Read.All` | Global Reader for policy reads. The endpoint lists no additional role restriction. | [Get authorization policy](https://learn.microsoft.com/graph/api/authorizationpolicy-get?view=graph-rest-1.0) |
| `Get-MgPolicyCrossTenantAccessPolicyDefault` | `Policy.Read.All` | `Policy.Read.All` | Global Reader or Security Reader for basic properties | [Get cross-tenant default](https://learn.microsoft.com/graph/api/crosstenantaccesspolicyconfigurationdefault-get?view=graph-rest-1.0) |
| `Get-MgRoleManagementDirectoryRoleDefinition` | `RoleManagement.Read.Directory` | `RoleManagement.Read.Directory` | Global Reader or Directory Readers | [List role definitions](https://learn.microsoft.com/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0) |
| `Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance` | `RoleAssignmentSchedule.Read.Directory` | `RoleAssignmentSchedule.Read.Directory` | Global Reader or Security Reader | [List active role schedule instances](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0) |
| `Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance` | `RoleEligibilitySchedule.Read.Directory` | `RoleEligibilitySchedule.Read.Directory` | Global Reader or Security Reader | [List eligible role schedule instances](https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0) |
| `Get-MgAuditLogDirectoryAudit` | `AuditLog.Read.All` | `AuditLog.Read.All` | Reports Reader or Security Reader | [List directory audit logs](https://learn.microsoft.com/graph/api/directoryaudit-list?view=graph-rest-1.0) |
| `Get-MgAuditLogSignIn` | `AuditLog.Read.All` | `AuditLog.Read.All` | Global Reader or Reports Reader | [List sign-in logs](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0) |
| `Get-MgReportAuthenticationMethodUserRegistrationDetail` | `AuditLog.Read.All` | `AuditLog.Read.All` | Global Reader or Reports Reader | [List authentication registration details](https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0) |

## SDK verification

The permissions were checked against the `Permissions` property of `Find-MgGraphCommand` in Microsoft.Graph.Authentication 2.41.0. This lookup reads SDK metadata locally and needs no tenant connection.

```powershell
Find-MgGraphCommand -Command Get-MgUser -ApiVersion v1.0 |
    Where-Object Uri -EQ '/users' |
    ForEach-Object { $_.Permissions } |
    Format-Table Name, PermissionType, IsLeastPrivilege
```

Some mappings need endpoint context. The SDK marks `User.ReadBasic.All` least privileged for the basic user list, while the audit selects full profile properties and activity. SDK metadata marks an Intune permission for the organization list and a read/write permission for the group list. The audit uses the endpoint's documented identity read permissions. Administrative units' application permission and the cross-tenant default's read permissions appear without a least-privilege flag in the SDK. The endpoint documentation identifies the read selections used here.

## License availability

When Microsoft Graph rejects a check because the tenant lacks the required license, the audit marks that check **Skipped** and records the reason. A permission denial is also reported as **Skipped**. Check the reason in the report before interpreting coverage.
