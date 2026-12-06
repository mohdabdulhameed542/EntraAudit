# Microsoft Graph permissions

Consent to the permissions for the checks you run. Delegated sign-in also requires a signed-in user with the Entra directory access shown below. Global Reader covers broad read access and is supported by many of these endpoints. Where an endpoint documents a different role, use a supported role such as Directory Readers or Reports Reader. Application permissions are granted to the app registration and require administrator consent.

## Cmdlets and delegated access

The table lists the least-privileged **read** permissions for the v1.0 operations and properties EntraAudit uses. The role column lists a supported role or directory access level for a delegated run.

| Cmdlet and usage | Permission | Entra role or access | Reference |
| --- | --- | --- | --- |
| `Connect-MgGraph` | Requests the scopes of the selected checks. App-only runs use the grants on the app registration. | Depends on the selected checks | [Authentication](https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/connect-mggraph) |
| `Get-MgOrganization` for ID and display name | Delegated: `User.Read`. Application: `Organization.Read.All`. | Member user or Global Reader | [List organizations](https://learn.microsoft.com/graph/api/organization-list?view=graph-rest-1.0) |
| `Get-MgUser` for directory list, user type, account state and sign-in activity | `User.Read.All`, plus `AuditLog.Read.All` for sign-in activity (delegated and application) | Member user for directory data. Global Reader or Reports Reader for activity. | [List users](https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0#example-11-get-users-including-their-last-sign-in-time) |
| `Get-MgApplication` | `Application.Read.All` (delegated and application) | Global Reader | [List applications](https://learn.microsoft.com/graph/api/application-list?view=graph-rest-1.0) |
| `Get-MgServicePrincipal` | `Application.Read.All` (delegated and application) | Global Reader | [List service principals](https://learn.microsoft.com/graph/api/serviceprincipal-list?view=graph-rest-1.0) |
| `Get-MgServicePrincipalAppRoleAssignedTo` | `Application.Read.All` (delegated and application) | Directory Readers | [List assignments to a service principal](https://learn.microsoft.com/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0) |
| `Get-MgGroup` | `GroupMember.Read.All` for inventory. `Group.Read.All` for the detailed group check. (delegated and application) | Member user or Directory Readers | [List groups](https://learn.microsoft.com/graph/api/group-list?view=graph-rest-1.0) |
| `Get-MgGroupOwner` | `GroupMember.Read.All` or `Group.Read.All`, whichever the group checks already request (delegated and application) | Member user or Directory Readers | [List group owners](https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0) |
| `Get-MgDirectoryAdministrativeUnit` | `AdministrativeUnit.Read.All` (delegated and application) | Member user | [List administrative units](https://learn.microsoft.com/graph/api/directory-list-administrativeunits?view=graph-rest-1.0) |
| `Get-MgIdentityConditionalAccessPolicy` | `Policy.Read.All` (delegated and application) | Global Reader or Security Reader | [List Conditional Access policies](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0) |
| `Get-MgRiskyUser` | `IdentityRiskyUser.Read.All` (delegated and application) | Global Reader or Security Reader | [List risky users](https://learn.microsoft.com/graph/api/riskyuser-list?view=graph-rest-1.0) |
| `Get-MgRiskyServicePrincipal` | `IdentityRiskyServicePrincipal.Read.All` (delegated and application) | Global Reader or Security Reader | [List risky service principals](https://learn.microsoft.com/graph/api/identityprotectionroot-list-riskyserviceprincipals?view=graph-rest-1.0) |
| `Get-MgDevice` | `Device.Read.All` (delegated and application) | Member user or Directory Readers | [List devices](https://learn.microsoft.com/graph/api/device-list?view=graph-rest-1.0) |
| `Get-MgSubscribedSku` | `LicenseAssignment.Read.All` (delegated and application) | Global Reader or Directory Readers | [List subscribed SKUs](https://learn.microsoft.com/graph/api/subscribedsku-list?view=graph-rest-1.0) |
| `Get-MgPolicyAuthorizationPolicy` | `Policy.Read.All` (delegated and application) | Global Reader. The endpoint page names no further role. | [Get authorization policy](https://learn.microsoft.com/graph/api/authorizationpolicy-get?view=graph-rest-1.0) |
| `Get-MgPolicyCrossTenantAccessPolicyDefault` | `Policy.Read.All` (delegated and application) | Global Reader or Security Reader for basic properties | [Get cross-tenant default](https://learn.microsoft.com/graph/api/crosstenantaccesspolicyconfigurationdefault-get?view=graph-rest-1.0) |
| `Get-MgRoleManagementDirectoryRoleDefinition` | `RoleManagement.Read.Directory` (delegated and application) | Global Reader or Directory Readers | [List role definitions](https://learn.microsoft.com/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0) |
| `Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance` | `RoleAssignmentSchedule.Read.Directory` (delegated and application) | Global Reader or Security Reader | [List active role schedule instances](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0) |
| `Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance` | `RoleEligibilitySchedule.Read.Directory` (delegated and application) | Global Reader or Security Reader | [List eligible role schedule instances](https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0) |
| `Get-MgAuditLogDirectoryAudit` | `AuditLog.Read.All` (delegated and application) | Reports Reader or Security Reader | [List directory audit logs](https://learn.microsoft.com/graph/api/directoryaudit-list?view=graph-rest-1.0) |
| `Get-MgAuditLogSignIn` | `AuditLog.Read.All` (delegated and application) | Global Reader, Reports Reader, Security Administrator, Security Operator or Security Reader | [List sign-in logs](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0) |
| `Get-MgReportAuthenticationMethodUserRegistrationDetail` | `AuditLog.Read.All` (delegated and application) | Global Reader or Reports Reader | [List authentication registration details](https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0) |

## SDK permission metadata

The `Permissions` property of `Find-MgGraphCommand` lists the SDK permission metadata for a command. This lookup needs no tenant connection.

```powershell
Find-MgGraphCommand -Command Get-MgUser -ApiVersion v1.0 |
    Where-Object Uri -EQ '/users' |
    ForEach-Object { $_.Permissions } |
    Format-Table Name, PermissionType, IsLeastPrivilege
```

The SDK metadata and the endpoint pages differ in a few places. For the basic user list the SDK marks `User.ReadBasic.All` as least privileged, but the audit also reads profile properties and sign-in activity, so it needs `User.Read.All` and `AuditLog.Read.All`. The SDK maps the organization list to an Intune permission and the group list to a read/write permission, so the audit follows the identity read permissions on the endpoint pages. For the administrative unit list and the cross-tenant default, the SDK flags no least-privilege permission, and the endpoint pages name `AdministrativeUnit.Read.All` and `Policy.Read.All`.

## License availability

When Microsoft Graph rejects a check because the tenant lacks the required license, the audit marks that check **Skipped** and records the reason. A permission denial is also reported as **Skipped**. Check the reason in the report before interpreting coverage.
