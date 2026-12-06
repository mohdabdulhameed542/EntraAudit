# EntraAudit

EntraAudit is a read-only PowerShell module for reviewing Microsoft Entra ID. Use it to find stale accounts and guests, review privileged access and sign-in controls, and compare findings across audits. [View the sample report.](sample/report-example.html)

## Quickstart

```powershell
$manifest = Import-PowerShellDataFile ./src/EntraAudit/EntraAudit.psd1
foreach ($requirement in $manifest.RequiredModules) {
    Install-Module -Name $requirement.ModuleName -RequiredVersion 2.41.0 -Scope CurrentUser -Repository PSGallery -Force
}
Import-Module ./src/EntraAudit/EntraAudit.psd1
Connect-EntraAudit -TenantId 'contoso.com'
Invoke-EntraAudit
```

Run these commands from the repository root with your tenant ID or domain. Each run writes reports to a new directory under `./output/`. [See the usage guide for selected checks, repeat audits, and app authentication.](docs/usage.md)

## Requirements and permissions

- PowerShell 7.4 or later.
- All Microsoft.Graph modules in the manifest must share the same version. Quickstart and CI pin them to 2.41.0, the manifest minimum, using [`Install-Module -RequiredVersion`](https://learn.microsoft.com/powershell/module/powershellget/install-module?view=powershellget-2.x#-requiredversion).
- A Microsoft Entra work or school tenant. Delegated runs need Graph consent and a supported Entra role. App-only runs need administrator consent for the applicable Graph application permissions. [See the permission and role matrix.](docs/permissions.md)

## Output

Each run writes `report.html`, a CSV for each selected check, and `summary.json`. A run with `-PreviousSummaryPath` also writes `delta.json`.

CSV export prefixes text with a single quote when it starts with `=`, `+`, `-`, `@`, a tab, a carriage return, a line feed, or whitespace followed by one of the four formula characters.

Store audit outputs where access is limited to the intended readers. Reports can include account names, directory IDs, and policy settings.

## Design

| Area | Checks |
| --- | --- |
| Tenant and lifecycle | `TenantOverview`, `StaleAccounts`, `Guests`, `Devices`, `LicenseSummary` |
| Applications | `AppCredentialExpiry`, `PrivilegedAppPermissions` |
| Administration | `Groups`, `AdministrativeUnits`, `UnusedPimRoles`, `AdminRoleAssignments` |
| Sign-in controls and risk | `ConditionalAccess`, `LegacyAuthSignIns`, `WeakMfaMethods`, `RiskyUsers`, `RiskyServicePrincipals`, `ExternalCollaboration` |

Each check uses typed Microsoft Graph v1.0 read cmdlets and can run on its own as `Get-EA<Check>`. It returns a status, a reason when applicable, and rows of findings or observations. The runner captures permission and license denials as skipped checks and records other collection failures as errors. Unavailable checks are visible in every output format. [See how the posture score and delta are calculated.](docs/scoring.md)

## Limitations

- CI runs with mocked Graph responses only. It never signs in or runs an audit against a live tenant.
- Stale identity checks use the last recorded successful sign-in, or creation time when a sign-in timestamp is unavailable. Sign-in and PIM findings are bounded by Graph's available records and retention. Legacy client categories and MFA registration indicate what Graph observed. They cannot establish the exact authentication protocol or MFA method used for every sign-in. The v1.0 sign-in list returns [interactive and successful federated sign-ins](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0), so the legacy sign-in check does not see non-interactive legacy sign-ins.
- The [MFA registration list](https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0) omits disabled users. After retrieving the registrations, `WeakMfaMethods` evaluates only rows with `UserType` set to `member`.
- Privileged app permissions checks application grants for a curated set of Microsoft Graph permissions. Delegated grants and permissions for other APIs are outside that check's scope.
- Group ownership is based on owners Graph returns. Some synchronized or Exchange-managed group types have no owner data in Graph v1.0, and service principal owners may be omitted. Dynamic distribution groups are outside the group inventory.
- Conditional Access checks for a broadly scoped block for each legacy client category. A policy with an [application filter](https://learn.microsoft.com/graph/api/resources/conditionalaccessapplications?view=graph-rest-1.0) does not count as broad. An otherwise broad block can exclude up to five users and groups in total; `LegacyBlockExclusions` lists their IDs. A group counts as one exclusion whatever its size, so review membership of each listed group. Review granular policy combinations and security defaults separately. Global Administrator counts cover distinct tenant-wide active principals from role schedules, counting each role-assignable group as one principal.
