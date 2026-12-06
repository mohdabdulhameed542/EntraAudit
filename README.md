# EntraAudit

EntraAudit is a read-only PowerShell module for reviewing Microsoft Entra ID. Run it to find stale accounts and guests, review privileged access and sign-in controls, and produce a local record you can compare with a later audit. It writes a self-contained HTML report, a CSV for each selected check, and a JSON summary. [View the report generated from sample data.](sample/report-example.html)

## Quickstart

Install the Microsoft Graph modules listed in the manifest from PowerShell 7, then import EntraAudit from the repository root. If your version of PowerShell lacks `Install-PSResource`, first run `Install-Module Microsoft.PowerShell.PSResourceGet -Scope CurrentUser`.

```powershell
$manifest = Import-PowerShellDataFile ./src/EntraAudit/EntraAudit.psd1
foreach ($requirement in $manifest.RequiredModules) {
    Install-PSResource -Name $requirement.ModuleName -Version $requirement.ModuleVersion -Scope CurrentUser -TrustRepository
}

Import-Module ./src/EntraAudit/EntraAudit.psd1
Connect-EntraAudit -TenantId '<tenant-id-or-domain>'
$audit = Invoke-EntraAudit
$audit.ReportPath
```

For a shorter audit, request scopes for the same checks you plan to run. Supply a previous EntraAudit 2.x `summary.json` from the same tenant to generate `delta.json` and include the comparison in the report. Each run uses a new output directory by default. When you pass `-OutputPath`, choose a new or empty directory.

```powershell
Connect-EntraAudit -TenantId '<tenant-id-or-domain>' -Check Groups,Devices
Invoke-EntraAudit -Check Groups,Devices -OutputPath ./output/this-week `
    -PreviousSummaryPath ./output/last-week/summary.json

Get-EADevices -InactiveDays 120
Get-Command -Module EntraAudit -Name 'Get-EA*'
```

For unattended runs, grant the read-only **application** permissions to the app registration and install a certificate with an accessible private key in the certificate store used by the runner.

```powershell
Connect-EntraAudit -TenantId '<tenant-id>' -ClientId '<app-id>' -CertificateThumbprint '<40-hex-character-thumbprint>'
Invoke-EntraAudit
```

Use a certificate or workload identity federation for automation. Client secrets were removed because shared passwords can be copied and replayed. For federation, authenticate to Microsoft Graph in the same PowerShell process through your runner's federated identity and then call `Invoke-EntraAudit` with that existing Graph context.

To run the offline checks, install the build dependencies once and then run the build with no Graph sign-in.

```powershell
Install-PSResource -Name Pester -Version '[5.7.1,)' -Scope CurrentUser -TrustRepository
Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser -TrustRepository
./build/Invoke-Checks.ps1
```

## Requirements and permissions

- PowerShell 7.2 or later. Use a consistent Microsoft Graph SDK version across the modules in the manifest, with 2.41.0 as the minimum.
- A Microsoft Entra work or school tenant. Delegated runs need Graph consent and a supported Entra role. App-only runs need administrator consent for the applicable Graph application permissions. [See the permission and role matrix.](docs/permissions.md)
- Store audit outputs where access is limited to the intended readers. Reports can include account names, directory IDs, and policy settings.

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
- Stale identity checks use the last recorded successful sign-in, or creation time when a sign-in timestamp is unavailable. Sign-in and PIM findings are bounded by Graph's available records and retention. Legacy client categories and MFA registration indicate what Graph observed. They cannot establish the exact authentication protocol or MFA method used for every sign-in.
- Privileged app permissions checks application grants for a curated set of Microsoft Graph permissions. Delegated grants and permissions for other APIs are outside that check's scope.
- Group ownership is based on owners Graph returns. Some synchronized or Exchange-managed group types have no owner data in Graph v1.0, and service principal owners may be omitted. Dynamic distribution groups are outside the group inventory.
- Conditional Access checks for a broadly scoped block for each legacy client category. Review granular policy combinations, policy exclusions, and security defaults separately. Global Administrator counts cover distinct tenant-wide active principals from role schedules, counting each role-assignable group as one principal.
