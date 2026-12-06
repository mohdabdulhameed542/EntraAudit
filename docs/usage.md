# Run EntraAudit

## Install and connect

From the repository root, install the Graph dependencies and import EntraAudit as shown in the [Quickstart](../README.md#quickstart). The install loop uses a minimum-inclusive range for each module. [Install-PSResource version syntax](https://learn.microsoft.com/powershell/module/microsoft.powershell.psresourceget/install-psresource#-version)

If `Install-PSResource` is unavailable, install it with `Install-Module Microsoft.PowerShell.PSResourceGet -Scope CurrentUser`.

For delegated access, use your tenant ID or domain with `Connect-EntraAudit`. Pass the same `-Check` list to the connection and audit commands to request only the scopes for those checks.

```powershell
Connect-EntraAudit -TenantId 'contoso.com' -Check Groups,Devices
$audit = Invoke-EntraAudit -Check Groups,Devices
$audit.ReportPath
```

Each run creates a directory under `./output/`. To choose its location, pass a new or empty directory to `-OutputPath`.

## Compare audits and run individual checks

Pass a previous EntraAudit 2.x `summary.json` from the same tenant to write `delta.json` and include the comparison in the HTML report.

```powershell
Invoke-EntraAudit -Check Groups,Devices -OutputPath ./output/this-week `
    -PreviousSummaryPath ./output/last-week/summary.json
```

Individual check cmdlets return their status and rows directly. List the available cmdlets with `Get-Command -Module EntraAudit -Name 'Get-EA*'`.

```powershell
Get-EADevices -InactiveDays 120
```

## Certificate-based app authentication

Upload the public certificate to the app registration, and place the matching certificate with its private key in the runner's certificate store. Grant the app registration the Microsoft Graph application permissions for the selected checks and obtain administrator consent. [See the application column in the permissions matrix.](permissions.md)

Replace the placeholders with the app's client ID, the tenant ID or domain, and the certificate thumbprint. Run the audit in the same PowerShell process as the connection. [Microsoft Graph PowerShell authentication](https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/connect-mggraph)

```powershell
Connect-MgGraph -ClientId '00000000-0000-0000-0000-000000000000' -TenantId 'contoso.com' `
    -CertificateThumbprint '0000000000000000000000000000000000000000' -NoWelcome
Invoke-EntraAudit
```

`Connect-EntraAudit` also accepts `-ClientId`, `-TenantId`, and `-CertificateThumbprint` for app-only runs.

For workload identity federation, use the runner's federated identity to establish a Microsoft Graph context before calling `Invoke-EntraAudit` in the same PowerShell process.

## Run offline checks

Install the build dependencies once, then run the checks from the repository root. The tests use mocked Graph responses and require no tenant connection.

```powershell
Install-PSResource -Name Pester -Version '[5.7.1,)' -Scope CurrentUser -TrustRepository
Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser -TrustRepository
./build/Invoke-Checks.ps1
```
