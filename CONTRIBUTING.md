# Contributing

Install the Graph modules and build dependencies, then run `./build/Invoke-Checks.ps1` before opening a pull request. [Quickstart](README.md#quickstart) · [Offline checks](docs/usage.md#run-offline-checks)

- Use typed Microsoft Graph read cmdlets. Keep check results in the shared row format so the runner can export them to HTML, CSV, and JSON.
- For a new or changed Graph call, use `Find-MgGraphCommand` and the endpoint documentation to identify the delegated and application permissions. Update the [permissions matrix](docs/permissions.md).
- Mock every Graph call in Pester. Include a finding case, a healthy case, and any new skip behavior. Keep test fixtures and sample data synthetic.
- Update the changelog when a change affects audit behavior, permissions, or output.

When the report changes, refresh the sample with the fixed test fixture.

```powershell
$env:ENTRAAUDIT_SAMPLE_PATH = Join-Path $PWD 'sample/report-example.html'
try {
    ./build/Invoke-Checks.ps1
} finally {
    Remove-Item Env:ENTRAAUDIT_SAMPLE_PATH
}
```
