# Changelog

## 0.1.0 - 2026-12-06

Initial release of EntraAudit, a read-only PowerShell module for auditing a Microsoft Entra tenant through Microsoft Graph.

- Seventeen checks cover tenant inventory, stale accounts, guests, application credentials, privileged application permissions, PIM, sign-in controls, risky identities, devices, licenses and external collaboration.
- Each run writes a self-contained HTML report, one CSV per check and a summary JSON, and can compare against a prior report to list added, resolved, unchanged and severity-changed findings.
- Scoring is severity-based. Skipped and failed checks, for example when a license or permission is missing, are reported and kept out of the score.
- App-only runs authenticate with a certificate thumbprint. Client secrets are not supported.
- CSV exports prefix formula-like text with a single quote.
- PowerShell 7.4 is the minimum version. The Microsoft Graph modules must be 2.41.0 or later and share one version.
- The Conditional Access check treats a legacy-client block as broad when it excludes at most five users and groups, and lists those exclusions. The legacy sign-in check filters on client app on the server, and the weak MFA check raises severity for accounts with an admin role.
- Pester tests mock every Graph call. CI runs on Windows and Ubuntu and in a PowerShell 7.4 container.
