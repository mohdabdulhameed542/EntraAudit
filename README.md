# Entra Neon Audit

Production-ready Microsoft Entra ID identity security audit script with a cyberpunk-themed executive HTML report.

## Why This Repo Pops
1. Secret/certificate expiry intelligence for app registrations and service principals.
2. Executive posture score (0-100) with RAG status for leadership reporting.
3. Actionable remediation guidance per WARNING/CRITICAL finding.

## Script
- Path: `scripts/EntraAudit.ps1`
- Type: single, self-contained PowerShell script
- Safety: read-only Graph calls only (no tenant modifications)

## Features
- Enterprise-scale Graph collection with pagination and retry/backoff.
- Checkpoint and resume via temp JSON state file.
- Graceful degradation by section for permission or licensing gaps.
- Delta reporting against previous snapshot with trend arrows.
- CSV exports for high-value remediation datasets.
- Multi-audience report design:
  - Engineers: technical metrics and endpoint sources
  - CISO: score, RAG, top critical findings, narrative
  - Auditors: formal scope, timestamps, evidence sources

## Parameters
- `-TenantId` (optional)
- `-OutputPath` (optional, default script directory)
- `-SkipSections` (array)
- `-ExportCsv` (switch)
- `-DeltaReport` (switch)

## Requirements
- PowerShell 7.2+
- Microsoft.Graph 2.x+
- Microsoft Graph delegated/app permissions (requested at login)

## Quick Start
```powershell
pwsh ./scripts/EntraAudit.ps1 -TenantId "<tenant-guid>" -OutputPath "./output"
```

The script uses a direct `Connect-MgGraph` interactive sign-in with required scopes.

## With Delta and CSV Exports
```powershell
pwsh ./scripts/EntraAudit.ps1 -TenantId "<tenant-guid>" -OutputPath "./output" -DeltaReport -ExportCsv
```

## Skip Slow Sections Example
```powershell
pwsh ./scripts/EntraAudit.ps1 -TenantId "<tenant-guid>" -SkipSections @('Devices','Licenses')
```

## Outputs
- HTML report:
  - `EntraAudit_<TenantName>_<Timestamp>.html`
- JSON snapshot:
  - `EntraAudit_<TenantName>_<Timestamp>_Snapshot.json`
- Optional CSV exports:
  - `ExpiringSecretsAndCertificates.csv`
  - `UsersWithNoMfa.csv`
  - `StaleUsers.csv`
  - `OrphanedApps.csv`
  - `PrivilegedRoleAssignments.csv`
  - `RiskyUsers.csv`

## Report Design
- Cyberpunk visual theme with neon palette and scanline overlay.
- Fixed sidebar with section anchors and scroll spy.
- Collapsible sections and sortable tables.
- Chart.js visualizations for key risk domains.

## Author Metadata
Edit these fields in `scripts/EntraAudit.ps1`:
- `Author = '[YOUR NAME]'`
- `Repository = '[YOUR GITHUB URL]'`
- `Version = '1.0.0'`

## Disclaimer
This tool is intended for security assessment and governance workflows. Validate findings in your own tenant context before remediation.
