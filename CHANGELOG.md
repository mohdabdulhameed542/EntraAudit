# Changelog

## 2.0.0 - 2026-12-06

- Released EntraAudit as a read-only PowerShell module, incorporating the seven-check scope of TenantHygiene and carrying over tenant inventory and posture checks from the original audit script.
- Replaced the neon report with a self-contained HTML report, CSVs per check, a summary JSON, and an optional finding delta. Removed checkpoint and resume.
- Added certificate thumbprint authentication for app-only runs and removed client-secret authentication.
- Added a permissions matrix, severity-based scoring, mock-only Pester coverage, and Windows and Ubuntu CI.

## 1.0.0 - 2026-04-04

- Released the original single-script Microsoft Entra audit with an HTML report, CSV exports, posture score, and snapshot comparison.
