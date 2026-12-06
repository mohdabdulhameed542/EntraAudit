# Changelog

## Unreleased

- CSV exports prefix formula-like text with a single quote and pass non-string values through to the writer.
- PowerShell 7.4 is the minimum supported version. CI runs the checks in a PowerShell 7.4 container alongside Windows and Ubuntu runners.
- Graph module installation uses minimum-inclusive version ranges. The required modules need version 2.41.0 or later and must share a version.
- Audit comparisons keep duplicate findings, use stable IDs for tenant settings, and count added, resolved, unchanged, and severity-changed findings.
- The scoring guide explains deductions, score limits, and how skipped or failed checks affect the score.
- The README has a shorter Quickstart. The usage guide covers selected checks, prior reports, and certificate-based app authentication.
- The permissions guide describes SDK metadata and endpoint requirements directly.

## 2.0.0 - 2026-12-06

- Released EntraAudit as a read-only PowerShell module, incorporating the seven-check scope of TenantHygiene and carrying over tenant inventory and posture checks from the original audit script.
- Replaced the neon report with a self-contained HTML report, CSVs per check, a summary JSON, and an optional finding delta. Removed checkpoint and resume.
- Added certificate thumbprint authentication for app-only runs and removed client-secret authentication.
- Added a permissions matrix, severity-based scoring, mock-only Pester coverage, and Windows and Ubuntu CI.

## 1.0.0 - 2026-04-04

- Released the original single-script Microsoft Entra audit with an HTML report, CSV exports, posture score, and snapshot comparison.
