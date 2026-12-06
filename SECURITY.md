# Reporting a vulnerability

EntraAudit is a read-only PowerShell module that reads a Microsoft Entra tenant through Microsoft Graph and writes local reports. Security reports in scope include credential or token handling in `Connect-EntraAudit`, report or CSV content that could execute when opened, and any call that writes to a tenant.

Open the repository on GitHub, select **Security**, then **Report a vulnerability** to submit a private report. Include the affected version, steps to reproduce using synthetic data, and the impact you observed. Keep tenant identifiers, credentials, and audit artifacts out of the report.
