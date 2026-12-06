# Good first issues

## Add an Import-Csv severity filter example to the README

**Labels:** `good first issue`, `documentation`

**Description:** Add a README example that uses `Import-Csv` to filter findings by severity. EntraAudit writes a CSV for each selected check. Use the check names, column names and identifiers shown in the [sample report](sample/report-example.html). Do not invent values that the sample report does not contain.

**Acceptance criteria:**

- The README has a short PowerShell example that reads a check CSV with `Import-Csv` and filters rows by severity.
- The example uses names and identifiers that appear in `sample/report-example.html`.
- The example states which `Invoke-EntraAudit` output directory the CSV comes from.

## Test a credential at the end of the review window

**Labels:** `good first issue`, `tests`

**Description:** Add Pester cases for the `AppCredentialExpiry` check: one credential that expires exactly at the end of the review window and one that expires a second later. Use mocked Graph responses and fixed UTC dates.

**Acceptance criteria:**

- Each test asserts whether `Get-EAAppCredentialExpiry` reports the credential.
- The tests use fixed UTC dates and do not depend on the current time.
- `./build/Invoke-Checks.ps1` passes without a Graph sign-in.

## Test role eligibility at activation boundaries

**Labels:** `good first issue`, `tests`

**Description:** Add Pester cases for the `UnusedPimRoles` check that cover an eligibility at its activation start and at its expiration. Use mocked Graph responses and fixed UTC dates.

**Acceptance criteria:**

- Each test asserts the result that `Get-EAUnusedPimRoles` returns for that boundary.
- The tests use fixed UTC dates and do not depend on the current time.
- `./build/Invoke-Checks.ps1` passes without a Graph sign-in.

## Add a print checklist for the sample report

**Labels:** `good first issue`, `documentation`

**Description:** Add a checklist in `docs/` for printing the [sample report](sample/report-example.html). It covers table wrapping, section headings and readability in grayscale.

**Acceptance criteria:**

- Each item can be answered yes or no from a printed copy of `sample/report-example.html`.
- The checklist notes any problem found while printing the sample report.
- The README links to the checklist.
