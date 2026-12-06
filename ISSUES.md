# Good first issues

## Add an Import-Csv severity filter example to the README

Labels: `good first issue`, `documentation`

EntraAudit writes one CSV per selected check, but the README never shows how to read one back. Add a short PowerShell example that loads a check CSV with `Import-Csv` and keeps rows at High severity or above. Take the check name, column names and identifiers from the [sample report](sample/report-example.html), and say which `Invoke-EntraAudit` output directory the CSV comes from.

Done when a reader can paste the example after a run and get a filtered table.

## Test a credential at the end of the review window

Labels: `good first issue`, `tests`

The `AppCredentialExpiry` check reports credentials that expire inside a review window. Pin down the edge of that window.

1. Mock `Get-MgApplication` to return one password credential that expires exactly at the end of the window and one that expires a second later.
2. Call `Get-EAAppCredentialExpiry` with a fixed `-AsOf` in UTC.
3. Assert which of the two credentials appear in the rows.

The tests must pass offline through `./build/Invoke-Checks.ps1`.

## Test the lookback and expiration boundaries for unused PIM eligibility

Labels: `good first issue`, `tests`

The `UnusedPimRoles` cases use a fixed UTC `-AsOf`, a 30-day lookback and no successful activations in the mocked audit log. Each row varies one schedule timestamp; the other stays outside the boundary under test. `Reported` means the check emits an `UnusedPimEligibility` row for the schedule.

| Schedule timestamp | Boundary | One second before | Exactly at | One second after |
| --- | --- | --- | --- | --- |
| Start, with no end date | `-AsOf` minus 30 days | Reported | Reported | Not reported |
| Start, with no end date | `-AsOf` | Not reported | Not reported | Not reported |
| End, with a start 31 days before `-AsOf` | `-AsOf` | Not reported | Not reported | Reported |

## Add a print checklist for the sample report

Labels: `good first issue`, `documentation`

The deliverable is a README-linked `docs/print-checklist.md` based on printing the [sample report](sample/report-example.html) from a desktop browser. The checklist covers these questions:

- Do tables fit the page without awkward wrapping?
- Do section headings stay with the first row of their tables?
- Is severity text readable in grayscale?
