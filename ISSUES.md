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

## Test role eligibility at activation boundaries

Labels: `good first issue`, `tests`

Add Pester cases for `UnusedPimRoles` at these three instants, each with a mocked eligibility schedule and a fixed UTC `-AsOf`:

| Instant | What to assert |
| --- | --- |
| Eligibility starts exactly at `-AsOf` | Whether the role is reported |
| Eligibility ends exactly at `-AsOf` | Whether the role is reported |
| One second either side of each | The result flips as the check's code intends |

If a case shows behavior that looks wrong, open a separate issue and keep the test describing the current behavior.

## Add a print checklist for the sample report

Labels: `good first issue`, `documentation`

Print [sample/report-example.html](sample/report-example.html) from a desktop browser and write `docs/print-checklist.md` from what you see. Which tables wrap awkwardly? Do section headings stay with their first row? Is the severity text still readable in grayscale? Phrase each item so it can be answered yes or no, record any problem you hit while printing, and link the checklist from the README.
