# Posture score

The posture score is a deterministic EntraAudit heuristic. It is independent of Microsoft Secure Score and other Microsoft metrics.

| Finding severity | Points deducted per finding |
| --- | ---: |
| Critical | 20 |
| High | 10 |
| Medium | 5 |
| Low | 1 |

`Get-EAPostureScore` subtracts the sum of the severity deductions from 100 and applies a floor of 0. Every finding counts, including multiple findings for the same object. The score is an integer from 0 to 100. Deductions of 100 points or more yield 0, and zero findings yield 100. For example, one High, one Medium, and two Low findings give `100 - (10 + 5 + 2) = 83`.

`ConvertTo-EASummary` passes only rows with a severity from checks marked `Completed` to the scoring function. Observations and metrics carry no deduction. Checks marked `Skipped` or `Error` contribute no deductions, and the report shows how many selected checks completed. If none completed, the report shows the score as unavailable and the JSON score is `null`.

`Compare-EASummary` compares only checks that completed in both runs. It groups findings by check name and object ID. Findings without an object ID, or with the ID `tenant`, use `tenant:<CheckName>` plus the setting title or finding code when available. Each occurrence counts. Within a group, matching favors the same code and severity, then the same code, then the same severity. A severity change appears in the delta, while changes to other fields alone count as unchanged.

`FindingCounts` records the number of added, resolved, unchanged, and severity-changed findings. A resolved finding can disappear because of a rolling window or data retention as well as a configuration change. The comparable score change subtracts the previous score from the current score after recalculating each on the shared set of completed checks. With no comparable checks, the delta has zero finding counts and a `null` score change.
