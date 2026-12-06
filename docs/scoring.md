# Posture score

The posture score is a deterministic EntraAudit heuristic. It is independent of Microsoft Secure Score and other Microsoft metrics.

| Finding severity | Points deducted per finding |
| --- | ---: |
| Critical | 20 |
| High | 10 |
| Medium | 5 |
| Low | 1 |

For the checks that completed, sum the deductions and calculate `max(0, 100 - total deductions)`. For example, one High, one Medium, and two Low findings give `100 - (10 + 5 + 2) = 83`. Informational observations and metrics carry no deduction.

Skipped and failed checks contribute no findings. The report shows how many selected checks completed, and the JSON score is `null` when none completed. A score of 100 means there were no scored findings in the completed checks. Large directories can reach zero quickly if many objects have the same finding.

A delta compares findings only for checks that completed in both runs. It uses the check name, finding code, and object ID as the finding identity. An old finding absent from the latest results is marked resolved. A finding can disappear because of a rolling window or data retention as well as a configuration change. The comparable score change subtracts the previous score from the current score after recalculating each on the shared set of completed checks. The delta score change is `null` when there are no comparable checks.
