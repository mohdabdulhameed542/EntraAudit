function Get-EAPostureScore {
    param([object[]]$Findings)

    $weights = @{ Critical = 20; High = 10; Medium = 5; Low = 1 }
    $deduction = 0
    foreach ($finding in $Findings) {
        $deduction += $weights[$finding.Severity]
    }

    [math]::Max(0, 100 - $deduction)
}

function ConvertTo-EASummary {
    param([string]$TenantId, [datetimeoffset]$StartedAt, [object[]]$Results)

    $checks = foreach ($result in $Results) {
        $findings = @($result.Rows | Where-Object Severity)
        $metrics = [ordered]@{}
        foreach ($row in $result.Rows | Where-Object Code -EQ Metric) {
            $metrics[$row.Name] = $row.Value
        }
        [pscustomobject][ordered]@{
            Name = $result.Name
            Status = $result.Status
            Reason = $result.Reason
            Metrics = $metrics
            Findings = $findings
        }
    }

    $completed = @($checks | Where-Object Status -EQ Completed).Count
    $score = $null
    if ($completed) {
        $scoredFindings = @($checks | Where-Object Status -EQ Completed | ForEach-Object { $_.Findings })
        $score = Get-EAPostureScore -Findings $scoredFindings
    }
    [pscustomobject][ordered]@{
        SchemaVersion = 1
        TenantId = $TenantId
        StartedAt = $StartedAt.ToString('o')
        Score = $score
        ChecksCompleted = $completed
        ChecksSelected = $Results.Count
        Checks = @($checks)
    }
}

function Read-EASummary {
    param([string]$Path)

    $summary = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 32 -ErrorAction Stop
    if ($summary.SchemaVersion -ne 1 -or !$summary.TenantId -or $null -eq $summary.Checks) {
        throw 'The previous summary must be an EntraAudit summary JSON file with schema version 1.'
    }
    $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($check in $summary.Checks) {
        if (!$check.Name -or !$names.Add($check.Name) -or $check.Status -notin 'Completed', 'Skipped', 'Error' -or $null -eq $check.Findings) {
            throw 'The previous summary contains an invalid or duplicate check.'
        }
        foreach ($finding in $check.Findings) {
            if (!$finding.Code -or $finding.Severity -notin 'Critical', 'High', 'Medium', 'Low') {
                throw 'The previous summary contains an invalid finding.'
            }
        }
    }
    $summary
}

function Group-EACheckFinding {
    param($Check)

    $groups = @{}
    foreach ($finding in $Check.Findings) {
        $id = $finding.ObjectId
        if ([string]::IsNullOrWhiteSpace($id) -or $id -eq 'tenant') {
            $id = "tenant:$($Check.Name)"
            $setting = $finding.Name
            if (!$setting) {
                $setting = $finding.Code
            }
            if ($setting) {
                $id += ":$setting"
            }
        }
        if (!$groups.ContainsKey($id)) {
            $groups[$id] = [System.Collections.Generic.List[object]]::new()
        }
        $groups[$id].Add($finding)
    }
    $groups
}

function Join-EAFindingGroup {
    param(
        [System.Collections.Generic.List[object]]$Previous,
        [System.Collections.Generic.List[object]]$Current
    )

    $Previous ??= [System.Collections.Generic.List[object]]::new()
    $Current ??= [System.Collections.Generic.List[object]]::new()

    # Match duplicate findings by code and severity before pairing the remaining rows.
    foreach ($match in @(
            { param($candidate) $candidate.Code -eq $old.Code -and $candidate.Severity -eq $old.Severity }
            { param($candidate) $candidate.Code -eq $old.Code }
            { param($candidate) $candidate.Severity -eq $old.Severity }
        )) {
        for ($index = $Previous.Count - 1; $index -ge 0 -and $Current.Count; $index--) {
            $old = $Previous[$index]
            $matchIndex = $Current.FindIndex($match)
            if ($matchIndex -ge 0) {
                [pscustomobject]@{ Previous = $old; Current = $Current[$matchIndex] }
                $Previous.RemoveAt($index)
                $Current.RemoveAt($matchIndex)
            }
        }
    }

    for ($index = 0; $index -lt [math]::Max($Previous.Count, $Current.Count); $index++) {
        [pscustomobject]@{
            Previous = if ($index -lt $Previous.Count) { $Previous[$index] }
            Current = if ($index -lt $Current.Count) { $Current[$index] }
        }
    }
}

function Compare-EASummary {
    param($Previous, $Current)

    if ($Previous.TenantId -ne $Current.TenantId) {
        throw 'The previous summary belongs to a different tenant.'
    }

    $before = @{}
    foreach ($check in $Previous.Checks | Where-Object Status -EQ Completed) {
        $before[$check.Name] = $check
    }

    $compared = @($Current.Checks | Where-Object { $_.Status -eq 'Completed' -and $before.ContainsKey($_.Name) })
    $counts = [ordered]@{ Added = 0; Resolved = 0; Unchanged = 0; SeverityChanged = 0 }
    $changes = foreach ($check in $compared) {
        $oldGroups = Group-EACheckFinding -Check $before[$check.Name]
        $newGroups = Group-EACheckFinding -Check $check
        foreach ($id in @($oldGroups.Keys) + @($newGroups.Keys) | Sort-Object -Unique) {
            foreach ($pair in Join-EAFindingGroup -Previous $oldGroups[$id] -Current $newGroups[$id]) {
                $old = $pair.Previous
                $new = $pair.Current
                if (!$old) {
                    $change = 'Added'
                    $counts.Added++
                } elseif (!$new) {
                    $change = 'Resolved'
                    $counts.Resolved++
                } elseif ($old.Severity -eq $new.Severity) {
                    $counts.Unchanged++
                    continue
                } else {
                    $change = 'Severity changed'
                    $counts.SeverityChanged++
                }
                $finding = $new ?? $old
                [pscustomobject][ordered]@{
                    Change = $change
                    Check = $check.Name
                    Code = $finding.Code
                    ObjectId = if ([string]::IsNullOrWhiteSpace($finding.ObjectId)) { $id } else { $finding.ObjectId }
                    Name = $finding.Name
                    PreviousSeverity = $old.Severity
                    CurrentSeverity = $new.Severity
                }
            }
        }
    }
    $scoreChange = $null
    if ($compared.Count) {
        $oldFindings = @($compared | ForEach-Object { $before[$_.Name].Findings })
        $newFindings = @($compared | ForEach-Object { $_.Findings })
        $scoreChange = (Get-EAPostureScore -Findings $newFindings) - (Get-EAPostureScore -Findings $oldFindings)
    }
    [pscustomobject][ordered]@{
        PreviousStartedAt = $Previous.StartedAt
        CurrentStartedAt = $Current.StartedAt
        ComparedChecks = @($compared | ForEach-Object Name)
        ComparableScoreChange = $scoreChange
        FindingCounts = [pscustomobject]$counts
        Changes = @($changes | Sort-Object Check,Code,ObjectId)
    }
}
