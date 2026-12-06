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
            if (!$finding.Code -or !$finding.ObjectId -or $finding.Severity -notin 'Critical', 'High', 'Medium', 'Low') {
                throw 'The previous summary contains an invalid finding.'
            }
        }
    }
    $summary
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
    $oldFindings = @{}
    $newFindings = @{}
    foreach ($check in $compared) {
        foreach ($finding in $before[$check.Name].Findings) {
            $oldFindings["$($check.Name)|$($finding.Code)|$($finding.ObjectId)"] = $finding
        }
        foreach ($finding in $check.Findings) {
            $newFindings["$($check.Name)|$($finding.Code)|$($finding.ObjectId)"] = $finding
        }
    }

    $changes = foreach ($key in @($oldFindings.Keys) + @($newFindings.Keys) | Sort-Object -Unique) {
        $old = $oldFindings[$key]
        $new = $newFindings[$key]
        $change = 'Severity changed'
        $name = $new.Name
        if (!$old) {
            $change = 'Added'
        } elseif (!$new) {
            $change = 'Resolved'
            $name = $old.Name
        } elseif ($old.Severity -eq $new.Severity) {
            continue
        }
        $checkName, $code, $objectId = $key -split '\|', 3
        [pscustomobject][ordered]@{
            Change = $change
            Check = $checkName
            Code = $code
            ObjectId = $objectId
            Name = $name
            PreviousSeverity = $old.Severity
            CurrentSeverity = $new.Severity
        }
    }
    $scoreChange = $null
    if ($compared.Count) {
        $scoreChange = (Get-EAPostureScore -Findings @($newFindings.Values)) -
            (Get-EAPostureScore -Findings @($oldFindings.Values))
    }
    [pscustomobject][ordered]@{
        PreviousStartedAt = $Previous.StartedAt
        CurrentStartedAt = $Current.StartedAt
        ComparedChecks = @($compared | ForEach-Object Name)
        ComparableScoreChange = $scoreChange
        Changes = @($changes | Where-Object { $_ })
    }
}
