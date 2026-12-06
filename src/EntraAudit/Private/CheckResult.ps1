function Get-EARow {
    param(
        [string]$Code,
        [string]$ObjectId,
        [string]$Name,
        [string]$Value,
        [string]$Detail,
        [ValidateSet('Critical', 'High', 'Medium', 'Low')]
        [string]$Severity
    )

    [pscustomobject][ordered]@{
        Code     = $Code
        ObjectId = $ObjectId
        Name     = $Name
        Severity = $Severity
        Value    = $Value
        Detail   = $Detail
    }
}

function Get-EAMetric {
    param([string]$Name, [string]$Value)

    Get-EARow -Code 'Metric' -Name $Name -Value $Value
}

function Invoke-EACheck {
    param([string]$Name, [scriptblock]$Collect)

    try {
        $rows = @(& $Collect)
        [pscustomobject]@{ Name = $Name; Status = 'Completed'; Reason = ''; Rows = $rows }
    } catch {
        $reason = $_.ErrorDetails.Message
        if (!$reason) {
            $reason = $_.Exception.Message
        }

        $status = 'Error'
        if ("$reason $($_.FullyQualifiedErrorId)" -match '(?i)\b(?:402|403|Forbidden|Authorization_RequestDenied|insufficient privileges|licen[cs]\w*|premium|subscription required|Authentication_RequestFromUnsupportedUserRole)\b') {
            $status = 'Skipped'
        } else {
            for ($exception = $_.Exception; $exception; $exception = $exception.InnerException) {
                $httpStatus = $exception.ResponseStatusCode ?? $exception.StatusCode ?? $exception.Response.StatusCode
                if ([string]$httpStatus -in '402', '403', 'PaymentRequired', 'Forbidden') {
                    $status = 'Skipped'
                    break
                }
            }
        }

        [pscustomobject]@{ Name = $Name; Status = $status; Reason = $reason; Rows = @() }
    }
}

function Get-EAInactiveSince {
    param($LastActivity, $CreationDate, [datetimeoffset]$Cutoff)

    $lastKnown = $LastActivity
    if (!$lastKnown) {
        $lastKnown = $CreationDate
    }
    if ($lastKnown -and [datetimeoffset]$lastKnown -le $Cutoff) {
        [datetimeoffset]$lastKnown
    }
}

