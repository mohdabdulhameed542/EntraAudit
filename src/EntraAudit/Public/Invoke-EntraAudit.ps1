function Invoke-EntraAudit {
    <#
    .SYNOPSIS
    Runs read-only Entra ID checks and writes local audit files.
    .PARAMETER Check
    Check names without the Get-EA prefix. By default all checks run.
    .PARAMETER OutputPath
    An empty or new output directory. Defaults to a new directory under ./output.
    .PARAMETER PreviousSummaryPath
    Path to a previous summary.json for the same tenant. Enables delta.json and a report comparison.
    .EXAMPLE
    Invoke-EntraAudit -Check Groups,Devices -OutputPath ./output/this-week -PreviousSummaryPath ./output/last-week/summary.json
    #>
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()]
        [string[]]$Check = @($script:CheckScopes.Keys),

        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [ValidateNotNullOrEmpty()]
        [string]$PreviousSummaryPath
    )

    $ErrorActionPreference = 'Stop'
    $selected = @(Resolve-EACheck -Check $Check)
    $context = Get-MgContext
    if (!$context.TenantId) {
        throw 'No Microsoft Graph context is available. Run Connect-EntraAudit first.'
    }

    $previous = $null
    if ($PreviousSummaryPath) {
        $previous = Read-EASummary -Path $PreviousSummaryPath
        if ($previous.TenantId -ne $context.TenantId) {
            throw 'The previous summary belongs to a different tenant.'
        }
    }

    $startedAt = [datetimeoffset]::UtcNow
    if (!$OutputPath) {
        $runName = $startedAt.ToString('yyyyMMdd-HHmmss-fff') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $OutputPath = Join-Path 'output' $runName
    }
    $provider = $null
    $drive = $null
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$provider, [ref]$drive)
    $directory = [IO.Path]::TrimEndingDirectorySeparator($resolved)
    $parent = [IO.Directory]::GetParent($directory)
    if ($provider.Name -ne 'FileSystem' -or !$parent) {
        throw 'Choose a filesystem directory below the root for audit output.'
    }
    if (Test-Path -LiteralPath $directory -PathType Leaf) {
        throw "Audit output path '$directory' is a file."
    }
    if (Test-Path -LiteralPath $directory) {
        if (Get-ChildItem -LiteralPath $directory -Force | Select-Object -First 1) {
            throw "Audit output directory '$directory' must be empty."
        }
    }

    $results = foreach ($name in $selected) {
        Write-Verbose "Running $name"
        $command = Get-Command "Get-EA$name" -CommandType Function -ErrorAction Stop
        if ($command.Parameters.ContainsKey('AsOf')) {
            & $command -AsOf $startedAt
        } else {
            & $command
        }
    }
    $summary = ConvertTo-EASummary -TenantId $context.TenantId -StartedAt $startedAt -Results @($results)

    $delta = $null
    if ($previous) {
        $delta = Compare-EASummary -Previous $previous -Current $summary
    }

    # Stage the complete report set before exposing any of its files.
    $null = [IO.Directory]::CreateDirectory($parent.FullName)
    $staging = [IO.Directory]::CreateDirectory((Join-Path $parent.FullName ('.entraaudit-' + [guid]::NewGuid().ToString('N'))))
    try {
        foreach ($result in $results) {
            Export-EACheckCsv -Result $result -Path (Join-Path $staging.FullName "$($result.Name).csv")
        }
        ConvertTo-EAReport -Summary $summary -Results @($results) -Delta $delta |
            Set-Content -LiteralPath (Join-Path $staging.FullName 'report.html') -Encoding utf8
        $summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $staging.FullName 'summary.json') -Encoding utf8
        if ($delta) {
            $delta | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $staging.FullName 'delta.json') -Encoding utf8
        }
        if ([IO.Directory]::Exists($directory)) {
            [IO.Directory]::Delete($directory)
        }
        [IO.Directory]::Move($staging.FullName, $directory)
    } finally {
        if ([IO.Directory]::Exists($staging.FullName)) {
            Get-ChildItem -LiteralPath $staging.FullName -File | Remove-Item -ErrorAction Continue
            [IO.Directory]::Delete($staging.FullName)
        }
    }

    [pscustomobject]@{
        OutputPath = $directory
        ReportPath = Join-Path $directory 'report.html'
        SummaryPath = Join-Path $directory 'summary.json'
        Summary = $summary
        Delta = $delta
    }
}
