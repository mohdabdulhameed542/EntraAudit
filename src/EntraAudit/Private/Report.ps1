function ConvertTo-EAHtmlText {
    param([object]$Value)

    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-EAHtmlTable {
    param([object[]]$Rows, [string[]]$Columns)

    '<div class="table-wrap"><table><thead><tr>'
    foreach ($column in $Columns) {
        '<th scope="col">' + (ConvertTo-EAHtmlText $column) + '</th>'
    }
    '</tr></thead><tbody>'
    foreach ($row in $Rows) {
        '<tr>'
        foreach ($column in $Columns) {
            '<td>' + (ConvertTo-EAHtmlText $row.$column) + '</td>'
        }
        '</tr>'
    }
    '</tbody></table></div>'
}

function ConvertTo-EAReport {
    param($Summary, [object[]]$Results, $Delta, [switch]$Sample)

    $html = @(
        @'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EntraAudit | Entra ID audit</title>
<style>
:root { color-scheme: light; font: 16px/1.55 system-ui,sans-serif; color: #182634; background: #f4f6f8; }
body { margin: 0; }
main { max-width: 74rem; margin: auto; padding: 2rem clamp(1rem,4vw,3rem); }
header, section { background: #fff; border: 1px solid #d8e2e9; border-radius: .55rem; margin-bottom: 1rem; padding: 1.25rem; }
header { border-top: .4rem solid #12645c; }
h1, h2, p { margin: 0 0 .65rem; }
h1 { line-height: 1.15; }
a { color: #0b5d56; text-underline-offset: .15em; }
nav ul { display: flex; flex-wrap: wrap; gap: .25rem 1.35rem; padding-left: 1.2rem; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; }
th, td { padding: .45rem .65rem; vertical-align: top; overflow-wrap: anywhere; }
th { background: #e8f0f2; }
td { border-top: 1px solid #d8e2e9; }
.sample { color: #633d06; background: #fff2d5; padding: .55rem .75rem; }
@media print { main { max-width: none; padding: 0; } tr { break-inside: avoid; } }
</style>
</head>
<body>
<main>
<header>
<h1>Microsoft Entra ID audit</h1>
'@
        if ($Sample) {
            '<p class="sample"><strong>Sample data.</strong> Generated from mocked Graph responses.</p>'
        }
        '<p>Tenant <strong>' + (ConvertTo-EAHtmlText $Summary.TenantId) + '</strong> &middot; ' + (ConvertTo-EAHtmlText $Summary.StartedAt) + '</p>'
        if ($null -ne $Summary.Score) {
            '<p>Posture score <strong>' + (ConvertTo-EAHtmlText $Summary.Score) + '/100</strong> (audit heuristic)</p>'
        } else {
            '<p>Posture score unavailable.</p>'
        }
        '<p>' + (ConvertTo-EAHtmlText $Summary.ChecksCompleted) + ' of ' + (ConvertTo-EAHtmlText $Summary.ChecksSelected) + ' selected checks completed.</p>'
        '</header><section aria-labelledby="overview"><h2 id="overview">Check summary</h2>'
        $overview = foreach ($check in $Summary.Checks) {
            [pscustomobject]@{ Check = $check.Name; Status = $check.Status; Findings = @($check.Findings).Count; Reason = $check.Reason }
        }
        ConvertTo-EAHtmlTable -Rows @($overview) -Columns Check,Status,Findings,Reason
        '<nav aria-label="Check sections"><ul>'
        foreach ($result in $Results) {
            $name = ConvertTo-EAHtmlText $result.Name
            '<li><a href="#check-' + $name + '">' + $name + '</a></li>'
        }
        '</ul></nav></section>'
        if ($Delta) {
            '<section><h2>Changes since previous audit</h2><p>Compared checks: ' +
                (ConvertTo-EAHtmlText ($Delta.ComparedChecks -join ', ')) + '</p>'
            if (!$Delta.ComparedChecks.Count) {
                '<p>No checks completed in both runs.</p>'
            } else {
                '<p>Comparable score change: ' + (ConvertTo-EAHtmlText $Delta.ComparableScoreChange) + '</p>'
                if ($Delta.Changes.Count) {
                    ConvertTo-EAHtmlTable -Rows $Delta.Changes -Columns Change,Check,Code,Name,PreviousSeverity,CurrentSeverity
                } else {
                    '<p>No findings were added, resolved, or changed in severity.</p>'
                }
            }
            '</section>'
        }
        foreach ($result in $Results) {
            $name = ConvertTo-EAHtmlText $result.Name
            '<section id="check-' + $name + '"><h2>' + $name + '</h2>'
            if ($result.Status -ne 'Completed') {
                '<p>' + (ConvertTo-EAHtmlText $result.Status) + ' &middot; ' + (ConvertTo-EAHtmlText $result.Reason) + '</p>'
            } elseif (!$result.Rows.Count) {
                '<p>No findings or observations.</p>'
            } else {
                ConvertTo-EAHtmlTable -Rows $result.Rows -Columns Code,ObjectId,Name,Severity,Value,Detail
            }
            '</section>'
        }
        '</main></body></html>'
    )
    $html -join [Environment]::NewLine
}

function ConvertTo-EASafeCsvValue {
    param($Value)

    if ($Value -is [string] -and $Value -match '^(?:\s*[=+\-@]|[\t\r\n])') {
        return "'$Value"
    }
    return ,$Value
}

function Export-EACheckCsv {
    param($Result, [string]$Path)

    $rows = $Result.Rows
    if (!$rows.Count) {
        $rows = @(Get-EARow -Code $Result.Status -Detail $Result.Reason)
    }

    $safeRows = foreach ($row in $rows) {
        $safe = [ordered]@{}
        foreach ($property in $row.PSObject.Properties) {
            $safe[$property.Name] = ConvertTo-EASafeCsvValue -Value $property.Value
        }
        [pscustomobject]$safe
    }
    $safeRows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8BOM -ErrorAction Stop
}
