BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/EntraAudit/EntraAudit.psd1') -ErrorAction Stop
    . (Join-Path $PSScriptRoot 'GraphFixtures.ps1')
}

Describe 'Audit connection and report' {
    BeforeEach {
        Initialize-EAGraphMock
    }

    It 'requests the union of only the selected delegated read scopes' {
        $null = Connect-EntraAudit -TenantId 'example.onmicrosoft.com' -Check Guests,StaleAccounts
        Should -Invoke -CommandName Connect-MgGraph -ModuleName EntraAudit -Times 1 -Exactly -ParameterFilter {
            $TenantId -eq 'example.onmicrosoft.com' -and $ContextScope -eq 'Process' -and
                $Scopes.Count -eq 2 -and 'AuditLog.Read.All' -in $Scopes -and 'User.Read.All' -in $Scopes
        }
    }

    It 'connects in app-only mode using a certificate thumbprint' {
        $null = Connect-EntraAudit -TenantId 'example.onmicrosoft.com' -ClientId '6ce378e6-85e3-4e41-8998-13bb3fb044bb' -CertificateThumbprint ('A' * 40)
        Should -Invoke -CommandName Connect-MgGraph -ModuleName EntraAudit -Times 1 -Exactly -ParameterFilter {
            $ClientId -eq '6ce378e6-85e3-4e41-8998-13bb3fb044bb' -and $CertificateThumbprint -eq ('A' * 40) -and !$Scopes
        }
    }

    It 'escapes tenant data, findings, skip reasons, and spreadsheet formulas' {
        Mock Get-MgContext -ModuleName EntraAudit { [pscustomobject]@{ TenantId = '<tenant>' } }
        Mock Get-MgGroup -ModuleName EntraAudit {
            [pscustomobject]@{ Id = 'g1'; DisplayName = '=HYPERLINK("<script>")'; IsAssignableToRole = $true }
        }
        Mock Get-MgGroupOwner -ModuleName EntraAudit
        Mock Get-MgRiskyUser -ModuleName EntraAudit { throw '403 Forbidden <bad tag>' }
        $run = Invoke-EntraAudit -Check Groups,RiskyUsers -OutputPath (Join-Path $TestDrive 'encoding')
        $run.Summary.Score | Should -Be 90
        $html = Get-Content -LiteralPath $run.ReportPath -Raw
        $html | Should -Match '&lt;tenant&gt;'
        $html | Should -Match '&lt;script&gt;'
        $html | Should -Match '&lt;bad tag&gt;'
        $html | Should -Not -Match '<script>|<tenant>|<bad tag>|https?://'
        $csv = Import-Csv (Join-Path $run.OutputPath 'Groups.csv')
        $csv.Name | Should -Contain "'=HYPERLINK(`"<script>`")"
        Test-Path -LiteralPath $run.SummaryPath | Should -BeTrue
    }

    It 'calculates deterministic severity deductions, clamps to zero and shows coverage' {
        InModuleScope EntraAudit {
            $rows = 'Critical', 'High', 'Medium', 'Low' | ForEach-Object { Get-EARow -Severity $_ }
            Get-EAPostureScore -Findings $rows | Should -Be 64
            Get-EAPostureScore -Findings ($rows * 3) | Should -Be 0
            Get-EAPostureScore -Findings @() | Should -Be 100
        }
        Mock Get-MgRiskyUser -ModuleName EntraAudit { throw '403 Forbidden' }
        $run = Invoke-EntraAudit -Check RiskyUsers -OutputPath (Join-Path $TestDrive 'skipped')
        $run.Summary.Score | Should -BeNullOrEmpty
        $run.Summary.ChecksCompleted | Should -Be 0
    }

    It 'writes delta findings and scores only for checks completed in both runs' {
        Mock Get-MgRiskyUser -ModuleName EntraAudit {
            [pscustomobject]@{ Id = 'changed'; UserPrincipalName = 'one@example.test'; RiskState = 'atRisk'; RiskLevel = 'medium' }
            [pscustomobject]@{ Id = 'removed'; UserPrincipalName = 'two@example.test'; RiskState = 'atRisk'; RiskLevel = 'medium' }
        }
        Mock Get-MgRiskyServicePrincipal -ModuleName EntraAudit {
            [pscustomobject]@{ Id = 'old-app-risk'; RiskState = 'atRisk'; RiskLevel = 'high' }
        }
        $previous = Invoke-EntraAudit -Check RiskyUsers,RiskyServicePrincipals -OutputPath (Join-Path $TestDrive 'before')
        Mock Get-MgRiskyUser -ModuleName EntraAudit {
            [pscustomobject]@{ Id = 'changed'; UserPrincipalName = 'one@example.test'; RiskState = 'atRisk'; RiskLevel = 'high' }
            [pscustomobject]@{ Id = 'added'; UserPrincipalName = 'three@example.test'; RiskState = 'atRisk'; RiskLevel = 'medium' }
        }
        Mock Get-MgRiskyServicePrincipal -ModuleName EntraAudit { throw '403 Forbidden' }
        $run = Invoke-EntraAudit -Check RiskyUsers,RiskyServicePrincipals,Groups -OutputPath (Join-Path $TestDrive 'after') -PreviousSummaryPath $previous.SummaryPath
        $delta = Get-Content -Raw (Join-Path $run.OutputPath 'delta.json') | ConvertFrom-Json
        $delta.ComparedChecks | Should -Be @('RiskyUsers')
        $delta.ComparableScoreChange | Should -Be -5
        $delta.Changes.Count | Should -Be 3
        ($delta.Changes | Where-Object ObjectId -EQ 'added').Change | Should -Be 'Added'
        ($delta.Changes | Where-Object ObjectId -EQ 'removed').Change | Should -Be 'Resolved'
        ($delta.Changes | Where-Object ObjectId -EQ 'changed').Change | Should -Be 'Severity changed'
        Get-Content -Raw -LiteralPath $run.ReportPath | Should -Match 'Changes since previous audit'
    }

    It 'rejects a previous summary for a different tenant and preserves existing reports' {
        $outputPath = Join-Path $TestDrive 'existing'
        $previous = Invoke-EntraAudit -Check Groups -OutputPath $outputPath
        { Invoke-EntraAudit -Check Groups -OutputPath $outputPath } | Should -Throw '*must be empty*'
        Test-Path -LiteralPath $previous.ReportPath | Should -BeTrue
        Mock Get-MgContext -ModuleName EntraAudit { [pscustomobject]@{ TenantId = 'second-tenant' } }
        { Invoke-EntraAudit -Check Groups -PreviousSummaryPath $previous.SummaryPath -OutputPath (Join-Path $TestDrive 'new') } |
            Should -Throw '*different tenant*'
    }

    It 'renders the sample using fixed mocked Graph data' {
        Initialize-EAExampleGraphMock
        Mock Get-MgRiskyServicePrincipal -ModuleName EntraAudit { throw 'Graph returned 403 Forbidden for workload identity risk.' }
        $report = InModuleScope EntraAudit {
            $asOf = [datetimeoffset]'2026-12-06T12:00:00Z'
            $results = foreach ($name in $script:CheckScopes.Keys) {
                $command = Get-Command "Get-EA$name"
                $arguments = @{}
                if ($command.Parameters.ContainsKey('AsOf')) {
                    $arguments.AsOf = $asOf
                }
                & $command @arguments
            }
            $summary = ConvertTo-EASummary -TenantId 'example-tenant' -StartedAt $asOf -Results @($results)
            ConvertTo-EAReport -Summary $summary -Results @($results) -Sample
        }
        $report | Should -Match 'Sample data'
        $report | Should -Match '16 of 17 selected checks completed'
        $report | Should -Match '&lt;Lab admins&gt;'
        if ($env:ENTRAAUDIT_SAMPLE_PATH) {
            [IO.File]::WriteAllText($env:ENTRAAUDIT_SAMPLE_PATH, ($report -replace '\r\n', "`n") + "`n")
        } else {
            $sample = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../sample/report-example.html')
            ($sample.TrimEnd() -replace '\r\n', "`n") | Should -BeExactly ($report -replace '\r\n', "`n")
        }
    }
}
