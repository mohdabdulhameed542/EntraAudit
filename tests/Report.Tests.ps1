BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/EntraAudit/EntraAudit.psd1') -ErrorAction Stop
}

Describe 'CSV cell handling' {
    It 'prefixes text starting with <Prefix>' -ForEach @(
        @{ Prefix = 'equals'; Text = '=HYPERLINK(1)' }
        @{ Prefix = 'plus'; Text = '+1' }
        @{ Prefix = 'minus'; Text = '-1' }
        @{ Prefix = 'at sign'; Text = '@SUM' }
        @{ Prefix = 'tab'; Text = "`ttext" }
        @{ Prefix = 'carriage return'; Text = "`rtext" }
    ) {
        InModuleScope EntraAudit -Parameters @{ Text = $Text } {
            param($Text)

            ConvertTo-EASafeCsvValue -Value $Text | Should -BeExactly ("'" + $Text)
        }
    }

    It 'preserves ordinary text, numbers, dates, booleans, and null' {
        InModuleScope EntraAudit {
            foreach ($value in @('ordinary text', -1, 1.5, [datetime]'2026-01-01', $true, $false)) {
                $safeValue = ConvertTo-EASafeCsvValue -Value $value
                $safeValue.GetType() | Should -Be ($value.GetType())
                $safeValue | Should -BeExactly $value
            }
            $null -eq (ConvertTo-EASafeCsvValue -Value $null) | Should -BeTrue
        }
    }

    It 'applies the rule to every column and row in the exported CSV' {
        $csvPath = Join-Path $TestDrive 'cells.csv'
        InModuleScope EntraAudit -Parameters @{ CsvPath = $csvPath } {
            param($CsvPath)

            $result = [pscustomobject]@{
                Rows = @(
                    [pscustomobject]@{ Name = '=HYPERLINK(1)'; Value = '+1'; Detail = -1 }
                    [pscustomobject]@{ Name = '@SUM'; Value = "`ttext"; Detail = "`rtext" }
                )
            }
            Export-EACheckCsv -Result $result -Path $CsvPath
        }
        $rows = @(Import-Csv -LiteralPath $csvPath)
        $rows.Count | Should -Be 2
        $rows[0].Name | Should -BeExactly "'=HYPERLINK(1)"
        $rows[0].Value | Should -BeExactly "'+1"
        $rows[0].Detail | Should -BeExactly '-1'
        $rows[1].Name | Should -BeExactly "'@SUM"
        $rows[1].Value | Should -BeExactly "'`ttext"
        $rows[1].Detail | Should -BeExactly "'`rtext"
    }
}
