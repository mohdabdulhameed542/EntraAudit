function ConvertTo-EARiskRow {
    param($Identity, [string]$Code, [string]$Name)

    if ($Identity.RiskState -in 'atRisk', 'confirmedCompromised', 'confirmedSuspicious') {
        $severity = 'Medium'
        if ($Identity.RiskLevel -eq 'high' -or $Identity.RiskState -eq 'confirmedCompromised') {
            $severity = 'High'
        }
        Get-EARow -Code $Code -ObjectId $Identity.Id -Name $Name -Severity $severity -Value $Identity.RiskLevel -Detail $Identity.RiskState
    }
}

