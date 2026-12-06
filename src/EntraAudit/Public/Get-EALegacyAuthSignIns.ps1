function Get-EALegacyAuthSignIns {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 30)]
        [int]$LookbackDays = 7,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name LegacyAuthSignIns -Collect {
        $since = $AsOf.AddDays(-$LookbackDays).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
        # Legacy client names from https://learn.microsoft.com/entra/identity/monitoring-health/howto-customize-filter-logs#legacy-authentication-client-details
        $clients = 'Authenticated SMTP', 'Autodiscover', 'Exchange ActiveSync', 'Exchange Online PowerShell',
            'Exchange Web Services', 'IMAP4', 'MAPI over HTTP', 'Offline Address Book',
            'Other clients', 'Outlook Anywhere (RPC over HTTP)', 'Outlook Service', 'POP3', 'Reporting Web Services'
        $until = $AsOf.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $clientFilter = ($clients | ForEach-Object { "clientAppUsed eq '$($_.Replace("'", "''"))'" }) -join ' or '
        $events = Get-MgAuditLogSignIn -All -Filter "createdDateTime ge $since and createdDateTime le $until and ($clientFilter)" -ErrorAction Stop
        foreach ($signIn in $events) {
            $severity = 'Low'
            $detail = 'Legacy client sign-in did not report success.'
            if ($null -ne $signIn.Status.ErrorCode -and $signIn.Status.ErrorCode -eq 0) {
                $severity = 'High'
                $detail = 'Successful sign-in using a legacy client category.'
            }
            Get-EARow -Code LegacyAuthSignIn -ObjectId $signIn.Id -Name $signIn.UserPrincipalName -Severity $severity -Value $signIn.ClientAppUsed -Detail $detail
        }
    }
}

