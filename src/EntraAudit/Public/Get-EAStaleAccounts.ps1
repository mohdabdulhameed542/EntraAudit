function Get-EAStaleAccounts {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 3650)]
        [int]$InactiveDays = 90,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name StaleAccounts -Collect {
        $cutoff = $AsOf.AddDays(-$InactiveDays)
        $users = Get-MgUser -All -Filter "userType eq 'Member' and accountEnabled eq true" -Property Id,UserPrincipalName,CreatedDateTime,SignInActivity -ErrorAction Stop
        foreach ($user in $users) {
            $lastSignIn = $user.SignInActivity.LastSuccessfulSignInDateTime
            $lastKnown = Get-EAInactiveSince -LastActivity $lastSignIn -CreationDate $user.CreatedDateTime -Cutoff $cutoff
            if ($lastKnown) {
                $detail = "Last recorded successful sign-in is at least $InactiveDays days old."
                if (!$lastSignIn) {
                    $detail = "Account is at least $InactiveDays days old and has no recorded successful sign-in."
                }
                Get-EARow -Code StaleAccount -ObjectId $user.Id -Name $user.UserPrincipalName -Severity Medium -Value $lastKnown.ToString('o') -Detail $detail
            }
        }
    }
}

