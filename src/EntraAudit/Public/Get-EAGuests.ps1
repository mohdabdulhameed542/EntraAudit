function Get-EAGuests {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 3650)]
        [int]$InactiveDays = 90,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name Guests -Collect {
        $cutoff = $AsOf.AddDays(-$InactiveDays)
        $guests = @(Get-MgUser -All -Filter "userType eq 'Guest'" -Property Id,UserPrincipalName,AccountEnabled,ExternalUserState,ExternalUserStateChangeDateTime,CreatedDateTime,SignInActivity -ErrorAction Stop)
        Get-EAMetric -Name 'Guest accounts' -Value $guests.Count
        foreach ($guest in $guests | Where-Object AccountEnabled -EQ $true) {
            if ($guest.ExternalUserState -eq 'PendingAcceptance') {
                $since = Get-EAInactiveSince -LastActivity $guest.ExternalUserStateChangeDateTime -CreationDate $guest.CreatedDateTime -Cutoff $cutoff
                if ($since) {
                    Get-EARow -Code UnredeemedGuest -ObjectId $guest.Id -Name $guest.UserPrincipalName -Severity Low -Value $since.ToString('o') -Detail "Invitation has been pending for at least $InactiveDays days."
                }
                continue
            }

            $since = Get-EAInactiveSince -LastActivity $guest.SignInActivity.LastSuccessfulSignInDateTime -CreationDate $guest.CreatedDateTime -Cutoff $cutoff
            if ($since) {
                Get-EARow -Code StaleGuest -ObjectId $guest.Id -Name $guest.UserPrincipalName -Severity Medium -Value $since.ToString('o') -Detail "Guest has no recorded successful sign-in in the last $InactiveDays days."
            }
        }
    }
}

