function Get-EAAppCredentialExpiry {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 365)]
        [int]$ExpiryDays = 30,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name AppCredentialExpiry -Collect {
        $properties = 'Id', 'DisplayName', 'PasswordCredentials', 'KeyCredentials'
        $applications = Get-MgApplication -All -Property $properties -ErrorAction Stop
        $servicePrincipals = Get-MgServicePrincipal -All -Property $properties -ErrorAction Stop

        $sources = @{ Application = $applications; ServicePrincipal = $servicePrincipals }
        $cutoff = $AsOf.AddDays($ExpiryDays)
        foreach ($source in 'Application', 'ServicePrincipal') {
            foreach ($object in $sources[$source]) {
                foreach ($type in 'PasswordCredentials', 'KeyCredentials') {
                    foreach ($credential in $object.$type) {
                        if (!$credential.EndDateTime -or [datetimeoffset]$credential.EndDateTime -gt $cutoff) {
                            continue
                        }
                        $expiry = [datetimeoffset]$credential.EndDateTime
                        $severity = 'Medium'
                        if ($expiry -le $AsOf) {
                            $severity = 'High'
                        }
                        $id = "$($object.Id)/$($credential.KeyId)"
                        Get-EARow -Code "${source}$type" -ObjectId $id -Name $object.DisplayName -Severity $severity -Value $expiry.ToString('o') -Detail "Credential expires within $ExpiryDays days or has expired."
                    }
                }
            }
        }
    }
}

