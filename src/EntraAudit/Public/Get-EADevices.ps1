function Get-EADevices {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The collector script block reads the function parameters.')]
    [CmdletBinding()]
    param(
        [ValidateRange(1, 3650)]
        [int]$InactiveDays = 90,
        [datetimeoffset]$AsOf = [datetimeoffset]::UtcNow
    )

    Invoke-EACheck -Name Devices -Collect {
        $cutoff = $AsOf.AddDays(-$InactiveDays)
        $devices = @(Get-MgDevice -All -Property Id,DisplayName,OperatingSystem,IsCompliant,ApproximateLastSignInDateTime,RegistrationDateTime -ErrorAction Stop)
        Get-EAMetric -Name 'Devices' -Value $devices.Count
        Get-EAMetric -Name 'Unknown compliance' -Value @($devices | Where-Object { $null -eq $_.IsCompliant }).Count
        foreach ($device in $devices) {
            $since = Get-EAInactiveSince -LastActivity $device.ApproximateLastSignInDateTime -CreationDate $device.RegistrationDateTime -Cutoff $cutoff
            if ($since) {
                Get-EARow -Code StaleDevice -ObjectId $device.Id -Name $device.DisplayName -Severity Low -Value $since.ToString('o') -Detail "No recorded device sign-in in the last $InactiveDays days."
            }
            if ($device.IsCompliant -eq $false) {
                Get-EARow -Code NonCompliantDevice -ObjectId $device.Id -Name $device.DisplayName -Severity Medium -Value $device.OperatingSystem -Detail 'Entra device compliance is false.'
            }
        }
    }
}

