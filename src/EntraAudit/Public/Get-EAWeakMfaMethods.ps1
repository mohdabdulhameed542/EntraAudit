function Get-EAWeakMfaMethods {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name WeakMfaMethods -Collect {
        $registrations = Get-MgReportAuthenticationMethodUserRegistrationDetail -All -ErrorAction Stop
        $weak = 'mobilePhone', 'alternateMobilePhone', 'officePhone', 'sms', 'voiceMobile', 'voiceAlternateMobile', 'voiceOffice'
        $otherMfa = 'microsoftAuthenticatorPush', 'softwareOneTimePasscode', 'hardwareOneTimePasscode', 'fido2',
            'windowsHelloForBusiness', 'passKeyDeviceBound', 'platformCredential', 'x509Certificate', 'microsoftAuthenticatorPasswordless'
        foreach ($registration in $registrations) {
            if ($registration.IsMfaRegistered -eq $false) {
                Get-EARow -Code NoMfaRegistration -ObjectId $registration.Id -Name $registration.UserPrincipalName -Severity High -Detail 'No MFA method is registered.'
                continue
            }

            $methods = @($registration.MethodsRegistered | Where-Object { $_ -in $weak })
            if ($methods.Count) {
                $severity = 'Medium'
                if (@($registration.MethodsRegistered | Where-Object { $_ -in $otherMfa }).Count) {
                    $severity = 'Low'
                }
                Get-EARow -Code WeakMfaRegistered -ObjectId $registration.Id -Name $registration.UserPrincipalName -Severity $severity -Value ($methods -join ', ') -Detail 'Phone-based authentication method is registered.'
            }
        }
    }
}

