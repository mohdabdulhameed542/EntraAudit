function Get-EAWeakMfaMethods {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The command matches the named audit check.')]
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name WeakMfaMethods -Collect {
        $registrations = Get-MgReportAuthenticationMethodUserRegistrationDetail -All -ErrorAction Stop
        # Phone-based values of methodsRegistered. The list endpoint omits disabled users.
        $weak = 'mobilePhone', 'alternateMobilePhone', 'officePhone'
        $otherMfa = 'microsoftAuthenticatorPush', 'softwareOneTimePasscode', 'hardwareOneTimePasscode', 'fido2',
            'windowsHelloForBusiness', 'passKeyDeviceBound', 'x509Certificate', 'microsoftAuthenticatorPasswordless'
        foreach ($registration in $registrations) {
            if ($registration.UserType -and $registration.UserType -ne 'member') {
                continue
            }
            if ($registration.IsMfaRegistered -eq $false) {
                $detail = 'No MFA method is registered.'
                $severity = 'High'
                if ($registration.IsAdmin -eq $true) {
                    $detail = 'No MFA method is registered for an account with an admin role.'
                    $severity = 'Critical'
                }
                Get-EARow -Code NoMfaRegistration -ObjectId $registration.Id -Name $registration.UserPrincipalName -Severity $severity -Detail $detail
                continue
            }

            $methods = @($registration.MethodsRegistered | Where-Object { $_ -in $weak })
            if ($methods.Count) {
                $severity = 'Medium'
                if (@($registration.MethodsRegistered | Where-Object { $_ -in $otherMfa }).Count) {
                    $severity = 'Low'
                }
                $detail = 'Phone-based authentication method is registered.'
                if ($registration.IsAdmin -eq $true) {
                    $detail = 'Phone-based authentication method is registered for an account with an admin role.'
                    $severity = if ($severity -eq 'Low') { 'Medium' } else { 'High' }
                }
                Get-EARow -Code WeakMfaRegistered -ObjectId $registration.Id -Name $registration.UserPrincipalName -Severity $severity -Value ($methods -join ', ') -Detail $detail
            }
        }
    }
}

