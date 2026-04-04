<#
Required Microsoft Graph scopes (delegated/app, based on auth model and tenant policy):
- AuditLog.Read.All
- Directory.Read.All
- Policy.Read.All
- RoleManagement.Read.Directory
- Application.Read.All
- AppRoleAssignment.Read.All
- Group.Read.All
- User.Read.All
- Reports.Read.All
- Organization.Read.All
- Device.Read.All
- IdentityRiskEvent.Read.All
- IdentityRiskyUser.Read.All
- IdentityRiskyServicePrincipal.Read.All
- EntitlementManagement.Read.All

Read-only script: no create/update/delete operations are performed.
#>

[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$OutputPath = $PSScriptRoot,
    [string[]]$SkipSections = @(),
    [switch]$ExportCsv,
    [switch]$DeltaReport,
    [ValidateSet('Auto','Interactive','AppOnly')]
    [string]$AuthMode = 'Auto',
    [string]$ClientId,
    [string]$ClientSecret
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Script:Meta = [ordered]@{
    Author = '[YOUR NAME]'
    Repository = '[YOUR GITHUB URL]'
    Version = '1.0.0'
    StartedUtc = (Get-Date).ToUniversalTime().ToString('o')
    RequiredPwsh = '7.2+'
    RequiredGraphMajor = 2
    ScopeStatement = 'Microsoft Entra ID identity security audit (read-only), using Microsoft Graph PowerShell.'
}

$Script:CheckpointPath = $null
$Script:AuditData = [ordered]@{
    Tenant = [ordered]@{}
    Runtime = [ordered]@{}
    Prerequisites = [ordered]@{}
    Sections = [ordered]@{}
    Findings = @()
    Csv = [ordered]@{}
    Metrics = [ordered]@{}
    Delta = [ordered]@{}
}

$Script:SectionOrder = @(
    'IdentityOverview',
    'AppsAndServicePrincipals',
    'Groups',
    'PIM',
    'AdministrativeUnits',
    'ConditionalAccess',
    'RiskyIdentities',
    'AuthenticationAndMFA',
    'Devices',
    'Licenses',
    'ExternalCollaboration',
    'SecurityPostureSignals'
)

function Write-Stage {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO','OK','WARN','ERROR','SECTION')][string]$Level = 'INFO'
    )

    $color = switch ($Level) {
        'OK' { 'Green' }
        'WARN' { 'Yellow' }
        'ERROR' { 'Red' }
        'SECTION' { 'Cyan' }
        default { 'Gray' }
    }

    Write-Host "[$Level] $Message" -ForegroundColor $color
}

function Test-SectionSkipped {
    param([Parameter(Mandatory)][string]$Name)
    return $SkipSections -contains $Name
}

function Save-Checkpoint {
    $checkpoint = [ordered]@{
        Meta = $Script:Meta
        Audit = $Script:AuditData
        SavedUtc = (Get-Date).ToUniversalTime().ToString('o')
    }
    $checkpoint | ConvertTo-Json -Depth 12 | Out-File -FilePath $Script:CheckpointPath -Encoding utf8
}

function Load-Checkpoint {
    if (Test-Path -Path $Script:CheckpointPath) {
        try {
            $raw = Get-Content -Path $Script:CheckpointPath -Raw | ConvertFrom-Json -Depth 20
            if ($raw -and $raw.Audit -and $raw.Audit.Sections) {
                $Script:AuditData = [ordered]@{}
                $raw.Audit.PSObject.Properties | ForEach-Object {
                    $Script:AuditData[$_.Name] = $_.Value
                }
                Write-Stage -Level 'WARN' -Message "Checkpoint found. Resuming from $($raw.SavedUtc)."
            }
        }
        catch {
            Write-Stage -Level 'WARN' -Message 'Checkpoint exists but could not be parsed. Starting fresh.'
        }
    }
}

function Get-HttpStatusFromError {
    param([Parameter(Mandatory)]$ErrorRecord)
    $code = $null
    try {
        if ($ErrorRecord.Exception.Response.StatusCode) {
            $code = [int]$ErrorRecord.Exception.Response.StatusCode
        }
    }
    catch {}
    return $code
}

function Invoke-GraphGetAll {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxRetry = 6
    )

    $all = @()
    $next = $Uri

    while ($next) {
        $attempt = 0
        $done = $false

        while (-not $done) {
            try {
                $res = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
                $done = $true
            }
            catch {
                $status = Get-HttpStatusFromError -ErrorRecord $_
                $retryable = ($status -eq 429) -or ($status -ge 500 -and $status -lt 600)
                if (-not $retryable -or $attempt -ge $MaxRetry) {
                    throw
                }

                $retryAfter = $null
                try {
                    $retryAfter = [int]$_.Exception.Response.Headers['Retry-After']
                }
                catch {}

                if (-not $retryAfter -or $retryAfter -lt 1) {
                    $retryAfter = [Math]::Min(60, [Math]::Pow(2, $attempt + 1))
                }

                Write-Stage -Level 'WARN' -Message "Graph throttled/transient failure ($status). Retrying in $retryAfter sec..."
                Start-Sleep -Seconds $retryAfter
                $attempt++
            }
        }

        if ($null -ne $res.value) {
            $all += @($res.value)
        }
        elseif ($res) {
            $all += @($res)
        }

        $next = $res.'@odata.nextLink'
    }

    return @($all)
}

function Invoke-GraphGetSingle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxRetry = 6
    )

    $attempt = 0
    while ($true) {
        try {
            return Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        }
        catch {
            $status = Get-HttpStatusFromError -ErrorRecord $_
            $retryable = ($status -eq 429) -or ($status -ge 500 -and $status -lt 600)
            if (-not $retryable -or $attempt -ge $MaxRetry) {
                throw
            }

            $retryAfter = $null
            try {
                $retryAfter = [int]$_.Exception.Response.Headers['Retry-After']
            }
            catch {}
            if (-not $retryAfter -or $retryAfter -lt 1) {
                $retryAfter = [Math]::Min(60, [Math]::Pow(2, $attempt + 1))
            }

            Write-Stage -Level 'WARN' -Message "Graph throttled/transient failure ($status). Retrying in $retryAfter sec..."
            Start-Sleep -Seconds $retryAfter
            $attempt++
        }
    }
}

function New-Finding {
    param(
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][ValidateSet('CRITICAL','WARNING','INFO','OK','INSUFFICIENT PERMISSIONS','REQUIRES P2')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Description,
        [string]$Risk,
        [string[]]$RemediationSteps = @(),
        [string]$PortalPath,
        [string]$PowerShellSnippet,
        [string]$DocUrl,
        [string]$Endpoint
    )

    return [PSCustomObject]@{
        Section = $Section
        Severity = $Severity
        Title = $Title
        Description = $Description
        Risk = $Risk
        RemediationSteps = @($RemediationSteps)
        PortalPath = $PortalPath
        PowerShellSnippet = $PowerShellSnippet
        DocUrl = $DocUrl
        Endpoint = $Endpoint
    }
}

function Add-SectionResult {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Action,
        [Parameter(Mandatory)][string[]]$Endpoints
    )

    if (Test-SectionSkipped -Name $Name) {
        $Script:AuditData.Sections[$Name] = [ordered]@{
            Name = $Name
            Status = 'SKIPPED'
            CollectedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            DurationSeconds = 0
            EndpointSources = $Endpoints
            Metrics = [ordered]@{}
            Tables = @()
            Findings = @()
            Notes = @('Skipped by user parameter.')
        }
        Save-Checkpoint
        Write-Stage -Level 'WARN' -Message "Section skipped: $Name"
        return
    }

    if ($Script:AuditData.Sections.Contains($Name) -and $Script:AuditData.Sections[$Name].Status -eq 'COMPLETED') {
        Write-Stage -Level 'WARN' -Message "Section already completed in checkpoint: $Name"
        return
    }

    $sectionStart = Get-Date
    Write-Stage -Level 'SECTION' -Message "Collecting section: $Name"

    try {
        $result = & $Action
        $duration = [Math]::Round(((Get-Date) - $sectionStart).TotalSeconds, 2)

        $Script:AuditData.Sections[$Name] = [ordered]@{
            Name = $Name
            Status = 'COMPLETED'
            CollectedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            DurationSeconds = $duration
            EndpointSources = $Endpoints
            Metrics = $result.Metrics
            Tables = @($result.Tables)
            Findings = @($result.Findings)
            Notes = @($result.Notes)
        }

        $Script:AuditData.Findings += @($result.Findings)
        Save-Checkpoint
        Write-Stage -Level 'OK' -Message "Section complete: $Name ($duration sec)"
    }
    catch {
        $duration = [Math]::Round(((Get-Date) - $sectionStart).TotalSeconds, 2)
        $status = Get-HttpStatusFromError -ErrorRecord $_
        $state = if ($status -eq 403) { 'INSUFFICIENT PERMISSIONS' } elseif ($_.Exception.Message -match 'P2|premium') { 'REQUIRES P2' } else { 'ERROR' }

        $finding = New-Finding -Section $Name -Severity $state -Title "$Name collection degraded" -Description $_.Exception.Message -Risk 'Section data is incomplete.' -RemediationSteps @('Ensure the required Graph scopes are granted with admin consent.','Ensure tenant licensing satisfies section requirements (P1/P2 where applicable).') -DocUrl 'https://learn.microsoft.com/graph/permissions-reference' -Endpoint ($Endpoints -join '; ')

        $Script:AuditData.Sections[$Name] = [ordered]@{
            Name = $Name
            Status = $state
            CollectedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            DurationSeconds = $duration
            EndpointSources = $Endpoints
            Metrics = [ordered]@{}
            Tables = @()
            Findings = @($finding)
            Notes = @($_.Exception.Message)
        }

        $Script:AuditData.Findings += $finding
        Save-Checkpoint
        Write-Stage -Level 'WARN' -Message "Section degraded: $Name ($state)"
    }
}

function Convert-ToRiskLevel {
    param([Parameter(Mandatory)][int]$Score)
    if ($Score -ge 80) { return 'GREEN' }
    if ($Score -ge 50) { return 'AMBER' }
    return 'RED'
}

function Get-PostureScore {
    param([Parameter(Mandatory)]$Findings)

    $critical = @($Findings | Where-Object { $_.Severity -eq 'CRITICAL' }).Count
    $warning = @($Findings | Where-Object { $_.Severity -eq 'WARNING' }).Count
    $score = 100 - ($critical * 15) - ($warning * 5)
    if ($score -lt 0) { $score = 0 }

    return [ordered]@{
        Score = $score
        CriticalCount = $critical
        WarningCount = $warning
        Rag = (Convert-ToRiskLevel -Score $score)
    }
}

function To-HtmlSafe {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function Get-TenantLicenseTier {
    param([object[]]$Skus)

    $hasP1 = $false
    $hasP2 = $false

    foreach ($sku in $Skus) {
        if ($sku.skuPartNumber -match 'AAD_PREMIUM') { $hasP1 = $true }
        if ($sku.skuPartNumber -match 'AAD_PREMIUM_P2|EMS_E5|M365_E5') { $hasP2 = $true }
    }

    if ($hasP2) { return 'P2' }
    if ($hasP1) { return 'P1' }
    return 'Free'
}

function Resolve-AuthMode {
    if ($AuthMode -and $AuthMode -ne 'Auto') {
        return $AuthMode
    }

    $envClientId = $env:ENTRA_AUDIT_CLIENT_ID
    $envClientSecret = $env:ENTRA_AUDIT_CLIENT_SECRET
    if ((-not [string]::IsNullOrWhiteSpace($ClientId) -and -not [string]::IsNullOrWhiteSpace($ClientSecret)) -or
        (-not [string]::IsNullOrWhiteSpace($envClientId) -and -not [string]::IsNullOrWhiteSpace($envClientSecret))) {
        Write-Stage -Level 'INFO' -Message 'Auto auth mode detected app credentials. Using AppOnly.'
        return 'AppOnly'
    }

    if ($AuthMode -eq 'Auto') {
        Write-Stage -Level 'INFO' -Message 'Auto auth mode selected. Using Interactive unless app credentials are provided.'
        return 'Interactive'
    }

    Write-Host ''
    Write-Host 'Select authentication mode:' -ForegroundColor Cyan
    Write-Host '1) Interactive user sign-in' -ForegroundColor Gray
    Write-Host '2) App-only client secret sign-in (automation)' -ForegroundColor Gray

    while ($true) {
        $choice = Read-Host 'Enter 1 or 2'
        if ($choice -eq '1') {
            return 'Interactive'
        }

        if ($choice -eq '2') {
            return 'AppOnly'
        }

        Write-Host 'Invalid selection. Please enter 1 or 2.' -ForegroundColor Yellow
    }
}

function Resolve-AppOnlyCredentials {
    $resolvedClientId = if (-not [string]::IsNullOrWhiteSpace($ClientId)) { $ClientId } else { $env:ENTRA_AUDIT_CLIENT_ID }
    if ([string]::IsNullOrWhiteSpace($resolvedClientId)) {
        $resolvedClientId = Read-Host 'Enter App (Client) ID for AppOnly mode'
    }

    if ([string]::IsNullOrWhiteSpace($resolvedClientId)) {
        throw 'AppOnly mode requires a Client ID.'
    }

    $secureSecret = $null
    $resolvedSecret = if (-not [string]::IsNullOrWhiteSpace($ClientSecret)) { $ClientSecret } else { $env:ENTRA_AUDIT_CLIENT_SECRET }
    if (-not [string]::IsNullOrWhiteSpace($resolvedSecret)) {
        $secureSecret = ConvertTo-SecureString -String $resolvedSecret -AsPlainText -Force
    }
    else {
        $secureSecret = Read-Host -Prompt 'Enter Client Secret for AppOnly mode' -AsSecureString
    }

    if (-not $secureSecret) {
        throw 'AppOnly mode requires a client secret.'
    }

    return [PSCustomObject]@{
        ClientId = $resolvedClientId
        Secret = $secureSecret
    }
}

function Test-ExistingInteractiveContext {
    param(
        [string]$ExpectedTenantId,
        [string[]]$RequiredScopes
    )

    $ctx = Get-MgContext -ErrorAction SilentlyContinue
    if (-not $ctx) {
        return $false
    }

    if ($ExpectedTenantId -and $ctx.TenantId -and ($ctx.TenantId -ne $ExpectedTenantId)) {
        return $false
    }

    $granted = @($ctx.Scopes)
    $missing = @($RequiredScopes | Where-Object { $_ -notin $granted })
    if ($missing.Count -gt 0) {
        return $false
    }

    try {
        Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$top=1' -OutputType PSObject | Out-Null
        return $true
    }
    catch {
        return $false
    }
}

function Open-LoginPageHint {
    param([string]$ExpectedTenantId)

    try {
        $tenantSegment = if ([string]::IsNullOrWhiteSpace($ExpectedTenantId)) { 'common' } else { $ExpectedTenantId }
        $url = "https://login.microsoftonline.com/$tenantSegment/oauth2/v2.0/authorize"
        Start-Process $url | Out-Null
        Write-Stage -Level 'INFO' -Message 'Opened a browser login page to make sign-in visible before Graph interactive auth.'
    }
    catch {
        Write-Stage -Level 'WARN' -Message 'Could not open browser login hint page automatically.'
    }
}

function Try-AppOnlyFallbackAuth {
    param([string]$ExpectedTenantId)

    if (-not $ExpectedTenantId) {
        throw 'Cannot fallback to AppOnly without -TenantId.'
    }

    $choice = Read-Host 'Interactive auth failed. Switch to AppOnly client-secret login now? (y/n)'
    if ($choice -notin @('y','Y','yes','YES')) {
        throw 'Interactive authentication failed and AppOnly fallback was declined.'
    }

    $appCreds = Resolve-AppOnlyCredentials
    $clientSecretCredential = New-Object System.Management.Automation.PSCredential($appCreds.ClientId, $appCreds.Secret)
    Write-Stage -Level 'WARN' -Message ("Falling back to AppOnly login for client id: $($appCreds.ClientId)")
    Connect-MgGraph -TenantId $ExpectedTenantId -ClientSecretCredential $clientSecretCredential -NoWelcome | Out-Null
}

function Invoke-IdentityOverviewSection {
    $users = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/users?$select=id,userPrincipalName,mail,userType,accountEnabled,createdDateTime,signInActivity,assignedLicenses'
    $domains = $users | ForEach-Object {
        if ($_.userPrincipalName -and $_.userPrincipalName.Contains('@')) {
            $_.userPrincipalName.Split('@')[-1]
        }
    } | Group-Object | Sort-Object Count -Descending

    $members = @($users | Where-Object { $_.userType -eq 'Member' }).Count
    $guests = @($users | Where-Object { $_.userType -eq 'Guest' }).Count
    $enabled = @($users | Where-Object { $_.accountEnabled -eq $true }).Count
    $disabled = @($users | Where-Object { $_.accountEnabled -eq $false }).Count
    $licensed = @($users | Where-Object { $_.assignedLicenses.Count -gt 0 }).Count
    $unlicensed = [Math]::Max(0, $users.Count - $licensed)

    $last30 = (Get-Date).ToUniversalTime().AddDays(-30)
    $createdLast30 = @($users | Where-Object { $_.createdDateTime -and ([datetime]$_.createdDateTime -ge $last30) }).Count

    $stale30 = @($users | Where-Object { $_.signInActivity.lastSignInDateTime -and ([datetime]$_.signInActivity.lastSignInDateTime -lt (Get-Date).ToUniversalTime().AddDays(-30)) }).Count
    $stale60 = @($users | Where-Object { $_.signInActivity.lastSignInDateTime -and ([datetime]$_.signInActivity.lastSignInDateTime -lt (Get-Date).ToUniversalTime().AddDays(-60)) }).Count
    $stale90 = @($users | Where-Object { $_.signInActivity.lastSignInDateTime -and ([datetime]$_.signInActivity.lastSignInDateTime -lt (Get-Date).ToUniversalTime().AddDays(-90)) }).Count

    $guestNever = @($users | Where-Object { $_.userType -eq 'Guest' -and -not $_.signInActivity.lastSignInDateTime })

    $sp = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,displayName,servicePrincipalType,appOwnerOrganizationId'
    $mis = @($sp | Where-Object { $_.servicePrincipalType -match 'ManagedIdentity' }).Count

    $findings = @()
    if ($guestNever.Count -gt 0) {
        $findings += New-Finding -Section 'IdentityOverview' -Severity 'WARNING' -Title 'Guest users never signed in' -Description "$($guestNever.Count) guest users have never signed in." -Risk 'Stale guest access expands external attack surface.' -RemediationSteps @('Review guest accounts and remove inactive invitations.','Use Access Reviews for recurring guest attestation.') -PortalPath 'Entra admin center > Identity Governance > Access reviews' -DocUrl 'https://learn.microsoft.com/entra/id-governance/access-reviews-overview' -Endpoint '/beta/users?$select=signInActivity'
    }

    $staleUsers = @($users | Where-Object { $_.signInActivity.lastSignInDateTime -and ([datetime]$_.signInActivity.lastSignInDateTime -lt (Get-Date).ToUniversalTime().AddDays(-90)) } | Select-Object userPrincipalName,createdDateTime,@{Name='LastSignIn';Expression={$_.signInActivity.lastSignInDateTime}})
    $Script:AuditData.Csv.StaleUsers = $staleUsers

    return [ordered]@{
        Metrics = [ordered]@{
            TotalUsers = $users.Count
            MemberUsers = $members
            GuestUsers = $guests
            EnabledUsers = $enabled
            DisabledUsers = $disabled
            LicensedUsers = $licensed
            UnlicensedUsers = $unlicensed
            CreatedLast30Days = $createdLast30
            StaleUsers30Days = $stale30
            StaleUsers60Days = $stale60
            StaleUsers90Days = $stale90
            GuestNeverSignedIn = $guestNever.Count
            ServicePrincipals = $sp.Count
            ManagedIdentities = $mis
        }
        Tables = @(
            [ordered]@{ Title = 'Users by Domain'; Headers = @('Domain','Count'); Rows = @($domains | Select-Object @{Name='Domain';Expression={$_.Name}}, @{Name='Count';Expression={$_.Count}}) },
            [ordered]@{ Title = 'Guest Users Never Signed In (Top 50)'; Headers = @('UserPrincipalName','Created'); Rows = @($guestNever | Select-Object -First 50 userPrincipalName,createdDateTime) }
        )
        Findings = $findings
        Notes = @('Stale user metrics are based on signInActivity and may require premium licensing and permissions.')
    }
}

function Invoke-AppsAndServicePrincipalsSection {
    $apps = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,signInAudience,publisherDomain,verifiedPublisher,passwordCredentials,keyCredentials'
    $sps = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,passwordCredentials,keyCredentials,tags'

    $findings = @()
    $now = (Get-Date).ToUniversalTime()

    $orphanedApps = @()
    foreach ($app in $apps) {
        try {
            $owners = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/applications/$($app.id)/owners?$select=id"
            if ($owners.Count -eq 0) {
                $orphanedApps += $app
            }
        }
        catch {}
    }

    if ($orphanedApps.Count -gt 0) {
        $findings += New-Finding -Section 'AppsAndServicePrincipals' -Severity 'CRITICAL' -Title 'Orphaned app registrations' -Description "$($orphanedApps.Count) app registrations have no owners." -Risk 'Unowned applications often retain privileged access without accountability.' -RemediationSteps @('Assign at least two accountable owners per app registration.','Implement periodic app ownership attestation.') -PortalPath 'Entra admin center > App registrations > Owners' -DocUrl 'https://learn.microsoft.com/entra/identity/enterprise-apps/add-application-owners' -Endpoint '/v1.0/applications/{id}/owners'
    }

    $expiringRows = @()
    foreach ($app in $apps) {
        foreach ($secret in @($app.passwordCredentials)) {
            $end = if ($secret.endDateTime) { [datetime]$secret.endDateTime } else { $null }
            if ($end) {
                $days = [Math]::Floor(($end - $now).TotalDays)
                $severity = if ($days -lt 0) { 'CRITICAL' } elseif ($days -le 30) { 'CRITICAL' } elseif ($days -le 60) { 'WARNING' } elseif ($days -le 90) { 'INFO' } else { $null }
                if ($severity) {
                    $expiringRows += [PSCustomObject]@{
                        ObjectType = 'Application'
                        AppName = $app.displayName
                        AppId = $app.appId
                        CredentialType = 'Secret'
                        CredentialName = $secret.displayName
                        ExpiryDate = $secret.endDateTime
                        DaysToExpiry = $days
                        Severity = $severity
                    }
                }
            }
        }

        foreach ($cert in @($app.keyCredentials)) {
            $end = if ($cert.endDateTime) { [datetime]$cert.endDateTime } else { $null }
            if ($end) {
                $days = [Math]::Floor(($end - $now).TotalDays)
                $severity = if ($days -lt 0) { 'CRITICAL' } elseif ($days -le 30) { 'CRITICAL' } elseif ($days -le 60) { 'WARNING' } elseif ($days -le 90) { 'INFO' } else { $null }
                if ($severity) {
                    $expiringRows += [PSCustomObject]@{
                        ObjectType = 'Application'
                        AppName = $app.displayName
                        AppId = $app.appId
                        CredentialType = 'Certificate'
                        CredentialName = $cert.displayName
                        ExpiryDate = $cert.endDateTime
                        DaysToExpiry = $days
                        Severity = $severity
                    }
                }
            }
        }
    }

    foreach ($sp in $sps) {
        foreach ($secret in @($sp.passwordCredentials)) {
            $end = if ($secret.endDateTime) { [datetime]$secret.endDateTime } else { $null }
            if ($end) {
                $days = [Math]::Floor(($end - $now).TotalDays)
                $severity = if ($days -lt 0) { 'CRITICAL' } elseif ($days -le 30) { 'CRITICAL' } elseif ($days -le 60) { 'WARNING' } elseif ($days -le 90) { 'INFO' } else { $null }
                if ($severity) {
                    $expiringRows += [PSCustomObject]@{
                        ObjectType = 'ServicePrincipal'
                        AppName = $sp.displayName
                        AppId = $sp.appId
                        CredentialType = 'Secret'
                        CredentialName = $secret.displayName
                        ExpiryDate = $secret.endDateTime
                        DaysToExpiry = $days
                        Severity = $severity
                    }
                }
            }
        }

        foreach ($cert in @($sp.keyCredentials)) {
            $end = if ($cert.endDateTime) { [datetime]$cert.endDateTime } else { $null }
            if ($end) {
                $days = [Math]::Floor(($end - $now).TotalDays)
                $severity = if ($days -lt 0) { 'CRITICAL' } elseif ($days -le 30) { 'CRITICAL' } elseif ($days -le 60) { 'WARNING' } elseif ($days -le 90) { 'INFO' } else { $null }
                if ($severity) {
                    $expiringRows += [PSCustomObject]@{
                        ObjectType = 'ServicePrincipal'
                        AppName = $sp.displayName
                        AppId = $sp.appId
                        CredentialType = 'Certificate'
                        CredentialName = $cert.displayName
                        ExpiryDate = $cert.endDateTime
                        DaysToExpiry = $days
                        Severity = $severity
                    }
                }
            }
        }
    }

    $critCreds = @($expiringRows | Where-Object { $_.Severity -eq 'CRITICAL' })
    if ($critCreds.Count -gt 0) {
        $findings += New-Finding -Section 'AppsAndServicePrincipals' -Severity 'CRITICAL' -Title 'Expired or imminently expiring credentials' -Description "$($critCreds.Count) app/SP credentials are expired or expiring within 30 days." -Risk 'Authentication outages and potential emergency privilege changes.' -RemediationSteps @('Rotate secrets and certificates before expiry.','Migrate sensitive workloads to certificate or workload identity federation.') -PortalPath 'Entra admin center > App registrations > Certificates & secrets' -PowerShellSnippet 'Get-MgApplication -All | Select-Object DisplayName,PasswordCredentials,KeyCredentials' -DocUrl 'https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials' -Endpoint '/v1.0/applications; /v1.0/servicePrincipals'
    }

    $appPermissions = @()
    try {
        $grants = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999'
        $appRoleAssignments = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,displayName,appRoleAssignmentRequired'
        $appPermissions = @($grants)
        if (@($appPermissions | Where-Object { $_.consentType -eq 'AllPrincipals' }).Count -gt 0) {
            $findings += New-Finding -Section 'AppsAndServicePrincipals' -Severity 'WARNING' -Title 'Admin consented grants present' -Description 'One or more OAuth grants are consented for all principals.' -Risk 'Tenant-wide grants can increase blast radius if app is compromised.' -RemediationSteps @('Review grants and remove unnecessary high privilege scopes.','Apply application consent policy restrictions.') -PortalPath 'Entra admin center > Enterprise applications > Permissions' -DocUrl 'https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions' -Endpoint '/v1.0/oauth2PermissionGrants'
        }
    }
    catch {
        $findings += New-Finding -Section 'AppsAndServicePrincipals' -Severity 'INSUFFICIENT PERMISSIONS' -Title 'Could not enumerate OAuth grants' -Description $_.Exception.Message -Risk 'High-privilege app grant visibility incomplete.' -DocUrl 'https://learn.microsoft.com/graph/api/resources/oauth2permissiongrant' -Endpoint '/v1.0/oauth2PermissionGrants'
    }

    $highPermPatterns = 'RoleManagement|Directory\.ReadWrite|User\.ReadWrite|AppRoleAssignment|Policy\.ReadWrite|Group\.ReadWrite|Application\.ReadWrite'
    $sensitiveGrantCount = @($appPermissions | Where-Object { $_.scope -match $highPermPatterns }).Count
    if ($sensitiveGrantCount -gt 0) {
        $findings += New-Finding -Section 'AppsAndServicePrincipals' -Severity 'CRITICAL' -Title 'Sensitive application permission grants detected' -Description "$sensitiveGrantCount OAuth grants match high privilege scope patterns." -Risk 'Compromise of these apps can lead to broad tenant impact.' -RemediationSteps @('Restrict to least privilege scopes.','Enable workload identity conditional access where supported.','Monitor service principal sign-ins and token issuance anomalies.') -DocUrl 'https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions' -Endpoint '/v1.0/oauth2PermissionGrants'
    }

    $multiTenant = @($apps | Where-Object { $_.signInAudience -match 'MultipleOrgs|AzureADandPersonalMicrosoftAccount|PersonalMicrosoftAccount' }).Count
    $singleTenant = [Math]::Max(0, $apps.Count - $multiTenant)

    $orphanedSp = @()
    foreach ($sp in $sps) {
        try {
            $owners = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($sp.id)/owners?$select=id"
            if ($owners.Count -eq 0) {
                $orphanedSp += $sp
            }
        }
        catch {}
    }

    $Script:AuditData.Csv.ExpiringSecretsAndCertificates = $expiringRows
    $Script:AuditData.Csv.OrphanedApps = $orphanedApps | Select-Object displayName,appId,signInAudience,publisherDomain

    return [ordered]@{
        Metrics = [ordered]@{
            TotalApps = $apps.Count
            MultiTenantApps = $multiTenant
            SingleTenantApps = $singleTenant
            OrphanedApps = $orphanedApps.Count
            TotalServicePrincipals = $sps.Count
            OrphanedServicePrincipals = $orphanedSp.Count
            ExpiringOrExpiredCredentials = $expiringRows.Count
            CriticalCredentialItems = $critCreds.Count
            SensitiveGrantCount = $sensitiveGrantCount
        }
        Tables = @(
            [ordered]@{ Title = 'Orphaned App Registrations (Top 100)'; Headers = @('DisplayName','AppId','SignInAudience','PublisherDomain'); Rows = @($orphanedApps | Select-Object -First 100 displayName,appId,signInAudience,publisherDomain) },
            [ordered]@{ Title = 'Credential Expiry (Top 200)'; Headers = @('ObjectType','AppName','CredentialType','CredentialName','ExpiryDate','DaysToExpiry','Severity'); Rows = @($expiringRows | Sort-Object DaysToExpiry | Select-Object -First 200 ObjectType,AppName,CredentialType,CredentialName,ExpiryDate,DaysToExpiry,Severity) }
        )
        Findings = $findings
        Notes = @('High-permission grant analysis uses pattern matching against OAuth grant scopes and should be reviewed manually for context.')
    }
}

function Invoke-GroupsSection {
    $groups = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/groups?$select=id,displayName,groupTypes,securityEnabled,mailEnabled,membershipRule'
    $findings = @()

    $classified = foreach ($g in $groups) {
        $type = if ($g.groupTypes -contains 'Unified') { 'M365' } elseif ($g.securityEnabled -eq $true -and $g.mailEnabled -eq $false) { 'Security' } elseif ($g.mailEnabled -eq $true -and $g.securityEnabled -eq $false) { 'Distribution' } elseif ($g.membershipRule) { 'Dynamic' } else { 'Other' }
        [PSCustomObject]@{ Id = $g.id; DisplayName = $g.displayName; Type = $type }
    }

    $emptyMembers = @()
    $ownerless = @()

    foreach ($g in $classified) {
        try {
            $members = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/groups/$($g.Id)/members?$select=id"
            if ($members.Count -eq 0) {
                $emptyMembers += $g
            }
        }
        catch {}

        try {
            $owners = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/groups/$($g.Id)/owners?$select=id"
            if ($owners.Count -eq 0) {
                $ownerless += $g
            }
        }
        catch {}
    }

    if ($emptyMembers.Count -gt 0) {
        $findings += New-Finding -Section 'Groups' -Severity 'WARNING' -Title 'Groups with no members' -Description "$($emptyMembers.Count) groups have zero members." -Risk 'Unused access containers create governance drift.' -RemediationSteps @('Remove unused groups or document ownership and intended purpose.') -PortalPath 'Entra admin center > Groups' -DocUrl 'https://learn.microsoft.com/entra/fundamentals/how-to-manage-groups' -Endpoint '/v1.0/groups/{id}/members'
    }

    if ($ownerless.Count -gt 0) {
        $findings += New-Finding -Section 'Groups' -Severity 'WARNING' -Title 'Groups with no owners' -Description "$($ownerless.Count) groups have no owners." -Risk 'No accountable owner for membership governance and approvals.' -RemediationSteps @('Assign at least two owners to privileged/security-sensitive groups.') -PortalPath 'Entra admin center > Groups > Owners' -DocUrl 'https://learn.microsoft.com/entra/fundamentals/how-to-manage-groups' -Endpoint '/v1.0/groups/{id}/owners'
    }

    return [ordered]@{
        Metrics = [ordered]@{
            TotalGroups = $groups.Count
            M365Groups = @($classified | Where-Object { $_.Type -eq 'M365' }).Count
            SecurityGroups = @($classified | Where-Object { $_.Type -eq 'Security' }).Count
            DistributionGroups = @($classified | Where-Object { $_.Type -eq 'Distribution' }).Count
            DynamicGroups = @($classified | Where-Object { $_.Type -eq 'Dynamic' }).Count
            EmptyGroups = $emptyMembers.Count
            OwnerlessGroups = $ownerless.Count
        }
        Tables = @(
            [ordered]@{ Title = 'Group Type Breakdown'; Headers = @('Type','Count'); Rows = @($classified | Group-Object Type | Sort-Object Count -Descending | Select-Object @{Name='Type';Expression={$_.Name}}, @{Name='Count';Expression={$_.Count}}) },
            [ordered]@{ Title = 'Ownerless Groups (Top 100)'; Headers = @('DisplayName','Type'); Rows = @($ownerless | Select-Object -First 100 DisplayName,Type) }
        )
        Findings = $findings
        Notes = @('PIM-enabled groups and privileged-role-linked groups may require additional premium endpoints and role APIs for complete visibility.')
    }
}

function Invoke-PimSection {
    $findings = @()
    $eligible = @()
    $active = @()

    try {
        $eligible = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$select=id,principalId,roleDefinitionId,startDateTime,endDateTime'
    }
    catch {
        $findings += New-Finding -Section 'PIM' -Severity 'REQUIRES P2' -Title 'Eligible PIM assignment visibility unavailable' -Description $_.Exception.Message -Risk 'Cannot fully assess JIT eligibility posture.' -DocUrl 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure' -Endpoint '/v1.0/roleManagement/directory/roleEligibilityScheduleInstances'
    }

    try {
        $active = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$select=id,principalId,roleDefinitionId,startDateTime,endDateTime'
    }
    catch {
        $findings += New-Finding -Section 'PIM' -Severity 'REQUIRES P2' -Title 'Active PIM assignment visibility unavailable' -Description $_.Exception.Message -Risk 'Cannot fully assess active privileged access posture.' -DocUrl 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure' -Endpoint '/v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
    }

    $roleDefs = @()
    try {
        $roleDefs = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,description'
    }
    catch {}

    $globalAdminRole = $roleDefs | Where-Object { $_.displayName -eq 'Global Administrator' } | Select-Object -First 1
    $gaCount = 0
    if ($globalAdminRole) {
        $gaCount = @($active | Where-Object { $_.roleDefinitionId -eq $globalAdminRole.id }).Count
    }

    if ($gaCount -gt 5) {
        $findings += New-Finding -Section 'PIM' -Severity 'WARNING' -Title 'Global Administrator count exceeds recommendation' -Description "Detected $gaCount active Global Administrator assignments." -Risk 'High standing privileged access increases compromise blast radius.' -RemediationSteps @('Reduce standing Global Administrator assignments.','Use eligible assignments with approval and MFA enforcement.') -DocUrl 'https://learn.microsoft.com/entra/identity/role-based-access-control/security-planning' -Endpoint '/v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
    }

    $permanentActive = @($active | Where-Object { -not $_.endDateTime }).Count
    if ($permanentActive -gt 0) {
        $findings += New-Finding -Section 'PIM' -Severity 'WARNING' -Title 'Permanent active privileged assignments detected' -Description "$permanentActive active assignments do not have an end time." -Risk 'Persistent privileges reduce resilience against credential compromise.' -RemediationSteps @('Convert permanent active assignments to eligible and time-bound assignments.') -DocUrl 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-deployment-plan' -Endpoint '/v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
    }

    $staleEligible = @($eligible | Where-Object { $_.startDateTime -and ([datetime]$_.startDateTime -lt (Get-Date).ToUniversalTime().AddDays(-90)) }).Count
    if ($staleEligible -gt 0) {
        $findings += New-Finding -Section 'PIM' -Severity 'WARNING' -Title 'Stale eligible assignments' -Description "$staleEligible eligible assignments are older than 90 days." -Risk 'Dormant privileged eligibility may indicate over-provisioning.' -RemediationSteps @('Review and remove stale eligible role assignments.') -DocUrl 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-resource-roles-review' -Endpoint '/v1.0/roleManagement/directory/roleEligibilityScheduleInstances'
    }

    $privAssignments = foreach ($a in $active) {
        $roleName = ($roleDefs | Where-Object { $_.id -eq $a.roleDefinitionId } | Select-Object -First 1).displayName
        [PSCustomObject]@{
            PrincipalId = $a.principalId
            RoleName = $roleName
            StartDateTime = $a.startDateTime
            EndDateTime = $a.endDateTime
            Permanent = [string]([string]::IsNullOrWhiteSpace([string]$a.endDateTime))
        }
    }

    $Script:AuditData.Csv.PrivilegedRoleAssignments = $privAssignments

    return [ordered]@{
        Metrics = [ordered]@{
            EligibleAssignments = $eligible.Count
            ActiveAssignments = $active.Count
            PermanentActiveAssignments = $permanentActive
            GlobalAdministratorAssignments = $gaCount
            StaleEligibleAssignments90Days = $staleEligible
            CustomRoleDefinitions = @($roleDefs | Where-Object { $_.isBuiltIn -eq $false }).Count
        }
        Tables = @(
            [ordered]@{ Title = 'Top Privileged Roles'; Headers = @('RoleName','Count'); Rows = @($privAssignments | Group-Object RoleName | Sort-Object Count -Descending | Select-Object -First 20 @{Name='RoleName';Expression={$_.Name}}, @{Name='Count';Expression={$_.Count}}) },
            [ordered]@{ Title = 'Permanent Active Assignments (Top 100)'; Headers = @('PrincipalId','RoleName','StartDateTime'); Rows = @($privAssignments | Where-Object { $_.Permanent -eq 'True' } | Select-Object -First 100 PrincipalId,RoleName,StartDateTime) }
        )
        Findings = $findings
        Notes = @('Break-glass exclusions and PIM alerts are environment-specific and may need extra role or beta endpoints.')
    }
}

function Invoke-AdministrativeUnitsSection {
    $aus = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/directory/administrativeUnits?$select=id,displayName,isMemberManagementRestricted'
    $findings = @()

    $rows = foreach ($au in $aus) {
        $members = @()
        $scopedRoles = @()

        try { $members = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/directory/administrativeUnits/$($au.id)/members?$select=id" } catch {}
        try { $scopedRoles = Invoke-GraphGetAll -Uri "https://graph.microsoft.com/v1.0/directory/administrativeUnits/$($au.id)/scopedRoleMembers" } catch {}

        [PSCustomObject]@{
            DisplayName = $au.displayName
            Restricted = [string]$au.isMemberManagementRestricted
            MemberCount = $members.Count
            ScopedRoleAssignments = $scopedRoles.Count
        }
    }

    $emptyAu = @($rows | Where-Object { $_.MemberCount -eq 0 -or $_.ScopedRoleAssignments -eq 0 })
    if ($emptyAu.Count -gt 0) {
        $findings += New-Finding -Section 'AdministrativeUnits' -Severity 'INFO' -Title 'Administrative units with low governance signal' -Description "$($emptyAu.Count) administrative units have no members or no scoped role assignments." -Risk 'Potentially unused AU structures may indicate governance drift.' -RemediationSteps @('Review AU purpose and scope assignments for relevance.') -DocUrl 'https://learn.microsoft.com/entra/identity/role-based-access-control/administrative-units' -Endpoint '/v1.0/directory/administrativeUnits'
    }

    return [ordered]@{
        Metrics = [ordered]@{
            TotalAdministrativeUnits = $aus.Count
            RestrictedAdministrativeUnits = @($rows | Where-Object { $_.Restricted -eq 'True' }).Count
            EmptyOrUnscopedAdministrativeUnits = $emptyAu.Count
        }
        Tables = @(
            [ordered]@{ Title = 'Administrative Units'; Headers = @('DisplayName','Restricted','MemberCount','ScopedRoleAssignments'); Rows = @($rows | Select-Object DisplayName,Restricted,MemberCount,ScopedRoleAssignments) }
        )
        Findings = $findings
        Notes = @('AU role visibility depends on role assignment permissions.')
    }
}

function Invoke-ConditionalAccessSection {
    $policies = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
    $findings = @()

    $enabled = @($policies | Where-Object { $_.state -eq 'enabled' }).Count
    $disabled = @($policies | Where-Object { $_.state -eq 'disabled' }).Count
    $reportOnly = @($policies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' }).Count

    $noMfa = @()
    foreach ($p in $policies) {
        $controls = @($p.grantControls.builtInControls)
        if ($p.state -eq 'enabled' -and ($controls -notcontains 'mfa')) {
            $noMfa += $p
        }
    }

    if ($noMfa.Count -gt 0) {
        $findings += New-Finding -Section 'ConditionalAccess' -Severity 'WARNING' -Title 'Enabled CA policies without MFA control' -Description "$($noMfa.Count) enabled CA policies do not explicitly include MFA in grant controls." -Risk 'Authentication hardening gaps may allow weaker access paths.' -RemediationSteps @('Review affected policies and enforce MFA where applicable.') -PortalPath 'Entra admin center > Protection > Conditional Access' -DocUrl 'https://learn.microsoft.com/entra/identity/conditional-access/overview' -Endpoint '/v1.0/identity/conditionalAccess/policies'
    }

    $namedLocations = @()
    try {
        $namedLocations = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations'
    }
    catch {}

    return [ordered]@{
        Metrics = [ordered]@{
            TotalPolicies = $policies.Count
            EnabledPolicies = $enabled
            DisabledPolicies = $disabled
            ReportOnlyPolicies = $reportOnly
            EnabledPoliciesWithoutMfaControl = $noMfa.Count
            NamedLocations = $namedLocations.Count
            TrustedNamedLocations = @($namedLocations | Where-Object { $_.isTrusted -eq $true }).Count
        }
        Tables = @(
            [ordered]@{ Title = 'Conditional Access Policies'; Headers = @('DisplayName','State','CreatedDateTime','ModifiedDateTime'); Rows = @($policies | Select-Object displayName,state,createdDateTime,modifiedDateTime) },
            [ordered]@{ Title = 'Policies Missing MFA Grant (Top 100)'; Headers = @('DisplayName','State'); Rows = @($noMfa | Select-Object -First 100 displayName,state) }
        )
        Findings = $findings
        Notes = @('Gap analysis for users not covered by MFA-enforcing policies may require policy simulation and assignment expansion logic.')
    }
}

function Invoke-RiskyIdentitiesSection {
    $findings = @()
    $riskyUsers = @()
    $riskySignIns = @()
    $riskyWorkload = @()

    try { $riskyUsers = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers' } catch { $findings += New-Finding -Section 'RiskyIdentities' -Severity 'REQUIRES P2' -Title 'Risky users unavailable' -Description $_.Exception.Message -DocUrl 'https://learn.microsoft.com/graph/api/resources/riskyuser' -Endpoint '/v1.0/identityProtection/riskyUsers' }
    try { $riskySignIns = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/identityProtection/riskySignIns' } catch { $findings += New-Finding -Section 'RiskyIdentities' -Severity 'REQUIRES P2' -Title 'Risky sign-ins unavailable' -Description $_.Exception.Message -DocUrl 'https://learn.microsoft.com/graph/api/resources/riskysignin' -Endpoint '/beta/identityProtection/riskySignIns' }
    try { $riskyWorkload = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/identityProtection/riskyServicePrincipals' } catch { $findings += New-Finding -Section 'RiskyIdentities' -Severity 'REQUIRES P2' -Title 'Risky workload identities unavailable' -Description $_.Exception.Message -DocUrl 'https://learn.microsoft.com/graph/api/resources/riskyserviceprincipal' -Endpoint '/beta/identityProtection/riskyServicePrincipals' }

    $highNoRemediation = @($riskyUsers | Where-Object { $_.riskLevel -eq 'high' -and $_.riskState -notmatch 'remediated|dismissed' })
    if ($highNoRemediation.Count -gt 0) {
        $findings += New-Finding -Section 'RiskyIdentities' -Severity 'CRITICAL' -Title 'High-risk users without remediation' -Description "$($highNoRemediation.Count) high-risk users are not in remediated/dismissed state." -Risk 'Active high-risk identities are prime takeover targets.' -RemediationSteps @('Require immediate password reset and user risk policy action.','Investigate risky sign-ins and enforce stronger CA controls.') -PortalPath 'Entra admin center > Protection > Risky users' -DocUrl 'https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies' -Endpoint '/v1.0/identityProtection/riskyUsers'
    }

    $Script:AuditData.Csv.RiskyUsers = $riskyUsers | Select-Object userDisplayName,userPrincipalName,riskLevel,riskState,riskLastUpdatedDateTime

    return [ordered]@{
        Metrics = [ordered]@{
            RiskyUsers = $riskyUsers.Count
            HighRiskUsers = @($riskyUsers | Where-Object { $_.riskLevel -eq 'high' }).Count
            MediumRiskUsers = @($riskyUsers | Where-Object { $_.riskLevel -eq 'medium' }).Count
            LowRiskUsers = @($riskyUsers | Where-Object { $_.riskLevel -eq 'low' }).Count
            RiskySignIns = $riskySignIns.Count
            RiskyWorkloadIdentities = $riskyWorkload.Count
            HighRiskUsersWithoutRemediation = $highNoRemediation.Count
        }
        Tables = @(
            [ordered]@{ Title = 'Risky Users (Top 100)'; Headers = @('UserPrincipalName','RiskLevel','RiskState','LastUpdated'); Rows = @($riskyUsers | Select-Object -First 100 userPrincipalName,riskLevel,riskState,riskLastUpdatedDateTime) },
            [ordered]@{ Title = 'Risky Sign-ins by App (Top 20)'; Headers = @('AppDisplayName','Count'); Rows = @($riskySignIns | Group-Object appDisplayName | Sort-Object Count -Descending | Select-Object -First 20 @{Name='AppDisplayName';Expression={$_.Name}}, @{Name='Count';Expression={$_.Count}}) }
        )
        Findings = $findings
        Notes = @('Risk detections and risky entities depend on Entra ID P2 and Identity Protection data availability.')
    }
}

function Invoke-AuthenticationAndMfaSection {
    $findings = @()
    $mfaRows = @()

    try {
        $mfaRows = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/beta/reports/authenticationMethods/userRegistrationDetails'
    }
    catch {
        $findings += New-Finding -Section 'AuthenticationAndMFA' -Severity 'INSUFFICIENT PERMISSIONS' -Title 'MFA registration details unavailable' -Description $_.Exception.Message -Risk 'Unable to fully assess MFA registration posture.' -RemediationSteps @('Grant Reports.Read.All and required report access roles.') -DocUrl 'https://learn.microsoft.com/graph/api/reportroot-list-authenticationmethoduserregistrationdetails' -Endpoint '/beta/reports/authenticationMethods/userRegistrationDetails'
    }

    $registered = @($mfaRows | Where-Object { $_.isMfaRegistered -eq $true }).Count
    $capable = @($mfaRows | Where-Object { $_.isMfaCapable -eq $true }).Count
    $notRegistered = [Math]::Max(0, $mfaRows.Count - $registered)

    if ($notRegistered -gt 0) {
        $findings += New-Finding -Section 'AuthenticationAndMFA' -Severity 'WARNING' -Title 'Users without MFA registration' -Description "$notRegistered users are not MFA registered." -Risk 'Single-factor authentication paths increase account takeover risk.' -RemediationSteps @('Launch registration campaign via Authentication Methods policy.','Block legacy auth where possible.') -PortalPath 'Entra admin center > Protection > Authentication methods' -DocUrl 'https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-manage' -Endpoint '/beta/reports/authenticationMethods/userRegistrationDetails'
    }

    $methodBreakdown = [ordered]@{
        FIDO2 = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'fido2SecurityKey' }).Count
        AuthenticatorApp = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'microsoftAuthenticatorPush' -or $_.methodsRegistered -contains 'microsoftAuthenticatorPasswordless' }).Count
        SMS = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'mobilePhone' }).Count
        TOTP = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'softwareOneTimePasscode' }).Count
        WindowsHello = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'windowsHelloForBusiness' }).Count
        TAP = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'temporaryAccessPassOneTime' -or $_.methodsRegistered -contains 'temporaryAccessPassMultiUse' }).Count
        Certificate = @($mfaRows | Where-Object { $_.methodsRegistered -contains 'x509CertificateMultiFactor' }).Count
    }

    $noMfaUsers = @($mfaRows | Where-Object { $_.isMfaRegistered -ne $true } | Select-Object userPrincipalName,userDisplayName,isAdmin)
    $Script:AuditData.Csv.UsersWithNoMfa = $noMfaUsers

    return [ordered]@{
        Metrics = [ordered]@{
            UserRegistrationRecords = $mfaRows.Count
            MfaRegistered = $registered
            MfaCapable = $capable
            NotMfaRegistered = $notRegistered
            FIDO2Users = $methodBreakdown.FIDO2
            AuthenticatorUsers = $methodBreakdown.AuthenticatorApp
            SmsUsers = $methodBreakdown.SMS
            TotpUsers = $methodBreakdown.TOTP
            WindowsHelloUsers = $methodBreakdown.WindowsHello
            TAPUsers = $methodBreakdown.TAP
            CertificateMfaUsers = $methodBreakdown.Certificate
        }
        Tables = @(
            [ordered]@{ Title = 'Authentication Methods Breakdown'; Headers = @('Method','Users'); Rows = @($methodBreakdown.GetEnumerator() | Select-Object @{Name='Method';Expression={$_.Name}}, @{Name='Users';Expression={$_.Value}}) },
            [ordered]@{ Title = 'Users Without MFA (Top 150)'; Headers = @('UserPrincipalName','DisplayName','IsAdmin'); Rows = @($noMfaUsers | Select-Object -First 150 userPrincipalName,userDisplayName,isAdmin) }
        )
        Findings = $findings
        Notes = @('Legacy protocol usage and SSPR policy details require additional workload-specific telemetry beyond base user registration report.')
    }
}

function Invoke-DevicesSection {
    $devices = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/devices?$select=id,displayName,operatingSystem,trustType,isCompliant,approximateLastSignInDateTime'
    $findings = @()

    $registered = @($devices | Where-Object { $_.trustType -eq 'Workplace' }).Count
    $entraJoined = @($devices | Where-Object { $_.trustType -eq 'AzureAd' }).Count
    $hybrid = @($devices | Where-Object { $_.trustType -eq 'ServerAd' }).Count

    $compliant = @($devices | Where-Object { $_.isCompliant -eq $true }).Count
    $nonCompliant = @($devices | Where-Object { $_.isCompliant -eq $false }).Count
    $unknown = [Math]::Max(0, $devices.Count - $compliant - $nonCompliant)

    $stale90 = @($devices | Where-Object { $_.approximateLastSignInDateTime -and ([datetime]$_.approximateLastSignInDateTime -lt (Get-Date).ToUniversalTime().AddDays(-90)) })
    if ($stale90.Count -gt 0) {
        $findings += New-Finding -Section 'Devices' -Severity 'WARNING' -Title 'Stale devices (90+ days)' -Description "$($stale90.Count) devices have not signed in for 90+ days." -Risk 'Dormant device objects complicate compliance and can mask stale trust relationships.' -RemediationSteps @('Review and retire stale devices after validation with endpoint teams.') -DocUrl 'https://learn.microsoft.com/entra/identity/devices/manage-stale-devices' -Endpoint '/v1.0/devices'
    }

    return [ordered]@{
        Metrics = [ordered]@{
            TotalDevices = $devices.Count
            RegisteredDevices = $registered
            EntraJoinedDevices = $entraJoined
            HybridJoinedDevices = $hybrid
            CompliantDevices = $compliant
            NonCompliantDevices = $nonCompliant
            UnknownComplianceDevices = $unknown
            StaleDevices90Days = $stale90.Count
        }
        Tables = @(
            [ordered]@{ Title = 'OS Breakdown'; Headers = @('OperatingSystem','Count'); Rows = @($devices | Group-Object operatingSystem | Sort-Object Count -Descending | Select-Object @{Name='OperatingSystem';Expression={$_.Name}}, @{Name='Count';Expression={$_.Count}}) },
            [ordered]@{ Title = 'Stale Devices (Top 150)'; Headers = @('DisplayName','OperatingSystem','TrustType','LastSignIn'); Rows = @($stale90 | Select-Object -First 150 displayName,operatingSystem,trustType,approximateLastSignInDateTime) }
        )
        Findings = $findings
        Notes = @('Compliance state reflects Entra device object properties and may differ from Intune policy-level controls.')
    }
}

function Invoke-LicensesSection {
    $skus = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus'
    $users = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/users?$select=id,userPrincipalName,assignedLicenses'
    $findings = @()

    $skuRows = foreach ($sku in $skus) {
        [PSCustomObject]@{
            SkuPartNumber = $sku.skuPartNumber
            ConsumedUnits = $sku.consumedUnits
            EnabledUnits = $sku.prepaidUnits.enabled
            WarningUnits = $sku.prepaidUnits.warning
            SuspendedUnits = $sku.prepaidUnits.suspended
            UnassignedUnits = [Math]::Max(0, [int]$sku.prepaidUnits.enabled - [int]$sku.consumedUnits)
        }
    }

    $p2Units = @($skuRows | Where-Object { $_.SkuPartNumber -match 'AAD_PREMIUM_P2|EMS_E5|M365_E5' } | Measure-Object -Property EnabledUnits -Sum).Sum
    if (-not $p2Units) { $p2Units = 0 }

    $riskySectionUsed = ($Script:AuditData.Sections.Contains('RiskyIdentities') -and $Script:AuditData.Sections['RiskyIdentities'].Status -eq 'COMPLETED')
    if ($riskySectionUsed -and $p2Units -eq 0) {
        $findings += New-Finding -Section 'Licenses' -Severity 'WARNING' -Title 'Identity Protection/PIM usage without detected P2 capacity' -Description 'Risk/PIM features appear queried but no obvious P2-equivalent SKU capacity detected.' -Risk 'Feature entitlement mismatch can cause blind spots or unsupported configurations.' -RemediationSteps @('Validate tenant licensing assignments for Entra ID P2 features in use.') -DocUrl 'https://learn.microsoft.com/entra/fundamentals/licensing' -Endpoint '/v1.0/subscribedSkus'
    }

    return [ordered]@{
        Metrics = [ordered]@{
            TotalSkus = $skus.Count
            P2EnabledUnits = $p2Units
            UsersWithAnyLicense = @($users | Where-Object { $_.assignedLicenses.Count -gt 0 }).Count
            UsersWithoutLicense = @($users | Where-Object { $_.assignedLicenses.Count -eq 0 }).Count
            TotalUnassignedLicenseUnits = @($skuRows | Measure-Object -Property UnassignedUnits -Sum).Sum
        }
        Tables = @(
            [ordered]@{ Title = 'SKU Breakdown'; Headers = @('SkuPartNumber','EnabledUnits','ConsumedUnits','UnassignedUnits'); Rows = @($skuRows | Select-Object SkuPartNumber,EnabledUnits,ConsumedUnits,UnassignedUnits) }
        )
        Findings = $findings
        Notes = @('Friendly plan mapping (E3/E5/P1/P2) is best effort by SKU part number pattern matching.')
    }
}

function Invoke-ExternalCollaborationSection {
    $findings = @()

    $domains = @()
    $authz = $null
    $partners = @()

    try { $domains = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/domains?$select=id,isVerified,isDefault' } catch {}
    try { $authz = Invoke-GraphGetSingle -Uri 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' } catch {}
    try { $partners = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners' } catch {}

    $unverified = @($domains | Where-Object { $_.isVerified -ne $true }).Count
    if ($unverified -gt 0) {
        $findings += New-Finding -Section 'ExternalCollaboration' -Severity 'INFO' -Title 'Unverified domains detected' -Description "$unverified domains are unverified." -Risk 'Unverified domains may indicate stale configuration or migration artifacts.' -RemediationSteps @('Review unverified domains and remove unused entries.') -DocUrl 'https://learn.microsoft.com/entra/fundamentals/add-custom-domain' -Endpoint '/v1.0/domains'
    }

    return [ordered]@{
        Metrics = [ordered]@{
            TotalDomains = $domains.Count
            VerifiedDomains = @($domains | Where-Object { $_.isVerified -eq $true }).Count
            UnverifiedDomains = $unverified
            CrossTenantPartnerConfigurations = $partners.Count
            GuestInviteRole = if ($authz) { [string]$authz.guestUserRoleId } else { 'Unknown' }
        }
        Tables = @(
            [ordered]@{ Title = 'Domains'; Headers = @('Domain','IsVerified','IsDefault'); Rows = @($domains | Select-Object id,isVerified,isDefault) },
            [ordered]@{ Title = 'Cross-Tenant Partners'; Headers = @('TenantId','IsServiceProvider','IsServiceConsumer'); Rows = @($partners | Select-Object tenantId,isServiceProvider,isServiceConsumer) }
        )
        Findings = $findings
        Notes = @('Connected organizations and entitlement-specific external collaboration controls may require Identity Governance permissions.')
    }
}

function Invoke-SecurityPostureSignalsSection {
    $findings = @()

    $securityDefaults = $null
    $grantPolicies = @()
    $auditFreshness = $null

    try { $securityDefaults = Invoke-GraphGetSingle -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy' } catch {}
    try { $grantPolicies = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/policies/permissionGrantPolicies' } catch {}
    try { $auditFreshness = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=1&$orderby=activityDateTime desc' } catch {}

    $secDefaultsEnabled = $false
    if ($securityDefaults -and $securityDefaults.isEnabled -eq $true) {
        $secDefaultsEnabled = $true
    }

    $caEnabled = 0
    if ($Script:AuditData.Sections.Contains('ConditionalAccess') -and $Script:AuditData.Sections['ConditionalAccess'].Metrics.Contains('EnabledPolicies')) {
        $caEnabled = [int]$Script:AuditData.Sections['ConditionalAccess'].Metrics.EnabledPolicies
    }

    if ($secDefaultsEnabled -and $caEnabled -gt 0) {
        $findings += New-Finding -Section 'SecurityPostureSignals' -Severity 'WARNING' -Title 'Security defaults enabled alongside Conditional Access policies' -Description 'Both Security Defaults and Conditional Access controls appear active.' -Risk 'Overlapping controls can create policy conflicts and user friction.' -RemediationSteps @('Choose a single strategic control plane: mature Conditional Access or Security Defaults, not both.') -DocUrl 'https://learn.microsoft.com/entra/fundamentals/security-defaults' -Endpoint '/v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
    }

    return [ordered]@{
        Metrics = [ordered]@{
            SecurityDefaultsEnabled = $secDefaultsEnabled
            PermissionGrantPolicies = $grantPolicies.Count
            LastAuditActivityUtc = if ($auditFreshness.Count -gt 0) { [string]$auditFreshness[0].activityDateTime } else { 'Unknown' }
        }
        Tables = @(
            [ordered]@{ Title = 'Permission Grant Policies'; Headers = @('Id','DisplayName'); Rows = @($grantPolicies | Select-Object id,displayName) }
        )
        Findings = $findings
        Notes = @('Diagnostic settings export and audit retention period are not fully available from Graph alone for all workloads; cross-check Azure Monitor configuration.')
    }
}

function Compute-Delta {
    param(
        [Parameter(Mandatory)]$CurrentMetrics,
        [Parameter(Mandatory)]$PreviousMetrics
    )

    $delta = [ordered]@{}
    foreach ($k in $CurrentMetrics.Keys) {
        if ($PreviousMetrics.PSObject.Properties.Name -contains $k) {
            $curr = $CurrentMetrics[$k]
            $prev = $PreviousMetrics.$k
            if ($curr -is [ValueType] -and $prev -is [ValueType]) {
                $delta[$k] = [ordered]@{
                    Current = $curr
                    Previous = $prev
                    Delta = ($curr - $prev)
                }
            }
        }
    }

    return $delta
}

function Export-RequestedCsv {
    param([Parameter(Mandatory)][string]$Folder)

    foreach ($entry in $Script:AuditData.Csv.GetEnumerator()) {
        $rows = @($entry.Value)
        if ($rows.Count -eq 0) {
            continue
        }

        $path = Join-Path $Folder ("{0}.csv" -f $entry.Key)
        $rows | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    }
}

function Get-SeverityClass {
    param([string]$Severity)
    switch ($Severity) {
        'CRITICAL' { return 'sev-critical' }
        'WARNING' { return 'sev-warning' }
        'OK' { return 'sev-ok' }
        'INFO' { return 'sev-info' }
        'INSUFFICIENT PERMISSIONS' { return 'sev-insufficient' }
        'REQUIRES P2' { return 'sev-requires-p2' }
        default { return 'sev-info' }
    }
}

function New-ReportHtml {
    param(
        [Parameter(Mandatory)]$Data,
        [Parameter(Mandatory)]$Score,
        [Parameter(Mandatory)][string]$TenantName,
        [Parameter(Mandatory)][string[]]$Scopes,
        [Parameter(Mandatory)][double]$DurationSeconds
    )

    $criticalTop = @($Data.Findings | Where-Object { $_.Severity -eq 'CRITICAL' } | Select-Object -First 5)
    $criticalNarrative = if ($criticalTop.Count -gt 0) { 'Critical identity risks were identified and should be remediated on a priority basis.' } else { 'No critical findings were identified in this run.' }

    $summaryUsers = if ($Data.Sections.IdentityOverview.Metrics.TotalUsers) { [int]$Data.Sections.IdentityOverview.Metrics.TotalUsers } else { 0 }
    $summaryApps = if ($Data.Sections.AppsAndServicePrincipals.Metrics.TotalApps) { [int]$Data.Sections.AppsAndServicePrincipals.Metrics.TotalApps } else { 0 }
    $summaryPolicies = if ($Data.Sections.ConditionalAccess.Metrics.TotalPolicies) { [int]$Data.Sections.ConditionalAccess.Metrics.TotalPolicies } else { 0 }

    $usersVsGuests = @($Data.Sections.IdentityOverview.Metrics.MemberUsers, $Data.Sections.IdentityOverview.Metrics.GuestUsers)
    $pimBars = @($Data.Sections.PIM.Metrics.EligibleAssignments, $Data.Sections.PIM.Metrics.ActiveAssignments)
    $riskDonut = @($Data.Sections.RiskyIdentities.Metrics.HighRiskUsers, $Data.Sections.RiskyIdentities.Metrics.MediumRiskUsers, $Data.Sections.RiskyIdentities.Metrics.LowRiskUsers)
    $mfaFunnel = @($Data.Sections.AuthenticationAndMFA.Metrics.UserRegistrationRecords, $Data.Sections.AuthenticationAndMFA.Metrics.MfaCapable, $Data.Sections.AuthenticationAndMFA.Metrics.MfaRegistered)
    $caPie = @($Data.Sections.ConditionalAccess.Metrics.EnabledPolicies, $Data.Sections.ConditionalAccess.Metrics.DisabledPolicies, $Data.Sections.ConditionalAccess.Metrics.ReportOnlyPolicies)

    $expiryRows = @($Data.Csv.ExpiringSecretsAndCertificates)
    $expiryByMonth = @{}
    foreach ($row in $expiryRows) {
        try {
            $m = (Get-Date $row.ExpiryDate -Format 'yyyy-MM')
            if (-not $expiryByMonth.ContainsKey($m)) { $expiryByMonth[$m] = 0 }
            $expiryByMonth[$m]++
        }
        catch {}
    }

    $grantCount = [int]($Data.Sections.AppsAndServicePrincipals.Metrics.SensitiveGrantCount)
    $permBars = @($grantCount, [int]$Data.Sections.AppsAndServicePrincipals.Metrics.ExpiringOrExpiredCredentials, [int]$Data.Sections.AppsAndServicePrincipals.Metrics.OrphanedApps)

    $sectionCards = foreach ($name in $Script:SectionOrder) {
        if (-not $Data.Sections.$name) { continue }
        $s = $Data.Sections.$name

        $metricsRows = foreach ($mk in $s.Metrics.Keys) {
            "<tr><td>$([System.Net.WebUtility]::HtmlEncode($mk))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$s.Metrics[$mk]))</td></tr>"
        }

        $findingsHtml = foreach ($f in @($s.Findings)) {
            $sevClass = Get-SeverityClass -Severity $f.Severity
            $steps = if ($f.RemediationSteps.Count -gt 0) {
                ($f.RemediationSteps | ForEach-Object { "<li>$([System.Net.WebUtility]::HtmlEncode($_))</li>" }) -join ''
            }
            else {
                '<li>No remediation guidance available.</li>'
            }

            $portal = if ($f.PortalPath) { "<div><b>Portal Path:</b> $([System.Net.WebUtility]::HtmlEncode($f.PortalPath))</div>" } else { '' }
            $snippet = if ($f.PowerShellSnippet) { "<pre>$([System.Net.WebUtility]::HtmlEncode($f.PowerShellSnippet))</pre>" } else { '' }
            $doc = if ($f.DocUrl) { "<div><a href='$([System.Net.WebUtility]::HtmlEncode($f.DocUrl))' target='_blank' rel='noopener'>Microsoft documentation</a></div>" } else { '' }

            @"
<div class='finding $sevClass'>
  <div class='finding-head'>
    <span class='badge $sevClass'>$([System.Net.WebUtility]::HtmlEncode($f.Severity))</span>
    <span class='finding-title'>$([System.Net.WebUtility]::HtmlEncode($f.Title))</span>
  </div>
  <div class='finding-body'>$([System.Net.WebUtility]::HtmlEncode($f.Description))</div>
  <details>
    <summary>How to fix</summary>
    <div class='fix'>
      <div><b>Risk:</b> $([System.Net.WebUtility]::HtmlEncode($f.Risk))</div>
      <ol>$steps</ol>
      $portal
      $snippet
      $doc
    </div>
  </details>
</div>
"@
        }

        $tablesHtml = foreach ($t in @($s.Tables)) {
            $headers = ($t.Headers | ForEach-Object { "<th>$([System.Net.WebUtility]::HtmlEncode($_))</th>" }) -join ''
            $rows = foreach ($r in @($t.Rows)) {
                $cells = foreach ($h in $t.Headers) {
                    $v = ''
                    try {
                        $v = $r.$h
                    }
                    catch {
                        $v = ''
                    }
                    "<td>$([System.Net.WebUtility]::HtmlEncode([string]$v))</td>"
                }
                "<tr>$($cells -join '')</tr>"
            }

            @"
<div class='table-card'>
  <h4>$([System.Net.WebUtility]::HtmlEncode($t.Title))</h4>
  <table class='sortable'>
    <thead><tr>$headers</tr></thead>
    <tbody>
      $($rows -join "`n")
    </tbody>
  </table>
</div>
"@
        }

        @"
<section id='$name' class='report-section' data-section='$name'>
  <div class='section-header'>
    <h2>$name</h2>
    <span class='badge $((Get-SeverityClass -Severity $s.Status))'>$($s.Status)</span>
  </div>
  <div class='section-meta'>Collected: $($s.CollectedAtUtc) | Duration: $($s.DurationSeconds)s | Endpoints: $([string]::Join(', ', $s.EndpointSources))</div>
  <details open>
    <summary>Metrics</summary>
    <table class='metrics-table'>
      <thead><tr><th>Metric</th><th>Value</th></tr></thead>
      <tbody>
        $($metricsRows -join "`n")
      </tbody>
    </table>
  </details>
  <details open>
    <summary>Findings</summary>
    <div class='findings-wrap'>
      $($findingsHtml -join "`n")
    </div>
  </details>
  <details>
    <summary>Detailed Tables</summary>
    <div class='tables-wrap'>
      $($tablesHtml -join "`n")
    </div>
  </details>
</section>
"@
    }

    $criticalList = if ($criticalTop.Count -eq 0) {
        '<li>No critical findings identified.</li>'
    }
    else {
        ($criticalTop | ForEach-Object { "<li>$([System.Net.WebUtility]::HtmlEncode($_.Section)): $([System.Net.WebUtility]::HtmlEncode($_.Title))</li>" }) -join ''
    }

    $deltaHtml = ''
    if ($Data.Delta -and $Data.Delta.Count -gt 0) {
        $deltaRows = foreach ($k in $Data.Delta.Keys) {
            $d = $Data.Delta[$k]
            $arrow = if ($d.Delta -gt 0) { '&#8593;' } elseif ($d.Delta -lt 0) { '&#8595;' } else { '&#8594;' }
            "<tr><td>$([System.Net.WebUtility]::HtmlEncode($k))</td><td>$($d.Previous)</td><td>$($d.Current)</td><td>$arrow $($d.Delta)</td></tr>"
        }

        $deltaHtml = @"
<div class='card'>
  <h3>Delta / Trend</h3>
  <table class='sortable'>
    <thead><tr><th>Metric</th><th>Previous</th><th>Current</th><th>Delta</th></tr></thead>
    <tbody>
      $($deltaRows -join "`n")
    </tbody>
  </table>
</div>
"@
    }

    $scopesDisplay = [string]::Join(', ', $Scopes)

    $html = @"
<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1.0'>
<title>Entra Identity Security Audit - $([System.Net.WebUtility]::HtmlEncode($TenantName))</title>
<link rel='preconnect' href='https://fonts.googleapis.com'>
<link rel='preconnect' href='https://fonts.gstatic.com' crossorigin>
<link href='https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Share+Tech+Mono&display=swap' rel='stylesheet'>
<script src='https://cdn.jsdelivr.net/npm/chart.js'></script>
<style>
:root {
  --bg-1: #0a0a0f;
  --bg-2: #0d0d1a;
  --neon-cyan: #00f5ff;
  --neon-magenta: #ff00aa;
  --neon-green: #00ff88;
  --neon-yellow: #ffff00;
  --neon-red: #ff0033;
  --muted: #8888aa;
  --panel: rgba(8, 10, 28, 0.9);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  color: #d7eaff;
  background: radial-gradient(circle at 20% 0%, #12122a 0%, var(--bg-1) 45%, var(--bg-2) 100%);
  font-family: 'Share Tech Mono', Consolas, 'Courier New', monospace;
}
body::before {
  content: '';
  position: fixed;
  inset: 0;
  background: repeating-linear-gradient(to bottom, rgba(255,255,255,0.02), rgba(255,255,255,0.02) 1px, transparent 2px, transparent 4px);
  pointer-events: none;
  z-index: 1;
}
.sidebar {
  position: fixed;
  left: 0;
  top: 0;
  bottom: 0;
  width: 255px;
  padding: 18px;
  border-right: 1px solid rgba(0,245,255,0.3);
  background: rgba(10, 10, 20, 0.95);
  z-index: 5;
}
.sidebar h1 {
  font-family: Orbitron, 'Segoe UI', sans-serif;
  font-size: 16px;
  letter-spacing: 1px;
  color: var(--neon-cyan);
  text-shadow: 0 0 9px rgba(0,245,255,0.8);
}
.nav-link {
  display: block;
  margin: 6px 0;
  padding: 8px 10px;
  border: 1px solid transparent;
  color: #b7cbff;
  text-decoration: none;
}
.nav-link.active,
.nav-link:hover {
  border-color: var(--neon-cyan);
  box-shadow: 0 0 10px rgba(0,245,255,0.35);
  color: white;
}
.main {
  margin-left: 255px;
  padding: 20px;
  position: relative;
  z-index: 2;
}
.banner {
  border: 1px solid var(--neon-magenta);
  background: linear-gradient(120deg, rgba(255,0,170,0.18), rgba(0,245,255,0.12));
  box-shadow: 0 0 16px rgba(255,0,170,0.35);
  padding: 20px;
}
.banner h2 {
  margin: 0;
  font-family: Orbitron, 'Segoe UI', sans-serif;
  color: var(--neon-cyan);
  text-shadow: 0 0 8px rgba(0,245,255,0.9);
}
.banner .sub {
  margin-top: 8px;
  color: var(--muted);
}
.score-wrap {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
  margin-top: 15px;
}
.card {
  border: 1px solid rgba(0,245,255,0.35);
  background: var(--panel);
  box-shadow: 0 0 12px rgba(0,245,255,0.2);
  padding: 12px;
}
.card h3 {
  margin-top: 0;
  color: var(--neon-cyan);
  font-family: Orbitron, 'Segoe UI', sans-serif;
}
.badge {
  display: inline-block;
  border: 1px solid currentColor;
  border-radius: 4px;
  padding: 2px 8px;
  font-size: 12px;
  letter-spacing: 0.6px;
}
.sev-critical { color: var(--neon-red); text-shadow: 0 0 8px rgba(255,0,51,0.8); }
.sev-warning { color: var(--neon-yellow); text-shadow: 0 0 8px rgba(255,255,0,0.6); }
.sev-ok { color: var(--neon-green); text-shadow: 0 0 8px rgba(0,255,136,0.7); }
.sev-info { color: var(--neon-cyan); }
.sev-insufficient,
.sev-requires-p2 { color: var(--neon-magenta); font-style: italic; }
.sev-critical.badge { animation: pulse 1.2s infinite; }
@keyframes pulse {
  0% { box-shadow: 0 0 0 rgba(255,0,51,0.2); }
  50% { box-shadow: 0 0 14px rgba(255,0,51,0.9); }
  100% { box-shadow: 0 0 0 rgba(255,0,51,0.2); }
}
.charts-grid {
  margin-top: 16px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}
.chart-card {
  border: 1px solid rgba(255,0,170,0.4);
  background: var(--panel);
  box-shadow: 0 0 12px rgba(255,0,170,0.22);
  padding: 12px;
  min-height: 240px;
}
.chart-card h4 { margin: 0 0 8px 0; color: var(--neon-magenta); }
.report-section {
  margin-top: 16px;
  border: 1px solid rgba(0,245,255,0.28);
  background: rgba(8, 12, 32, 0.85);
  box-shadow: 0 0 13px rgba(0,245,255,0.2);
  padding: 14px;
}
.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.section-header h2 {
  margin: 0;
  color: var(--neon-cyan);
  font-family: Orbitron, 'Segoe UI', sans-serif;
}
.section-meta {
  color: var(--muted);
  font-size: 12px;
  margin: 8px 0;
}
details {
  margin-top: 10px;
  border: 1px dashed rgba(0,245,255,0.25);
  padding: 8px;
}
summary {
  cursor: pointer;
  color: var(--neon-cyan);
}
table {
  width: 100%;
  border-collapse: collapse;
  background: rgba(7, 9, 26, 0.95);
}
th, td {
  border: 1px solid rgba(0,245,255,0.3);
  padding: 8px;
  text-align: left;
}
th {
  background: rgba(0,245,255,0.12);
  cursor: pointer;
}
tbody tr:nth-child(odd) { background: rgba(255,255,255,0.02); }
tbody tr:hover { background: rgba(0,245,255,0.09); }
.finding {
  margin: 8px 0;
  border: 1px solid rgba(255,255,255,0.14);
  padding: 8px;
}
.finding-head { display: flex; gap: 8px; align-items: center; }
.finding-title { font-weight: 700; }
.finding-body { margin-top: 6px; color: #d4dfff; }
.fix pre {
  background: #04060f;
  border: 1px solid rgba(0,245,255,0.3);
  padding: 8px;
  white-space: pre-wrap;
}
.footer {
  margin-top: 18px;
  padding: 14px;
  border: 1px solid rgba(0,245,255,0.28);
  color: var(--muted);
}
@media (max-width: 980px) {
  .sidebar { position: static; width: auto; border-right: none; border-bottom: 1px solid rgba(0,245,255,0.3); }
  .main { margin-left: 0; }
}
</style>
</head>
<body>
<aside class='sidebar'>
  <h1>ENTRA NEON AUDIT</h1>
  <a class='nav-link' href='#executive'>Executive</a>
  <a class='nav-link' href='#charts'>Charts</a>
  <a class='nav-link' href='#IdentityOverview'>Identity Overview</a>
  <a class='nav-link' href='#AppsAndServicePrincipals'>Apps & SPs</a>
  <a class='nav-link' href='#Groups'>Groups</a>
  <a class='nav-link' href='#PIM'>PIM</a>
  <a class='nav-link' href='#AdministrativeUnits'>Administrative Units</a>
  <a class='nav-link' href='#ConditionalAccess'>Conditional Access</a>
  <a class='nav-link' href='#RiskyIdentities'>Risky Identities</a>
  <a class='nav-link' href='#AuthenticationAndMFA'>Authentication & MFA</a>
  <a class='nav-link' href='#Devices'>Devices</a>
  <a class='nav-link' href='#Licenses'>Licenses</a>
  <a class='nav-link' href='#ExternalCollaboration'>External Collaboration</a>
  <a class='nav-link' href='#SecurityPostureSignals'>Security Signals</a>
</aside>
<main class='main'>
  <section id='executive' class='banner'>
    <h2>$([System.Net.WebUtility]::HtmlEncode($TenantName)) | Entra Identity Security Audit</h2>
    <div class='sub'>Generated: $(Get-Date -Format u) | Scope: $([System.Net.WebUtility]::HtmlEncode($Script:Meta.ScopeStatement))</div>
    <div class='sub'>Summary Scope: $summaryUsers users, $summaryApps apps, $summaryPolicies CA policies audited</div>
    <div class='score-wrap'>
      <div class='card'>
        <h3>Posture Score</h3>
        <div style='font-size:36px;font-family:Orbitron,sans-serif;'>$($Score.Score)</div>
        <div><span class='badge $((Get-SeverityClass -Severity $Score.Rag))'>$($Score.Rag)</span></div>
        <div>Critical: $($Score.CriticalCount) | Warning: $($Score.WarningCount)</div>
      </div>
      <div class='card'>
        <h3>Top 5 Critical Findings</h3>
        <ul>$criticalList</ul>
      </div>
      <div class='card'>
        <h3>CISO Risk Narrative</h3>
        <p>$([System.Net.WebUtility]::HtmlEncode($criticalNarrative))</p>
      </div>
    </div>
    $deltaHtml
  </section>

  <section id='charts' class='charts-grid'>
    <div class='chart-card'><h4>Users vs Guests</h4><canvas id='chartUsersGuests'></canvas></div>
    <div class='chart-card'><h4>PIM Eligible vs Active</h4><canvas id='chartPim'></canvas></div>
    <div class='chart-card'><h4>Risk Level Distribution</h4><canvas id='chartRisk'></canvas></div>
    <div class='chart-card'><h4>MFA Registration Funnel</h4><canvas id='chartMfa'></canvas></div>
    <div class='chart-card'><h4>CA Policy States</h4><canvas id='chartCa'></canvas></div>
    <div class='chart-card'><h4>Secret/Cert Expiry Timeline</h4><canvas id='chartExpiry'></canvas></div>
    <div class='chart-card'><h4>App Permission Signals</h4><canvas id='chartPerm'></canvas></div>
    <div class='chart-card'><h4>Posture Gauge (Radial)</h4><canvas id='chartScore'></canvas></div>
  </section>

  $($sectionCards -join "`n")

  <footer class='footer'>
    <div>Version: $($Script:Meta.Version) | Author: $($Script:Meta.Author) | Repository: $($Script:Meta.Repository)</div>
    <div>Scopes used: $([System.Net.WebUtility]::HtmlEncode($scopesDisplay))</div>
    <div>Total collection duration: $DurationSeconds seconds</div>
  </footer>
</main>

<script>
const neon = {
  cyan: '#00f5ff',
  magenta: '#ff00aa',
  green: '#00ff88',
  yellow: '#ffff00',
  red: '#ff0033',
  muted: '#8888aa'
};

function donut(id, labels, values, colors) {
  new Chart(document.getElementById(id), {
    type: 'doughnut',
    data: { labels: labels, datasets: [{ data: values, backgroundColor: colors, borderColor: '#0d0d1a' }] },
    options: { plugins: { legend: { labels: { color: '#d7eaff' } } } }
  });
}

function bar(id, labels, values, color) {
  new Chart(document.getElementById(id), {
    type: 'bar',
    data: { labels: labels, datasets: [{ data: values, backgroundColor: color }] },
    options: { scales: { x: { ticks: { color: '#d7eaff' } }, y: { ticks: { color: '#d7eaff' } } }, plugins: { legend: { display: false } } }
  });
}

donut('chartUsersGuests', ['Members','Guests'], $($usersVsGuests | ConvertTo-Json -Compress), [neon.cyan, neon.magenta]);
bar('chartPim', ['Eligible','Active'], $($pimBars | ConvertTo-Json -Compress), neon.cyan);
donut('chartRisk', ['High','Medium','Low'], $($riskDonut | ConvertTo-Json -Compress), [neon.red, neon.yellow, neon.cyan]);
bar('chartMfa', ['Records','Capable','Registered'], $($mfaFunnel | ConvertTo-Json -Compress), neon.green);
donut('chartCa', ['Enabled','Disabled','Report-Only'], $($caPie | ConvertTo-Json -Compress), [neon.green, neon.muted, neon.yellow]);
bar('chartPerm', ['Sensitive Grants','Expiring Credentials','Orphaned Apps'], $($permBars | ConvertTo-Json -Compress), neon.magenta);

new Chart(document.getElementById('chartScore'), {
  type: 'doughnut',
  data: {
    labels: ['Score','Remaining'],
    datasets: [{ data: [$($Score.Score), $([Math]::Max(0, 100 - $Score.Score))], backgroundColor: [neon.green, '#22263f'] }]
  },
  options: { cutout: '75%', plugins: { legend: { labels: { color: '#d7eaff' } } } }
});

const expiryMap = $($expiryByMonth | ConvertTo-Json -Compress);
const expiryLabels = Object.keys(expiryMap).sort();
const expiryValues = expiryLabels.map(k => expiryMap[k]);
bar('chartExpiry', expiryLabels, expiryValues, neon.yellow);

const links = Array.from(document.querySelectorAll('.nav-link'));
const sections = Array.from(document.querySelectorAll('section.report-section, section#executive, section#charts'));
window.addEventListener('scroll', () => {
  const y = window.scrollY + 120;
  let current = '';
  sections.forEach(s => {
    if (s.offsetTop <= y) current = s.id;
  });
  links.forEach(l => l.classList.toggle('active', l.getAttribute('href') === '#' + current));
});

document.querySelectorAll('table.sortable th').forEach((th, idx) => {
  th.addEventListener('click', () => {
    const table = th.closest('table');
    const tbody = table.querySelector('tbody');
    const rows = Array.from(tbody.querySelectorAll('tr'));
    const asc = th.dataset.asc !== 'true';
    rows.sort((a, b) => {
      const va = a.children[idx]?.innerText ?? '';
      const vb = b.children[idx]?.innerText ?? '';
      const na = Number(va);
      const nb = Number(vb);
      if (!Number.isNaN(na) && !Number.isNaN(nb)) {
        return asc ? na - nb : nb - na;
      }
      return asc ? va.localeCompare(vb) : vb.localeCompare(va);
    });
    tbody.innerHTML = '';
    rows.forEach(r => tbody.appendChild(r));
    th.dataset.asc = asc ? 'true' : 'false';
  });
});
</script>
</body>
</html>
"@

    return $html
}

function Ensure-Prerequisites {
    Write-Stage -Level 'SECTION' -Message 'Validating runtime prerequisites'

    if ($PSVersionTable.PSVersion -lt [version]'7.2.0') {
        throw 'PowerShell 7.2+ is required.'
    }

    $graphAuth = Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication' | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $graphAuth) {
        throw 'Microsoft.Graph.Authentication not found. Install Microsoft.Graph module 2.x before running.'
    }

    if ($graphAuth.Version.Major -lt $Script:Meta.RequiredGraphMajor) {
        throw "Microsoft.Graph 2.x+ required. Found $($graphAuth.Version)."
    }

    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

    $requiredScopes = @(
        'AuditLog.Read.All',
        'Directory.Read.All',
        'Policy.Read.All',
        'RoleManagement.Read.Directory',
        'Application.Read.All',
        'AppRoleAssignment.Read.All',
        'Group.Read.All',
        'User.Read.All',
        'Reports.Read.All',
        'Organization.Read.All',
        'Device.Read.All',
        'IdentityRiskEvent.Read.All',
        'IdentityRiskyUser.Read.All',
        'IdentityRiskyServicePrincipal.Read.All',
        'EntitlementManagement.Read.All'
    )

    $resolvedAuthMode = Resolve-AuthMode
    Write-Stage -Level 'INFO' -Message "Authentication mode: $resolvedAuthMode"

    if ($resolvedAuthMode -eq 'AppOnly') {
        if (-not $TenantId) {
            throw 'AppOnly mode requires -TenantId.'
        }

        $appCreds = Resolve-AppOnlyCredentials
        $clientSecretCredential = New-Object System.Management.Automation.PSCredential($appCreds.ClientId, $appCreds.Secret)
        Write-Stage -Level 'INFO' -Message ("Using app-only client secret flow for client id: $($appCreds.ClientId)")

        Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $clientSecretCredential -NoWelcome | Out-Null
    }
    else {
        $hasValidSession = Test-ExistingInteractiveContext -ExpectedTenantId $TenantId -RequiredScopes $requiredScopes
        if ($hasValidSession) {
            Write-Stage -Level 'OK' -Message 'Using existing Microsoft Graph interactive session.'
        }
        else {
            Write-Stage -Level 'INFO' -Message 'No valid interactive Graph session found. Opening browser sign-in.'
            Open-LoginPageHint -ExpectedTenantId $TenantId
            try {
                if ($TenantId) {
                    Connect-MgGraph -TenantId $TenantId -Scopes $requiredScopes -ContextScope Process -NoWelcome | Out-Null
                }
                else {
                    Connect-MgGraph -Scopes $requiredScopes -ContextScope Process -NoWelcome | Out-Null
                }
            }
            catch {
                Write-Stage -Level 'WARN' -Message 'Interactive browser sign-in failed in this terminal context.'
                Try-AppOnlyFallbackAuth -ExpectedTenantId $TenantId
                $resolvedAuthMode = 'AppOnly'
            }
        }
    }

    $ctx = Get-MgContext
    $granted = @($ctx.Scopes)
    $missing = @()
    if ($resolvedAuthMode -eq 'Interactive') {
        $missing = @($requiredScopes | Where-Object { $_ -notin $granted })
    }

    $org = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains'
    $tenantName = if ($org.Count -gt 0) { [string]$org[0].displayName } else { 'UnknownTenant' }

    $skus = @()
    try { $skus = Invoke-GraphGetAll -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus' } catch {}
    $tier = Get-TenantLicenseTier -Skus $skus

    $Script:AuditData.Tenant = [ordered]@{
        TenantId = if ($TenantId) { $TenantId } else { $ctx.TenantId }
        TenantName = $tenantName
        LicenseTier = $tier
    }

    $Script:AuditData.Prerequisites = [ordered]@{
        AuthenticationMode = $resolvedAuthMode
        PowerShell = [string]$PSVersionTable.PSVersion
        GraphAuthModuleVersion = [string]$graphAuth.Version
        MissingScopes = $missing
        GrantedScopeCount = $granted.Count
        LicenseTier = $tier
    }

    if ($resolvedAuthMode -eq 'Interactive' -and $missing.Count -gt 0) {
        Write-Stage -Level 'WARN' -Message ("Missing granted scopes: " + ($missing -join ', '))
    }

    if ($resolvedAuthMode -eq 'AppOnly') {
        Write-Stage -Level 'WARN' -Message 'App-only mode selected. Delegated scope validation is not applicable; verify app permissions are admin-consented.'
    }

    if ($tier -eq 'Free') {
        Write-Stage -Level 'WARN' -Message 'Tenant appears to be Free tier. PIM/Identity Protection data may be limited.'
    }

    return [ordered]@{
        TenantName = $tenantName
        GrantedScopes = $granted
        MissingScopes = $missing
    }
}

try {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    $safeTenant = if ($TenantId) { $TenantId } else { 'CurrentTenant' }
    $Script:CheckpointPath = Join-Path $OutputPath ("EntraAudit_{0}_checkpoint.json" -f $safeTenant)
    Load-Checkpoint

    $globalStart = Get-Date

    $setup = Ensure-Prerequisites

    Add-SectionResult -Name 'IdentityOverview' -Action { Invoke-IdentityOverviewSection } -Endpoints @('/beta/users','/v1.0/servicePrincipals')
    Add-SectionResult -Name 'AppsAndServicePrincipals' -Action { Invoke-AppsAndServicePrincipalsSection } -Endpoints @('/v1.0/applications','/v1.0/servicePrincipals','/v1.0/oauth2PermissionGrants')
    Add-SectionResult -Name 'Groups' -Action { Invoke-GroupsSection } -Endpoints @('/v1.0/groups')
    Add-SectionResult -Name 'PIM' -Action { Invoke-PimSection } -Endpoints @('/v1.0/roleManagement/directory/*')
    Add-SectionResult -Name 'AdministrativeUnits' -Action { Invoke-AdministrativeUnitsSection } -Endpoints @('/v1.0/directory/administrativeUnits')
    Add-SectionResult -Name 'ConditionalAccess' -Action { Invoke-ConditionalAccessSection } -Endpoints @('/v1.0/identity/conditionalAccess/*')
    Add-SectionResult -Name 'RiskyIdentities' -Action { Invoke-RiskyIdentitiesSection } -Endpoints @('/v1.0|beta/identityProtection/*')
    Add-SectionResult -Name 'AuthenticationAndMFA' -Action { Invoke-AuthenticationAndMfaSection } -Endpoints @('/beta/reports/authenticationMethods/userRegistrationDetails')
    Add-SectionResult -Name 'Devices' -Action { Invoke-DevicesSection } -Endpoints @('/v1.0/devices')
    Add-SectionResult -Name 'Licenses' -Action { Invoke-LicensesSection } -Endpoints @('/v1.0/subscribedSkus','/v1.0/users')
    Add-SectionResult -Name 'ExternalCollaboration' -Action { Invoke-ExternalCollaborationSection } -Endpoints @('/v1.0/domains','/v1.0/policies/authorizationPolicy','/v1.0/policies/crossTenantAccessPolicy/partners')
    Add-SectionResult -Name 'SecurityPostureSignals' -Action { Invoke-SecurityPostureSignalsSection } -Endpoints @('/v1.0/policies/*','/v1.0/auditLogs/directoryAudits')

    $score = Get-PostureScore -Findings $Script:AuditData.Findings
    $Script:AuditData.Metrics = [ordered]@{
        PostureScore = $score.Score
        CriticalFindings = $score.CriticalCount
        WarningFindings = $score.WarningCount
        RagStatus = $score.Rag
        SectionCount = $Script:AuditData.Sections.Count
    }

    $keyMetrics = [ordered]@{
        TotalUsers = [int]$Script:AuditData.Sections.IdentityOverview.Metrics.TotalUsers
        GuestUsers = [int]$Script:AuditData.Sections.IdentityOverview.Metrics.GuestUsers
        TotalApps = [int]$Script:AuditData.Sections.AppsAndServicePrincipals.Metrics.TotalApps
        OrphanedApps = [int]$Script:AuditData.Sections.AppsAndServicePrincipals.Metrics.OrphanedApps
        EnabledCAPolicies = [int]$Script:AuditData.Sections.ConditionalAccess.Metrics.EnabledPolicies
        RiskyUsers = [int]$Script:AuditData.Sections.RiskyIdentities.Metrics.RiskyUsers
        NotMfaRegistered = [int]$Script:AuditData.Sections.AuthenticationAndMFA.Metrics.NotMfaRegistered
        PostureScore = [int]$score.Score
    }

    if ($DeltaReport) {
        $previous = Get-ChildItem -Path $OutputPath -Filter 'EntraAudit_*_Snapshot.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($previous) {
            try {
                $prevObj = Get-Content -Path $previous.FullName -Raw | ConvertFrom-Json -Depth 20
                if ($prevObj -and $prevObj.KeyMetrics) {
                    $Script:AuditData.Delta = Compute-Delta -CurrentMetrics $keyMetrics -PreviousMetrics $prevObj.KeyMetrics
                }
            }
            catch {
                Write-Stage -Level 'WARN' -Message 'Delta mode enabled but previous snapshot could not be parsed.'
            }
        }
    }

    if ($ExportCsv) {
        Export-RequestedCsv -Folder $OutputPath
    }

    $globalEnd = Get-Date
    $duration = [Math]::Round(($globalEnd - $globalStart).TotalSeconds, 2)
    $Script:AuditData.Runtime = [ordered]@{
        StartedUtc = $Script:Meta.StartedUtc
        CompletedUtc = $globalEnd.ToUniversalTime().ToString('o')
        DurationSeconds = $duration
    }

    $tenantName = [string]$Script:AuditData.Tenant.TenantName
    if ([string]::IsNullOrWhiteSpace($tenantName)) {
        $tenantName = 'UnknownTenant'
    }

    $safeName = ($tenantName -replace '[^a-zA-Z0-9_-]', '_')
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')

    $htmlPath = Join-Path $OutputPath ("EntraAudit_{0}_{1}.html" -f $safeName, $stamp)
    $snapshotPath = Join-Path $OutputPath ("EntraAudit_{0}_{1}_Snapshot.json" -f $safeName, $stamp)

    $reportHtml = New-ReportHtml -Data $Script:AuditData -Score $score -TenantName $tenantName -Scopes $setup.GrantedScopes -DurationSeconds $duration
    $reportHtml | Out-File -FilePath $htmlPath -Encoding utf8

    $snapshot = [ordered]@{
        Meta = $Script:Meta
        Tenant = $Script:AuditData.Tenant
        KeyMetrics = $keyMetrics
        Findings = $Script:AuditData.Findings
        Sections = $Script:AuditData.Sections
        Runtime = $Script:AuditData.Runtime
    }
    $snapshot | ConvertTo-Json -Depth 18 | Out-File -FilePath $snapshotPath -Encoding utf8

    if (Test-Path $Script:CheckpointPath) {
        Remove-Item -Path $Script:CheckpointPath -Force -ErrorAction SilentlyContinue
    }

    Write-Stage -Level 'OK' -Message "Audit completed. HTML report: $htmlPath"
    Write-Stage -Level 'OK' -Message "Snapshot saved: $snapshotPath"
}
catch {
    Write-Stage -Level 'ERROR' -Message $_.Exception.Message
    throw
}
finally {
    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
}
