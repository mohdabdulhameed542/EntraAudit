function Connect-EntraAudit {
    <#
    .SYNOPSIS
    Connects Microsoft Graph for a read-only Entra ID audit.
    .DESCRIPTION
    Uses delegated read scopes or an app registration with a certificate in the local certificate store.
    .PARAMETER Check
    Requests delegated scopes for these checks. The default requests scopes for all checks.
    .EXAMPLE
    Connect-EntraAudit -TenantId 'contoso.onmicrosoft.com' -Check Groups,Devices
    #>
    [CmdletBinding(DefaultParameterSetName = 'Delegated')]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$TenantId,

        [Parameter(ParameterSetName = 'Delegated')]
        [ValidateNotNullOrEmpty()]
        [string[]]$Check = @($script:CheckScopes.Keys),

        [Parameter(Mandatory, ParameterSetName = 'Certificate')]
        [guid]$ClientId,

        [Parameter(Mandatory, ParameterSetName = 'Certificate')]
        [ValidatePattern('^[a-fA-F0-9]{40}$')]
        [string]$CertificateThumbprint
    )

    $graphModules = @(Get-Module -Name 'Microsoft.Graph.*')
    $graphVersions = @($graphModules | ForEach-Object { $_.Version.ToString() } | Sort-Object -Unique)
    if ($graphVersions.Count -gt 1) {
        $loadedModules = ($graphModules | Sort-Object -Property Name, Version | ForEach-Object { '{0} {1}' -f $_.Name, $_.Version }) -join ', '
        throw "Multiple Microsoft.Graph module versions are loaded: $loadedModules. Start a new PowerShell session and import a single Microsoft.Graph release (2.41.0 is the tested version) before running Connect-EntraAudit."
    }

    if ($PSCmdlet.ParameterSetName -eq 'Certificate') {
        Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -ContextScope Process -NoWelcome -ErrorAction Stop
    } else {
        $scopes = Resolve-EACheck -Check $Check | ForEach-Object { $script:CheckScopes[$_] }
        $scopes = @($scopes | Sort-Object -Unique)
        Connect-MgGraph -TenantId $TenantId -Scopes $scopes -ContextScope Process -NoWelcome -ErrorAction Stop
    }

    Get-MgContext -ErrorAction Stop
}

