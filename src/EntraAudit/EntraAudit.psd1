@{
    RootModule = 'EntraAudit.psm1'
    ModuleVersion = '2.0.0'
    GUID = 'f409096a-162f-4bb4-9b1f-c6137e0940d2'
    Author = 'Abdul Hameed Mohammad'
    Copyright = 'Copyright (c) 2026 Abdul Hameed Mohammad'
    Description = 'Read-only Microsoft Entra ID audit checks and local reports.'
    PowerShellVersion = '7.4'
    CompatiblePSEditions = @('Core')
    RequiredModules = @(
        @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Applications'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Groups'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Identity.DirectoryManagement'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Identity.Governance'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Identity.SignIns'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Reports'; ModuleVersion = '2.41.0' }
        @{ ModuleName = 'Microsoft.Graph.Users'; ModuleVersion = '2.41.0' }
    )
    FunctionsToExport = @(
        'Connect-EntraAudit'
        'Invoke-EntraAudit'
        'Get-EATenantOverview'
        'Get-EAStaleAccounts'
        'Get-EAGuests'
        'Get-EAAppCredentialExpiry'
        'Get-EAPrivilegedAppPermissions'
        'Get-EAUnusedPimRoles'
        'Get-EALegacyAuthSignIns'
        'Get-EAWeakMfaMethods'
        'Get-EAGroups'
        'Get-EAAdministrativeUnits'
        'Get-EAConditionalAccess'
        'Get-EARiskyUsers'
        'Get-EARiskyServicePrincipals'
        'Get-EADevices'
        'Get-EALicenseSummary'
        'Get-EAExternalCollaboration'
        'Get-EAAdminRoleAssignments'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{
        PSData = @{
            Tags = @('EntraID', 'MicrosoftGraph', 'Audit', 'ReadOnly')
            ReleaseNotes = 'Rewrites EntraAudit as a read-only module and incorporates the TenantHygiene check scope.'
        }
    }
}

