BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/EntraAudit/EntraAudit.psd1') -ErrorAction Stop
    . (Join-Path $PSScriptRoot 'GraphFixtures.ps1')
}

Describe 'Tenant checks with mocked Graph' {
    BeforeEach {
        Initialize-EAGraphMock
    }

    It '<Check> returns its expected results without scoring healthy or empty data' -TestCases @(
        @{ Check = 'TenantOverview' }
        @{ Check = 'StaleAccounts' }
        @{ Check = 'Guests' }
        @{ Check = 'AppCredentialExpiry' }
        @{ Check = 'PrivilegedAppPermissions' }
        @{ Check = 'UnusedPimRoles' }
        @{ Check = 'LegacyAuthSignIns' }
        @{ Check = 'WeakMfaMethods' }
        @{ Check = 'Groups' }
        @{ Check = 'AdministrativeUnits' }
        @{ Check = 'ConditionalAccess' }
        @{ Check = 'RiskyUsers' }
        @{ Check = 'RiskyServicePrincipals' }
        @{ Check = 'Devices' }
        @{ Check = 'LicenseSummary' }
        @{ Check = 'ExternalCollaboration' }
        @{ Check = 'AdminRoleAssignments' }
    ) {
        param($Check)
        $result = & "Get-EA$Check"
        $result.Status | Should -Be 'Completed' -Because $result.Reason
        @($result.Rows | Where-Object Severity).Count | Should -Be 0
    }

    It 'reports <Check> observations and findings from populated Graph responses' -TestCases @(
        @{ Check = 'TenantOverview'; Codes = 'Metric'; FindingCount = 0 }
        @{ Check = 'StaleAccounts'; Codes = 'StaleAccount'; FindingCount = 1 }
        @{ Check = 'Guests'; Codes = 'UnredeemedGuest', 'StaleGuest'; FindingCount = 2 }
        @{ Check = 'AppCredentialExpiry'; Codes = 'ApplicationPasswordCredentials', 'ServicePrincipalKeyCredentials'; FindingCount = 2 }  # pragma: allowlist secret
        @{ Check = 'PrivilegedAppPermissions'; Codes = 'PrivilegedAppPermission'; FindingCount = 1 }
        @{ Check = 'UnusedPimRoles'; Codes = 'UnusedPimEligibility'; FindingCount = 1 }
        @{ Check = 'LegacyAuthSignIns'; Codes = 'LegacyAuthSignIn'; FindingCount = 2 }
        @{ Check = 'WeakMfaMethods'; Codes = 'WeakMfaRegistered', 'NoMfaRegistration'; FindingCount = 2 }
        @{ Check = 'Groups'; Codes = 'OwnerlessGroup', 'RoleAssignableGroup', 'DynamicGroup'; FindingCount = 1 }
        @{ Check = 'AdministrativeUnits'; Codes = 'RestrictedManagement'; FindingCount = 0 }
        @{ Check = 'ConditionalAccess'; Codes = 'ManyUserExclusions', 'NoBroadLegacyBlock'; FindingCount = 2 }
        @{ Check = 'RiskyUsers'; Codes = 'RiskyUser'; FindingCount = 1 }
        @{ Check = 'RiskyServicePrincipals'; Codes = 'RiskyServicePrincipal'; FindingCount = 1 }
        @{ Check = 'Devices'; Codes = 'StaleDevice', 'NonCompliantDevice'; FindingCount = 2 }
        @{ Check = 'LicenseSummary'; Codes = 'LicenseOverallocated'; FindingCount = 1 }
        @{ Check = 'ExternalCollaboration'; Codes = 'AnyoneCanInvite', 'GuestMemberAccess', 'CrossTenantAccessDefault'; FindingCount = 2 }
        @{ Check = 'AdminRoleAssignments'; Codes = 'PermanentActiveRole', 'TimeLimitedActiveRole', 'EligibleRole'; FindingCount = 0 }
    ) {
        param($Check, $Codes, $FindingCount)

        Initialize-EAExampleGraphMock
        $command = Get-Command "Get-EA$Check"
        $arguments = @{}
        if ($command.Parameters.ContainsKey('AsOf')) {
            $arguments.AsOf = [datetimeoffset]'2026-12-06T12:00:00Z'
        }
        $result = & $command @arguments
        $result.Status | Should -Be 'Completed' -Because $result.Reason
        foreach ($code in $Codes) {
            $result.Rows.Code | Should -Contain $code
        }
        @($result.Rows | Where-Object Severity).Count | Should -Be $FindingCount
    }

    It 'counts active Global Administrator principals and excludes expired schedules' {
        Initialize-EAExampleGraphMock
        $result = Get-EAAdminRoleAssignments -GlobalAdminThreshold 1 -AsOf '2026-12-06T12:00:00Z'
        ($result.Rows | Where-Object Code -EQ ManyGlobalAdmins).Value | Should -Be '2'
        $result.Rows.ObjectId | Should -Not -Contain 'expired'
        $result.Rows.ObjectId | Should -Not -Contain 'future'
    }

    It 'counts actual directory objects in the overview' {
        Initialize-EAExampleGraphMock
        $result = Get-EATenantOverview
        ($result.Rows | Where-Object Name -EQ 'Users').Value | Should -Be '2'
        ($result.Rows | Where-Object Name -EQ 'Guests').Value | Should -Be '1'
        ($result.Rows | Where-Object Name -EQ 'Groups').Value | Should -Be '2'
        ($result.Rows | Where-Object Name -EQ 'Service principals').Value | Should -Be '1'
    }

    It 'requires an enforced, broadly scoped legacy block' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName EntraAudit {
            [pscustomobject]@{
                Id = 'scoped'; State = 'enabled'; GrantControls = @{ BuiltInControls = @('block') }
                Conditions = @{
                    ClientAppTypes = 'exchangeActiveSync', 'other'
                    Users = @{ IncludeUsers = @('All'); ExcludeGroups = @('excluded') }
                    Applications = @{ IncludeApplications = @('All') }
                }
            }
        }
        (Get-EAConditionalAccess).Rows.Code | Should -Contain 'NoBroadLegacyBlock'
    }

    It 'recognizes broad coverage across separate legacy client policies' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName EntraAudit {
            foreach ($client in 'exchangeActiveSync', 'other') {
                [pscustomobject]@{
                    Id = $client; State = 'enabled'; GrantControls = @{ BuiltInControls = @('block') }
                    Conditions = @{
                        ClientAppTypes = @($client)
                        Users = @{ IncludeUsers = @('All') }
                        Applications = @{ IncludeApplications = @('All') }
                    }
                }
            }
        }
        $result = Get-EAConditionalAccess
        $result.Rows.Code | Should -Not -Contain 'NoBroadLegacyBlock'
        ($result.Rows | Where-Object Name -EQ 'Enabled policies blocking a legacy client category').Value | Should -Be '2'
    }

    It 'skips on Graph 403 and a licensing error while other checks complete' {
        Mock Get-MgRiskyUser -ModuleName EntraAudit {
            throw [System.Net.Http.HttpRequestException]::new('Access denied by Graph.', $null, [Net.HttpStatusCode]::Forbidden)
        }
        Mock Get-MgRiskyServicePrincipal -ModuleName EntraAudit { throw 'A premium license is required.' }
        Mock Get-MgApplication -ModuleName EntraAudit { throw 'Graph request timed out.' }
        $run = Invoke-EntraAudit -Check RiskyUsers,RiskyServicePrincipals,Devices,AppCredentialExpiry -OutputPath (Join-Path $TestDrive 'partial')
        $run.Summary.ChecksCompleted | Should -Be 1
        $run.Summary.Score | Should -Be 100
        $userCheck = $run.Summary.Checks | Where-Object Name -EQ RiskyUsers
        $userCheck.Status | Should -Be 'Skipped'
        $userCheck.Reason | Should -Match 'Access denied'
        ($run.Summary.Checks | Where-Object Name -EQ RiskyServicePrincipals).Status | Should -Be 'Skipped'
        ($run.Summary.Checks | Where-Object Name -EQ AppCredentialExpiry).Status | Should -Be 'Error'
        (Import-Csv (Join-Path $run.OutputPath 'RiskyUsers.csv')).Code | Should -Be 'Skipped'
    }

    It 'discards data collected before a terminating permission error' {
        Initialize-EAExampleGraphMock
        Mock Get-MgGroupOwner -ModuleName EntraAudit -ParameterFilter { $GroupId -eq 'group2' } { throw '403 Forbidden' }
        $result = Get-EAGroups
        $result.Status | Should -Be 'Skipped'
        $result.Rows.Count | Should -Be 0
    }
}
