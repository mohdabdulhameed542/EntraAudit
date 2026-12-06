BeforeAll {
    $script:usagePath = Join-Path $PSScriptRoot '../build/Test-CommandUsage.ps1'
}

Describe 'Graph command usage' {
    It 'verifies exported functions, read-only commands and SDK parameter sets throughout src' {
        { & $script:usagePath -Path (Join-Path $PSScriptRoot '../src/EntraAudit') } | Should -Not -Throw
    }

    It 'rejects <Command>' -TestCases @(
        @{ Command = 'Microsoft.Graph.Users\Update-MgUser -UserId test'; Problem = 'disallowed Graph command' }
        @{ Command = 'New-MgUser'; Problem = 'disallowed Graph command' }
        @{ Command = 'Set-MgUser'; Problem = 'disallowed Graph command' }
        @{ Command = 'Remove-MgUser -UserId test'; Problem = 'disallowed Graph command' }
        @{ Command = 'Invoke-MgGraphRequest -Method POST -Uri /v1.0/users'; Problem = 'literal GET method' }
        @{ Command = 'Invoke-MgGraphRequest -Method $method -Uri /v1.0/users'; Problem = 'literal GET method' }
        @{ Command = 'Invoke-GraphRequest -Uri /v1.0/users'; Problem = 'literal GET method' }
        @{ Command = 'Get-MgUser -NotAGraphParameter x'; Problem = 'unknown parameter' }
        @{ Command = 'Get-MgUser -UserId x -All'; Problem = 'no parameter set' }
    ) {
        param($Command, $Problem)
        $fixture = Join-Path $TestDrive 'fixture'
        $null = New-Item -ItemType Directory -Path $fixture -Force
        Set-Content -LiteralPath (Join-Path $fixture 'Bad.ps1') -Value $Command
        { & $script:usagePath -Path $fixture } | Should -Throw "*$Problem*"
    }
}
