[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module PSScriptAnalyzer -MinimumVersion 1.24.0
Import-Module -FullyQualifiedName @{ ModuleName = 'Pester'; ModuleVersion = '5.7.1' }

$findings = foreach ($directory in 'src', 'build', 'tests') {
    Invoke-ScriptAnalyzer -Path (Join-Path $root $directory) -Recurse -Settings (Join-Path $root 'PSScriptAnalyzerSettings.psd1')
}
if ($findings) {
    $findings | Format-Table RuleName, Severity, ScriptName, Line, Message -AutoSize -Wrap | Out-Host
    throw "PSScriptAnalyzer reported $(@($findings).Count) findings."
}
Write-Output 'PSScriptAnalyzer reported zero findings.'

& (Join-Path $PSScriptRoot 'Test-CommandUsage.ps1') -Path (Join-Path $root 'src/EntraAudit')

$config = New-PesterConfiguration
$config.Run.Path = Join-Path $root 'tests'
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
$config.TestRegistry.Enabled = $false
$result = Invoke-Pester -Configuration $config
if ($result.Result -ne 'Passed' -or $result.PassedCount -eq 0) {
    throw 'Pester did not complete successfully.'
}
