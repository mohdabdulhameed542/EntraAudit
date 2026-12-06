[CmdletBinding()]
param(
    [string]$Path = (Join-Path $PSScriptRoot '../src/EntraAudit')
)

$ErrorActionPreference = 'Stop'
$resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
$files = @(Get-ChildItem -LiteralPath $resolved -Recurse -File |
    Where-Object Extension -In '.ps1', '.psm1', '.psd1')
if (!$files.Count) {
    throw "No PowerShell source found at '$Path'."
}

$problems = [System.Collections.Generic.List[string]]::new()
$manifest = Join-Path $resolved 'EntraAudit.psd1'
if (Test-Path -LiteralPath $manifest) {
    Import-Module -Name $manifest -ErrorAction Stop
}

$functions = [System.Collections.Generic.List[string]]::new()
$commandCache = @{}
foreach ($file in $files) {
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    foreach ($parseError in $parseErrors) {
        $problems.Add("$($file.Name):$($parseError.Extent.StartLineNumber) $($parseError.Message)")
    }
    if ($file.Directory.Name -eq 'Public') {
        foreach ($function in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $functions.Add($function.Name)
        }
    }
    $calls = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($call in $calls) {
        $name = ($call.GetCommandName() -split '\\')[-1]
        $at = "$($file.Name):$($call.Extent.StartLineNumber)"
        if ($name -in 'Invoke-RestMethod', 'Invoke-WebRequest', 'irm', 'iwr') {
            $problems.Add("$at uses $name outside the Graph SDK.")
            continue
        }
        if ($name -notmatch '^[a-z]+-Mg' -and $name -ne 'Invoke-GraphRequest') {
            continue
        }
        if ($name -in 'Invoke-MgGraphRequest', 'Invoke-GraphRequest') {
            $parameters = @($call.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] })
            $method = @($parameters | Where-Object ParameterName -EQ Method)
            $value = $null
            if ($method.Count -eq 1) {
                $value = $method[0].Argument
                if (!$value) {
                    $value = $call.CommandElements[$call.CommandElements.IndexOf($method[0]) + 1]
                }
            }
            if ($value -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $value.Value -ne 'GET') {
                $problems.Add("$at must call $name with a literal GET method.")
                continue
            }
        } elseif ($name -notlike 'Get-Mg*' -and !($name -eq 'Connect-MgGraph' -and $file.Name -eq 'Connect-EntraAudit.ps1')) {
            $problems.Add("$at uses a disallowed Graph command $name.")
            continue
        }

        if (!$commandCache.ContainsKey($name)) {
            $commandCache[$name] = Get-Command -Name $name -ErrorAction SilentlyContinue
        }
        $command = $commandCache[$name]
        if (!$command -or $command.ModuleName -notlike 'Microsoft.Graph*') {
            $problems.Add("$at uses $name, which could not be resolved in the installed Microsoft Graph modules.")
            continue
        }
        $named = @($call.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName)
        foreach ($parameter in $named) {
            if (!$command.Parameters.ContainsKey($parameter)) {
                $problems.Add("$at uses unknown parameter -$parameter on $name.")
            }
        }
        $compatibleSets = @($command.ParameterSets | Where-Object {
                $setNames = $_.Parameters.Name
                @($named | Where-Object { $_ -notin $setNames }).Count -eq 0
            })
        if (!$compatibleSets.Count) {
            $problems.Add("$at combines parameters that share no parameter set on $name.")
        }
    }
}

if (Test-Path -LiteralPath $manifest) {
    $data = Import-PowerShellDataFile -LiteralPath $manifest
    foreach ($difference in Compare-Object -ReferenceObject $data.FunctionsToExport -DifferenceObject @($functions)) {
        $problems.Add("Public functions and manifest exports disagree on '$($difference.InputObject)'.")
    }
}

if ($problems.Count) {
    throw ($problems -join [Environment]::NewLine)
}

Write-Output 'Graph command usage and read-only scan passed.'
