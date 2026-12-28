$ErrorActionPreference = 'Stop'
$scenario = Get-Content -Raw -LiteralPath $env:INFRA_TEST_SCENARIO | ConvertFrom-Json -AsHashtable
$entry = @{ arguments = @($args) }
foreach ($flag in @('--parameters', '--settings')) {
    $position = [array]::IndexOf($args, $flag)
    if ($position -ge 0) {
        $path = $args[$position + 1].Substring(1)
        $entry.body = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable
    }
}
$entry | ConvertTo-Json -Depth 20 -Compress | Add-Content -LiteralPath $env:INFRA_TEST_TRACE
switch -Wildcard ($args -join ' ') {
    'account show *' { '{"id":"test-subscription","tenantId":"test-tenant"}' }
    'bicep version *' {
        if ($scenario.bicepVersionError) {
            [Console]::Error.WriteLine($scenario.bicepVersionError)
            exit 1
        }
        "Bicep CLI version $($scenario.version)"
    }
    'bicep build-params *' {
        $scenario.parameters | ConvertTo-Json -Depth 20 -Compress |
            ForEach-Object { @{ parametersJson = $_ } | ConvertTo-Json -Compress }
    }
    'provider list *' { ConvertTo-Json -InputObject @($scenario.providers) -Compress }
    'group exists *' { $scenario.groupExists.ToString().ToLowerInvariant() }
    'group create *' { }
    'functionapp show *' {
        if ($scenario.appExists) { '/fixture/site' }
        else {
            [Console]::Error.WriteLine(($scenario.appError ?? 'ERROR: (ResourceNotFound) The site was not found.'))
            exit ($scenario.appExitCode ?? 3)
        }
    }
    'deployment group what-if *' {
        if ($scenario.failWhatIf) {
            [Console]::Error.WriteLine(($scenario.whatIfError ?? 'private-diagnostic-value'))
            exit 2
        }
        'Create  /fixture/site'
    }
    'deployment group create *' {
        $outputs = @{}
        foreach ($key in @('identityClientId', 'identityPrincipalId', 'identityResourceId', 'deployedFunctionAppName',
                'functionHostName', 'deployedStorageAccountName', 'openAiEndpoint', 'deployedModelDeploymentName',
                'botAppId', 'applicationInsightsName')) {
            $outputs[$key] = @{ value = $key + '-fixture' }
        }
        $outputs | ConvertTo-Json -Compress
    }
    'resource show *properties.ConnectionString*' { 'private-connection-value' }
    'resource show *properties.customerId*' { 'workspace-fixture' }
    'functionapp config appsettings set *' { }
    default {
        [Console]::Error.WriteLine('Unexpected fake CLI command.')
        exit 99
    }
}
