#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[\w.()-]{1,90}(?<!\.)$')][string]$ResourceGroup,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ParameterFile,
    [ValidatePattern('^[a-zA-Z0-9]+$')][string]$Location,
    [switch]$WhatIfOnly,
    [ValidateNotNullOrEmpty()][string]$Subscription
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$parameterPath = Get-Item -LiteralPath $ParameterFile
if ($parameterPath.PSIsContainer -or $parameterPath.Extension -ne '.bicepparam') {
    throw 'ParameterFile must identify a .bicepparam file.'
}
if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'Azure CLI is required.'
}

function Invoke-AzureCli {
    param([string[]]$CliArguments, [string]$Operation)

    $arguments = $CliArguments
    if ($Subscription) {
        $arguments += @('--subscription', $Subscription)
    }

    # Provider and CLI errors can include input values. Keep the raw streams private.
    $result = & az @arguments --only-show-errors 2>&1
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $diagnostic = $result -join "`n"
        $errorCode = $null
        if ($diagnostic -match '(?m)^[ \t]*(?:ERROR:[ \t]*)?(?:\((?<code>[a-z][a-z0-9]{0,63})\)|Code:[ \t]*(?<code>[a-z][a-z0-9]{0,63})(?=\s|$))' -or
            $diagnostic -match '[{,]\s*(["''])code\1\s*:\s*(["''])(?<code>[a-z][a-z0-9]{0,63})\2') {
            $errorCode = $Matches['code']
        }
        if ($Operation -eq 'Bicep version check' -and $diagnostic -match '\bBicep CLI not found\b') {
            throw 'Bicep CLI is not installed for the Azure CLI. Run: az bicep install'
        }
        if ($Operation -eq 'Function App existence check') {
            if ($errorCode -eq 'ResourceNotFound' -or
                (-not $errorCode -and $exitCode -eq 3 -and
                    $diagnostic -match '\bresource\s+["'']?Microsoft\.Web/sites/[^\s"'']+["'']?(?:\s+under resource group\s+["''][^"''\r\n]+["''])?\s+was not found\b')) {
                return $null
            }
        }
        if ($errorCode) {
            throw "Azure CLI failed during $Operation (exit $exitCode). Error code: $errorCode."
        }
        throw "Azure CLI failed during $Operation (exit $exitCode)."
    }
    return ($result | Where-Object { $_ -is [string] }) -join "`n"
}

function Confirm-Action([string]$Message) {
    return (Read-Host "$Message Type yes to continue") -ceq 'yes'
}

$account = Invoke-AzureCli @('account', 'show', '-o', 'json') 'sign-in check' | ConvertFrom-Json
if (-not $account.id -or -not $account.tenantId) {
    throw 'Sign in to Azure CLI and select a subscription first.'
}
$Subscription = $account.id
$bicepVersion = Invoke-AzureCli @('bicep', 'version') 'Bicep version check'
if ($bicepVersion -notmatch '\b(\d+\.\d+\.\d+)\b' -or [version]$Matches[1] -lt [version]'0.22.0') {
    throw 'Bicep 0.22 or later is required. Run az bicep install or az bicep upgrade.'
}

$buildResult = Invoke-AzureCli @('bicep', 'build-params', '--file', $parameterPath.FullName, '--stdout') 'parameter compilation' |
    ConvertFrom-Json -AsHashtable
$compiled = $buildResult.parametersJson | ConvertFrom-Json -AsHashtable
$parameters = $compiled.parameters
if ($parameters -isnot [System.Collections.IDictionary]) {
    throw 'The parameter file did not compile to an ARM parameters object.'
}
foreach ($key in @('functionAppName', 'storageAccountName', 'botName', 'modelDeploymentName')) {
    if ($parameters[$key].value -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' -or $parameters[$key].value -match '^replace') {
        throw "Set $key in the parameter file to a deployment-specific name."
    }
}
foreach ($key in @('existingOpenAiResourceId', 'existingTelemetryWorkspaceResourceId', 'logSearchWorkspaceResourceId')) {
    $resourceId = $parameters[$key].value
    if ([string]::IsNullOrWhiteSpace($resourceId)) { continue }
    $resourceType = if ($key -eq 'existingOpenAiResourceId') { 'Microsoft\.CognitiveServices/accounts' } else { 'Microsoft\.OperationalInsights/workspaces' }
    if ($resourceId -notmatch "^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/$resourceType/([^/]+)$" -or $Matches[1] -ne $Subscription) {
        throw "$key must be a resource ID of the expected type in the selected subscription."
    }
}
$existingOpenAiId = $parameters['existingOpenAiResourceId'].value
if (-not $existingOpenAiId) {
    foreach ($key in @('openAiAccountName', 'modelName', 'modelVersion')) {
        if ([string]::IsNullOrWhiteSpace($parameters[$key].value) -or $parameters[$key].value -match '^replace') {
            throw "Set $key in the parameter file when creating an Azure OpenAI account."
        }
    }
}
$extra = $parameters['extraAppSettings'].value ?? @{}
if ($null -ne $extra -and $extra -isnot [System.Collections.IDictionary]) {
    throw 'extraAppSettings must be an object.'
}
foreach ($key in @($extra.Keys)) {
    if ($key -notmatch '^[a-zA-Z0-9_.]+$' -or $key -match '^(AzureWebJobsStorage|APPLICATIONINSIGHTS_|FUNCTIONS_|WEBSITE_)' -or
        $key -in @('AgentConfiguration__TenantId', 'AgentConfiguration__ManagedIdentityClientId', 'AgentConfiguration__OpenAiEndpoint',
            'AgentConfiguration__DeploymentName', 'BotConfiguration__AuthType', 'AgentConfiguration__LongTermLogWorkspaceId')) {
        throw 'extraAppSettings contains an invalid or reserved setting name.'
    }
    if ($extra[$key] -isnot [string]) {
        throw 'extraAppSettings values must be strings.'
    }
    if ([string]::IsNullOrWhiteSpace($extra[$key])) {
        $null = $extra.Remove($key)
    }
}

$requiredProviders = @('Microsoft.Web', 'Microsoft.Storage', 'Microsoft.ManagedIdentity',
    'Microsoft.CognitiveServices', 'Microsoft.BotService', 'Microsoft.Insights', 'Microsoft.OperationalInsights')
$registered = Invoke-AzureCli @('provider', 'list', '--query', "[?registrationState=='Registered'].namespace", '-o', 'json') 'provider check' |
    ConvertFrom-Json
$missing = @($requiredProviders | Where-Object { $_ -notin $registered })
if ($missing.Count) {
    foreach ($provider in $missing) {
        Write-Host "az provider register --subscription '$Subscription' --namespace '$provider' --wait"
    }
    throw 'Register the missing resource providers and run the wrapper again.'
}

$groupExists = Invoke-AzureCli @('group', 'exists', '--name', $ResourceGroup, '-o', 'json') 'resource group check' |
    ConvertFrom-Json
if (-not $groupExists) {
    if ($WhatIfOnly -or -not $Location) {
        $groupLocation = if ($Location) { $Location } else { '<region>' }
        Write-Host "az group create --subscription '$Subscription' --name '$ResourceGroup' --location '$groupLocation'"
        throw 'The resource group must exist for preview. Supply Location to create it during a deployment, or create it first.'
    }
    if (-not (Confirm-Action "Create resource group '$ResourceGroup' in '$Location'?")) { return }
    $null = Invoke-AzureCli @('group', 'create', '--name', $ResourceGroup, '--location', $Location, '-o', 'none') 'resource group creation'
}

$appName = $parameters['functionAppName'].value
$app = Invoke-AzureCli @('functionapp', 'show', '--name', $appName, '--resource-group', $ResourceGroup, '--query', 'id', '-o', 'tsv') 'Function App existence check'
$firstDeployment = $null -eq $app
if (-not $firstDeployment -and [string]::IsNullOrWhiteSpace($app)) {
    throw 'The Function App existence check did not return a resource ID.'
}
$parameters['createAppSettings'] = @{ value = $firstDeployment }
$deploymentName = 'security-agent-infra-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmssfff')
$parameterJson = New-TemporaryFile
$settingJson = $null
try {
    $compiled | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $parameterJson.FullName -Encoding utf8
    $deploymentArguments = @('--resource-group', $ResourceGroup, '--name', $deploymentName, '--mode', 'Incremental',
        '--template-file', (Join-Path $PSScriptRoot 'main.bicep'), '--parameters', "@$($parameterJson.FullName)")
    $plan = Invoke-AzureCli (@('deployment', 'group', 'what-if') + $deploymentArguments +
        @('--result-format', 'ResourceIdOnly', '--no-pretty-print', '--query', 'changes[].{change:changeType,id:resourceId}', '-o', 'table')) 'infrastructure what-if'
    Write-Host $plan
    if ($WhatIfOnly -or -not (Confirm-Action "Deploy infrastructure to '$ResourceGroup'?")) { return }

    $outputs = Invoke-AzureCli (@('deployment', 'group', 'create') + $deploymentArguments +
        @('--query', 'properties.outputs', '-o', 'json')) 'infrastructure deployment' | ConvertFrom-Json
    if (-not $firstDeployment) {
        $identityClientId = $outputs.identityClientId.value
        $insightsId = "/subscriptions/$Subscription/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/components/$($outputs.applicationInsightsName.value)"
        $connection = Invoke-AzureCli @('resource', 'show', '--ids', $insightsId, '--api-version', '2020-02-02',
            '--query', 'properties.ConnectionString', '-o', 'tsv') 'Application Insights connection lookup'
        $managed = [ordered]@{
            AgentConfiguration__TenantId = $account.tenantId
            AgentConfiguration__ManagedIdentityClientId = $identityClientId
            AgentConfiguration__OpenAiEndpoint = $outputs.openAiEndpoint.value
            AgentConfiguration__DeploymentName = $outputs.deployedModelDeploymentName.value
            BotConfiguration__AuthType = 'UserManagedIdentity'
            AzureWebJobsStorage__accountName = $outputs.deployedStorageAccountName.value
            AzureWebJobsStorage__credential = 'managedidentity'
            AzureWebJobsStorage__clientId = $identityClientId
            APPLICATIONINSIGHTS_CONNECTION_STRING = $connection
        }
        if ($parameters['entraTelemetryIngestion'].value -eq $true) {
            $managed['APPLICATIONINSIGHTS_AUTHENTICATION_STRING'] = "ClientId=$identityClientId;Authorization=AAD"
        }
        $workspaceId = $parameters['logSearchWorkspaceResourceId'].value
        if ($workspaceId) {
            $managed['AgentConfiguration__LongTermLogWorkspaceId'] = Invoke-AzureCli @('resource', 'show',
                '--ids', $workspaceId, '--api-version', '2026-03-01', '--query', 'properties.customerId', '-o', 'tsv') 'log search workspace lookup'
        }
        foreach ($key in $managed.Keys) {
            if ([string]::IsNullOrWhiteSpace($managed[$key])) {
                throw "Azure did not return a value for the managed setting $key."
            }
        }
        $settingJson = New-TemporaryFile
        foreach ($key in $managed.Keys) {
            @{ $key = $managed[$key] } | ConvertTo-Json -Compress | Set-Content -LiteralPath $settingJson.FullName -Encoding utf8
            $null = Invoke-AzureCli @('functionapp', 'config', 'appsettings', 'set', '--name', $appName,
                '--resource-group', $ResourceGroup, '--settings', "@$($settingJson.FullName)", '-o', 'none') "managed setting update ($key)"
        }
    }

    foreach ($output in @('identityClientId', 'identityPrincipalId', 'identityResourceId', 'deployedFunctionAppName',
            'functionHostName', 'deployedStorageAccountName', 'openAiEndpoint', 'deployedModelDeploymentName', 'botAppId', 'applicationInsightsName')) {
        Write-Host "$output = $($outputs.$output.value)"
    }
    Write-Host 'Continue with the workload permissions and publishing steps in docs/SETUP.md.'
    Write-Host 'Set $graphPermissions and $defenderPermissions to the roles for your enabled features. Use @() for an unused API.'
    Write-Host "./scripts/Grant-ManagedIdentityApiPermissions.ps1 -ManagedIdentityObjectId $($outputs.identityPrincipalId.value) -GraphPermissions `$graphPermissions -DefenderPermissions `$defenderPermissions -WhatIf"
    Write-Host "func azure functionapp publish '$appName'"
    Write-Host "curl -i -X POST 'https://$($outputs.functionHostName.value)/api/messages'  # Expect HTTP 401 after publishing."
}
finally {
    Remove-Item -LiteralPath $parameterJson.FullName -Force
    if ($settingJson) { Remove-Item -LiteralPath $settingJson.FullName -Force }
}
