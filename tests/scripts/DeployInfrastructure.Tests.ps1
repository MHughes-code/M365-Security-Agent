BeforeAll {
    $root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    $wrapper = Join-Path $root 'infra/Deploy-Infrastructure.ps1'
    $bin = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'fake-cli')).FullName
    Copy-Item (Join-Path $PSScriptRoot 'fixtures/Fake-AzureCli.ps1') (Join-Path $bin 'Fake-AzureCli.ps1')
    if ($IsWindows) {
        Set-Content (Join-Path $bin 'az.cmd') @('@echo off', 'pwsh -NoProfile -File "%~dp0Fake-AzureCli.ps1" %*')
    } else {
        $shim = Join-Path $bin 'az'
        Set-Content $shim @('#!/bin/sh', 'exec pwsh -NoProfile -File "$(dirname "$0")/Fake-AzureCli.ps1" "$@"')
        & chmod +x -- $shim
        if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the Azure CLI test double.' }
    }
    $parameterFile = Join-Path $TestDrive 'test.bicepparam'
    Set-Content $parameterFile "using './main.bicep'"
    $scenarioFile = Join-Path $TestDrive 'scenario.json'
    $traceFile = Join-Path $TestDrive 'trace.jsonl'

    function Invoke-Fixture([hashtable]$Switches = @{}) {
        $scenario | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $scenarioFile
        & $wrapper -ResourceGroup 'test-group' -ParameterFile $parameterFile -Subscription 'test-subscription' @Switches 6>&1
    }
    function Read-Trace([string]$Command = '*') {
        if (Test-Path -LiteralPath $traceFile) {
            Get-Content -LiteralPath $traceFile | ConvertFrom-Json -AsHashtable |
                Where-Object { ($_.arguments -join ' ') -like "$Command*" }
        }
    }
}

Describe 'Infrastructure wrapper' {
    BeforeEach {
        $savedPath = $env:PATH
        $savedScenario = $env:INFRA_TEST_SCENARIO
        $savedTrace = $env:INFRA_TEST_TRACE
        $env:PATH = $bin + [IO.Path]::PathSeparator + $savedPath
        $env:INFRA_TEST_SCENARIO = $scenarioFile
        $env:INFRA_TEST_TRACE = $traceFile
        if (Test-Path -LiteralPath $traceFile) { Remove-Item -LiteralPath $traceFile }
        $scenario = @{
            version = '0.49.2'
            groupExists = $true
            appExists = $false
            providers = @('Microsoft.Web', 'Microsoft.Storage', 'Microsoft.ManagedIdentity', 'Microsoft.CognitiveServices',
                'Microsoft.BotService', 'Microsoft.Insights', 'Microsoft.OperationalInsights')
            parameters = @{
                parameters = @{
                    functionAppName = @{ value = 'test-function' }
                    storageAccountName = @{ value = 'teststorage' }
                    botName = @{ value = 'test-bot' }
                    modelDeploymentName = @{ value = 'test-deployment' }
                    openAiAccountName = @{ value = 'test-openai' }
                    modelName = @{ value = 'fixture-model' }
                    modelVersion = @{ value = 'fixture-version' }
                }
            }
        }
        Mock Read-Host { 'yes' }
    }
    AfterEach {
        $env:PATH = $savedPath
        $env:INFRA_TEST_SCENARIO = $savedScenario
        $env:INFRA_TEST_TRACE = $savedTrace
    }

    It 'validates the parameter file extension before invoking Azure CLI' {
        $invalidFile = Join-Path $TestDrive 'bad.json'
        Set-Content $invalidFile '{}'
        { & $wrapper -ResourceGroup 'test-group' -ParameterFile $invalidFile } | Should -Throw '*.bicepparam file*'
        @(Read-Trace).Count | Should -Be 0
    }

    It 'rejects an older Bicep CLI' {
        $scenario.version = '0.21.9'
        { Invoke-Fixture } | Should -Throw '*Bicep 0.22*'
        @(Read-Trace 'deployment group').Count | Should -Be 0
    }

    It 'gives the install command when Bicep is missing' {
        $scenario.bicepVersionError = 'ERROR: Bicep CLI not found. private-diagnostic-value'
        { Invoke-Fixture } | Should -Throw 'Bicep CLI is not installed for the Azure CLI. Run: az bicep install'
        @(Read-Trace 'bicep build-params').Count | Should -Be 0
    }

    It 'previews using resource IDs without creating or writing settings' {
        $result = Invoke-Fixture @{ WhatIfOnly = $true }
        ($result -join ' ') | Should -Match '/fixture/site'
        $plan = Read-Trace 'deployment group what-if'
        $plan.arguments | Should -Contain 'ResourceIdOnly'
        $plan.body.parameters.createAppSettings.value | Should -BeTrue
        @(Read-Trace 'deployment group create').Count | Should -Be 0
        @(Read-Trace 'functionapp config').Count | Should -Be 0
        Should -Invoke Read-Host -Times 0 -Exactly
        foreach ($call in (Read-Trace)) {
            $call.arguments | Should -Contain '--subscription'
            $call.arguments | Should -Contain 'test-subscription'
        }
    }

    It 'reports missing providers without registering them' {
        $scenario.providers = $scenario.providers | Where-Object { $_ -ne 'Microsoft.Web' }
        $result = try { Invoke-Fixture } catch { $_.Exception.Message }
        ($result -join ' ') | Should -Match 'Register the missing'
        @(Read-Trace 'provider register').Count | Should -Be 0
        @(Read-Trace 'deployment group').Count | Should -Be 0
    }

    It 'requires an existing group for preview' {
        $scenario.groupExists = $false
        { Invoke-Fixture @{ WhatIfOnly = $true } } | Should -Throw '*group must exist for preview*'
        @(Read-Trace 'group create').Count | Should -Be 0
        @(Read-Trace 'deployment group').Count | Should -Be 0
    }

    It 'asks separately before creating the group and deploying' {
        $scenario.groupExists = $false
        Mock Read-Host { 'no' } -ParameterFilter { $Prompt -like 'Deploy infrastructure*' }
        $null = Invoke-Fixture @{ Location = 'exampleregion' }
        @(Read-Trace 'group create').Count | Should -Be 1
        @(Read-Trace 'deployment group what-if').Count | Should -Be 1
        @(Read-Trace 'deployment group create').Count | Should -Be 0
        Should -Invoke Read-Host -Times 2 -Exactly
    }

    It 'stops after a failed what-if and keeps provider diagnostics private' {
        $scenario.failWhatIf = $true
        { Invoke-Fixture } | Should -Throw '*infrastructure what-if (exit 2)*'
        Should -Invoke Read-Host -Times 0 -Exactly
        @(Read-Trace 'deployment group create').Count | Should -Be 0
    }

    It 'includes only the Azure error code from a failed what-if' {
        $scenario.failWhatIf = $true
        $scenario.whatIfError = 'ERROR: (InvalidTemplate) private-parameter-value private-setting-value'
        $message = try { Invoke-Fixture } catch { $_.Exception.Message }
        $message | Should -BeExactly 'Azure CLI failed during infrastructure what-if (exit 2). Error code: InvalidTemplate.'
        @(Read-Trace 'deployment group create').Count | Should -Be 0
    }

    It 'recognizes <Form> as a first deployment' -ForEach @(
        @{ Form = 'parenthesized code'; Diagnostic = 'ERROR: (ResourceNotFound) The site was not found.'; ExitCode = 1 }
        @{ Form = 'Code label'; Diagnostic = "ERROR: The site was not found.`nCode: ResourceNotFound"; ExitCode = 1 }
        @{ Form = 'JSON code'; Diagnostic = 'Not Found({"error":{"code":"ResourceNotFound","message":"The Resource ''Microsoft.Web/sites/test-function'' under resource group ''test-group'' was not found."}})'; ExitCode = 3 }
        @{ Form = 'single-quoted code'; Diagnostic = "Not Found({'error':{ 'code' : 'ResourceNotFound' }})"; ExitCode = 3 }
        @{ Form = 'site-specific exit 3'; Diagnostic = "ERROR: The Resource 'Microsoft.Web/sites/test-function' under resource group 'test-group' was not found."; ExitCode = 3 }
    ) {
        $scenario.appError = $Diagnostic
        $scenario.appExitCode = $ExitCode
        $null = Invoke-Fixture @{ WhatIfOnly = $true }
        (Read-Trace 'deployment group what-if').body.parameters.createAppSettings.value | Should -BeTrue
    }

    It 'rejects exit 3 with <Code> even when the diagnostic mentions a missing site' -ForEach @(
        @{ Code = 'ResourceGroupNotFound'; Diagnostic = 'Not Found({"error":{"code":"ResourceGroupNotFound","message":"The Resource Microsoft.Web/sites/test-function was not found."}})' }
        @{ Code = 'AuthorizationFailed'; Diagnostic = "ERROR: The Resource Microsoft.Web/sites/test-function was not found.`nCode: AuthorizationFailed" }
    ) {
        $scenario.appError = $Diagnostic
        $message = try { Invoke-Fixture } catch { $_.Exception.Message }
        $message | Should -BeExactly "Azure CLI failed during Function App existence check (exit 3). Error code: $Code."
        @(Read-Trace 'deployment group').Count | Should -Be 0
    }

    It 'rejects a code-free exit 3 for a different resource type' {
        $scenario.appError = "ERROR: The Resource 'Microsoft.Storage/storageAccounts/teststorage' was not found."
        $message = try { Invoke-Fixture } catch { $_.Exception.Message }
        $message | Should -BeExactly 'Azure CLI failed during Function App existence check (exit 3).'
        @(Read-Trace 'deployment group').Count | Should -Be 0
    }

    It 'writes initial settings through the deployment on first run' {
        $scenario.parameters.parameters.extraAppSettings = @{ value = @{ InitialOption = 'private-extra-value' } }
        $result = Invoke-Fixture
        $deployment = Read-Trace 'deployment group create'
        $deployment.body.parameters.createAppSettings.value | Should -BeTrue
        $deployment.body.parameters.extraAppSettings.value.InitialOption | Should -Be 'private-extra-value'
        @(Read-Trace 'functionapp config').Count | Should -Be 0
        ($result -join ' ') | Should -Match 'Grant-ManagedIdentityApiPermissions.ps1 -ManagedIdentityObjectId identityPrincipalId-fixture'
        ($result -join ' ') | Should -Match 'Expect HTTP 401'
        ($result -join ' ') | Should -Not -Match 'private-extra-value'
    }

    It 'writes only individual managed settings on later runs' {
        $scenario.appExists = $true
        $scenario.parameters.parameters.entraTelemetryIngestion = @{ value = $true }
        $scenario.parameters.parameters.logSearchWorkspaceResourceId = @{
            value = '/subscriptions/test-subscription/resourceGroups/logs/providers/Microsoft.OperationalInsights/workspaces/test-logs'
        }
        $scenario.parameters.parameters.extraAppSettings = @{ value = @{ OperatorSetting = 'operator-value' } }
        $result = Invoke-Fixture
        (Read-Trace 'deployment group create').body.parameters.createAppSettings.value | Should -BeFalse
        $written = @(Read-Trace 'functionapp config appsettings set')
        $written.Count | Should -Be 11
        foreach ($update in $written) { $update.body.Count | Should -Be 1 }
        $keys = @($written | ForEach-Object { $_.body.Keys })
        $keys | Should -Contain 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING'
        $keys | Should -Contain 'AgentConfiguration__LongTermLogWorkspaceId'
        $keys | Should -Not -Contain 'OperatorSetting'
        $keys | Should -Not -Contain 'AzureWebJobs.CredentialMonitorTimer.Disabled'
        ($result -join ' ') | Should -Not -Match 'private-connection-value|workspace-fixture|operator-value'
    }

    It 'rejects the reserved setting <Key> before deployment' -ForEach @(
        @{ Key = 'botconfiguration__authtype' }
        @{ Key = 'AzureWebJobsStorage' }
        @{ Key = 'APPLICATIONINSIGHTS_CUSTOM' }
        @{ Key = 'FUNCTIONS_WORKER_RUNTIME' }
        @{ Key = 'WEBSITE_TIME_ZONE' }
        @{ Key = 'AgentConfiguration__LongTermLogWorkspaceId' }
    ) {
        $scenario.parameters.parameters.extraAppSettings = @{ value = @{ $Key = 'forbidden' } }
        { Invoke-Fixture } | Should -Throw '*reserved setting name*'
        @(Read-Trace 'deployment group').Count | Should -Be 0
    }
}

Describe 'Infrastructure public content' {
    It 'accepts the infrastructure and setup docs and rejects an unrelated infrastructure GUID' {
        $candidate = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'candidate')).FullName
        Copy-Item (Join-Path $root 'infra') $candidate -Recurse
        $docs = (New-Item -ItemType Directory -Path (Join-Path $candidate 'docs')).FullName
        foreach ($file in @('SETUP.md', 'PREREQUISITES.md', 'CONFIGURATION.md')) {
            Copy-Item (Join-Path $root "docs/$file") $docs
        }
        Copy-Item (Join-Path $root 'README.md') $candidate
        $rules = Join-Path $TestDrive 'synthetic-rules.txt'
        Set-Content $rules 'SyntheticFixtureMarker'
        $scanner = Join-Path $root 'scripts/Test-PublicSafe.ps1'
        $allowlist = Join-Path $root 'scripts/public-allowlist.txt'
        $output = & $scanner -Path $candidate -DenylistPath $rules -AllowlistPath $allowlist
        $LASTEXITCODE | Should -Be 0 -Because ($output -join ' ')
        Add-Content (Join-Path $candidate 'infra/modules/app-access.bicep') "// $([guid]::NewGuid())"
        $output = & $scanner -Path $candidate -DenylistPath $rules -AllowlistPath $allowlist
        $LASTEXITCODE | Should -Be 1
        ($output -join ' ') | Should -Match 'infra/modules/app-access\.bicep:\d+: unapproved GUID'
    }
}
