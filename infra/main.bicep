targetScope = 'resourceGroup'

param location string = resourceGroup().location
param functionAppName string
param storageAccountName string
param botName string
param openAiAccountName string = ''
param openAiLocation string = location
param existingOpenAiResourceId string = ''
param existingTelemetryWorkspaceResourceId string = ''
param logSearchWorkspaceResourceId string = ''

param modelName string = ''
param modelVersion string = ''
param modelDeploymentName string
param modelSku string = 'GlobalStandard'
@minValue(1)
param modelCapacity int = 1
@allowed([
  'OnceCurrentVersionExpired'
  'NoAutoUpgrade'
  'OnceNewDefaultVersionAvailable'
])
param modelVersionUpgradeOption string = 'OnceCurrentVersionExpired'

@allowed([
  512
  2048
  4096
])
param instanceMemoryMB int = 2048
@minValue(1)
@maxValue(1000)
param maximumInstanceCount int = 100
@allowed([
  'F0'
  'S1'
])
param botSku string = 'F0'
param entraTelemetryIngestion bool = false

@description('Set by Deploy-Infrastructure.ps1 after checking whether the Function App exists.')
param createAppSettings bool = false
param disableCredentialMonitorTimer bool = true
param disableScheduledReportGeneration bool = true
param enableKpiReport bool = false
param timeZoneId string = ''
param authorizedGroupId string = ''
param reportSharePointSiteId string = ''
param reportDocumentLibrary string = ''
param reportFolderPath string = ''
param reportSharedMailbox string = ''
param reportRecipients string = ''
param organizationDomain string = ''

@secure()
param extraAppSettings object = {}

var createOpenAi = empty(existingOpenAiResourceId)
var createTelemetryWorkspace = empty(existingTelemetryWorkspaceResourceId)
var enableLogSearch = !empty(logSearchWorkspaceResourceId)
var openAiResourceGroup = createOpenAi ? resourceGroup().name : split(existingOpenAiResourceId, '/')[4]
var searchResourceGroup = enableLogSearch ? split(logSearchWorkspaceResourceId, '/')[4] : resourceGroup().name
var telemetryWorkspaceId = createTelemetryWorkspace ? telemetryWorkspace!.id : existingTelemetryWorkspaceResourceId
var accountEndpoint = createOpenAi ? openAi!.properties.endpoint : existingOpenAi!.properties.endpoint
var safeInitialSettings = {
  'AzureWebJobs.CredentialMonitorTimer.Disabled': string(disableCredentialMonitorTimer)
  'AzureWebJobs.ScheduledReportGeneration.Disabled': string(disableScheduledReportGeneration)
  AgentConfiguration__KpiReportEnabled: string(enableKpiReport)
}
var optionalInitialSettings = {
  AgentConfiguration__TimeZoneId: timeZoneId
  AgentConfiguration__AuthorizedGroupId: authorizedGroupId
  AgentConfiguration__ReportSharePointSiteId: reportSharePointSiteId
  AgentConfiguration__ReportDocumentLibrary: reportDocumentLibrary
  AgentConfiguration__ReportFolderPath: reportFolderPath
  AgentConfiguration__ReportSharedMailbox: reportSharedMailbox
  AgentConfiguration__ReportRecipients: reportRecipients
  AgentConfiguration__OrganizationDomain: organizationDomain
}
var managedSettings = union({
  AgentConfiguration__TenantId: identity.properties.tenantId
  AgentConfiguration__ManagedIdentityClientId: identity.properties.clientId
  AgentConfiguration__OpenAiEndpoint: accountEndpoint
  AgentConfiguration__DeploymentName: modelDeploymentName
  BotConfiguration__AuthType: 'UserManagedIdentity'
  AzureWebJobsStorage__accountName: storage.name
  AzureWebJobsStorage__credential: 'managedidentity'
  AzureWebJobsStorage__clientId: identity.properties.clientId
  APPLICATIONINSIGHTS_CONNECTION_STRING: insights.properties.ConnectionString
}, entraTelemetryIngestion ? {
  APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${identity.properties.clientId};Authorization=AAD'
} : {}, enableLogSearch ? {
  AgentConfiguration__LongTermLogWorkspaceId: searchWorkspace!.properties.customerId
} : {})

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: '${functionAppName}-identity'
  location: location
}

resource storage 'Microsoft.Storage/storageAccounts@2026-09-01' = {
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2026-09-01' existing = {
  parent: storage
  name: 'default'
}

resource stateContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2026-09-01' = {
  parent: blobService
  name: 'agent-state'
  properties: {
    publicAccess: 'None'
  }
}

resource deploymentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2026-09-01' = {
  parent: blobService
  name: 'function-packages'
  properties: {
    publicAccess: 'None'
  }
}

resource stateExpiry 'Microsoft.Storage/storageAccounts/managementPolicies@2026-09-01' = {
  parent: storage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          name: 'expire-agent-state'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: {
              blobTypes: ['blockBlob']
              prefixMatch: ['${stateContainer.name}/']
            }
            actions: {
              baseBlob: {
                delete: {
                  daysAfterModificationGreaterThan: 1
                }
              }
            }
          }
        }
      ]
    }
  }
}

resource telemetryWorkspace 'Microsoft.OperationalInsights/workspaces@2026-03-01' = if (createTelemetryWorkspace) {
  name: '${functionAppName}-telemetry'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: functionAppName
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: telemetryWorkspaceId
    DisableLocalAuth: entraTelemetryIngestion
  }
}

module appAccess './modules/app-access.bicep' = {
  name: 'app-access-${uniqueString(resourceGroup().id, functionAppName)}'
  params: {
    storageName: storage.name
    insightsName: insights.name
    principalId: identity.properties.principalId
    enableMetrics: entraTelemetryIngestion
  }
  dependsOn: [
    storage
    insights
  ]
}

resource searchWorkspace 'Microsoft.OperationalInsights/workspaces@2026-03-01' existing = if (enableLogSearch) {
  name: last(split(logSearchWorkspaceResourceId, '/'))
  scope: resourceGroup(searchResourceGroup)
}

module searchAccess './modules/log-search-access.bicep' = if (enableLogSearch) {
  name: 'log-search-access-${uniqueString(resourceGroup().id, functionAppName)}'
  scope: resourceGroup(searchResourceGroup)
  params: {
    workspaceName: searchWorkspace!.name
    principalId: identity.properties.principalId
  }
}

resource openAi 'Microsoft.CognitiveServices/accounts@2026-11-01' = if (createOpenAi) {
  name: openAiAccountName
  location: openAiLocation
  kind: 'OpenAI'
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: openAiAccountName
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}

resource model 'Microsoft.CognitiveServices/accounts/deployments@2026-11-01' = if (createOpenAi) {
  parent: openAi
  name: modelDeploymentName
  sku: {
    name: modelSku
    capacity: modelCapacity
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: modelName
      version: modelVersion
    }
    versionUpgradeOption: modelVersionUpgradeOption
  }
}

resource existingOpenAi 'Microsoft.CognitiveServices/accounts@2026-11-01' existing = if (!createOpenAi) {
  name: last(split(existingOpenAiResourceId, '/'))
  scope: resourceGroup(openAiResourceGroup)
}

module openAiAccess './modules/openai-access.bicep' = if (createOpenAi) {
  name: 'openai-access-${uniqueString(resourceGroup().id, functionAppName)}'
  params: {
    accountName: openAi!.name
    principalId: identity.properties.principalId
  }
  dependsOn: [
    openAi
  ]
}

module existingOpenAiAccess './modules/openai-access.bicep' = if (!createOpenAi) {
  name: 'existing-openai-access-${uniqueString(resourceGroup().id, functionAppName)}'
  scope: resourceGroup(openAiResourceGroup)
  params: {
    accountName: existingOpenAi!.name
    principalId: identity.properties.principalId
  }
}

resource plan 'Microsoft.Web/serverfarms@2025-03-01' = {
  name: '${functionAppName}-flex'
  location: location
  kind: 'linux'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
}

resource app 'Microsoft.Web/sites@2025-03-01' = {
  name: functionAppName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    keyVaultReferenceIdentity: identity.id
    // An empty site configuration leaves the app settings child untouched on reruns.
    siteConfig: {}
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: uri(storage.properties.primaryEndpoints.blob, deploymentContainer.name)
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: identity.id
          }
        }
      }
      runtime: {
        name: 'dotnet-isolated'
        version: '10.0'
      }
      scaleAndConcurrency: {
        instanceMemoryMB: instanceMemoryMB
        maximumInstanceCount: maximumInstanceCount
      }
    }
  }
  dependsOn: [
    deploymentContainer
    appAccess
    model
    openAiAccess
    existingOpenAiAccess
    searchAccess
  ]
}

resource initialAppSettings 'Microsoft.Web/sites/config@2025-03-01' = if (createAppSettings) {
  parent: app
  name: 'appsettings'
  properties: union(safeInitialSettings, toObject(filter(items(optionalInitialSettings), setting => !empty(trim(setting.value))), setting => setting.key, setting => setting.value), extraAppSettings, managedSettings)
}

resource publishingPolicies 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2025-03-01' = [for protocol in ['ftp', 'scm']: {
  parent: app
  name: protocol
  properties: {
    allow: false
  }
}]

resource bot 'Microsoft.BotService/botServices@2022-09-15' = {
  name: botName
  location: 'global'
  kind: 'azurebot'
  sku: {
    name: botSku
  }
  properties: {
    displayName: 'Security Agent'
    endpoint: 'https://${app.properties.defaultHostName}/api/messages'
    msaAppType: 'UserAssignedMSI'
    msaAppId: identity.properties.clientId
    msaAppTenantId: identity.properties.tenantId
    msaAppMSIResourceId: identity.id
  }
}

resource teams 'Microsoft.BotService/botServices/channels@2022-09-15' = {
  parent: bot
  name: 'MsTeamsChannel'
  location: 'global'
  properties: {
    channelName: 'MsTeamsChannel'
    properties: {
      isEnabled: true
      enableCalling: false
    }
  }
}

output identityClientId string = identity.properties.clientId
output identityPrincipalId string = identity.properties.principalId
output identityResourceId string = identity.id
output deployedFunctionAppName string = app.name
output functionHostName string = app.properties.defaultHostName
output deployedStorageAccountName string = storage.name
output openAiEndpoint string = accountEndpoint
output deployedModelDeploymentName string = modelDeploymentName
output botAppId string = identity.properties.clientId
output applicationInsightsName string = insights.name
