using './main.bicep'

// Copy this file beside main.bicep. Replace the example values in your private copy.
param functionAppName = 'replace-function-app'
param storageAccountName = 'replacestorageaccount'
param botName = 'replace-bot-name'
param openAiAccountName = 'replace-openai-account'
param modelName = 'replace-model-name'
param modelVersion = 'replace-model-version'
param modelDeploymentName = 'replace-model-deployment'
param modelSku = 'GlobalStandard'
param modelCapacity = 1
param instanceMemoryMB = 2048
param maximumInstanceCount = 100
param disableCredentialMonitorTimer = true
param disableScheduledReportGeneration = true
param enableKpiReport = false
