# Set up a new deployment

This public-cloud setup uses one user-assigned managed identity for the Function App,
Azure Bot and outbound calls. Select features in [Prerequisites](PREREQUISITES.md) and
use [Configuration](CONFIGURATION.md) for the meaning and defaults of each setting.

## Option A — deploy the Azure resources with the template

Complete planning steps 1–3. The template covers steps 4–10, the Azure-derived settings
in step 19, and bot and channel creation in step 23. After deploying, complete steps
11–18, feature settings in steps 19–20, publishing and host checks in steps 21–22,
caller-ID and Teams setup in steps 24–26, and smoke tests in steps 27–31.

1. Copy `infra/main.bicepparam` to a private file beside `infra/main.bicep`. Replace
   the example names and choose a model/version available in your selected Azure OpenAI
   region and quota. The model must support Responses API tool calls and
   `reasoning.encrypted_content`. The default deployment SKU is `GlobalStandard`.
   The default version upgrade policy changes the version when it retires. Select
   `NoAutoUpgrade` to manage version updates yourself before retirement.
   [Responses API](https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/responses)
   [Model quota](https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/quota)
2. Sign in, install Bicep, and create the group before running preview. Replace each
   placeholder with your deployment value. The wrapper lists registration commands
   if the subscription is missing a resource provider.

   ```powershell
   az login
   az bicep install
   az group create --name '<resource-group>' --location '<region>' --subscription '<subscription-id>'
   ./infra/Deploy-Infrastructure.ps1 -ResourceGroup '<resource-group>' -ParameterFile '<private-bicepparam-path>' -Subscription '<subscription-id>' -WhatIfOnly
   ./infra/Deploy-Infrastructure.ps1 -ResourceGroup '<resource-group>' -ParameterFile '<private-bicepparam-path>' -Subscription '<subscription-id>'
   ```

3. Review the resource-ID plan and type `yes` when ready. Record the outputs in your
   private worksheet. The wrapper can also create a missing group during deployment
   when given `-Location`, with separate confirmations for the group and deployment.
4. Configure optional integrations through the private parameter file or in steps
   19–20. See [Bicep-managed settings](CONFIGURATION.md#bicep-managed-settings) for which
   values can be changed on the app after first deployment. If the initial deployment
   fails after creating the site but before writing app settings, use steps 19–20 to
   finish the initial feature settings before publishing.

To reuse a telemetry workspace, set `existingTelemetryWorkspaceResourceId`. To reuse
an Azure OpenAI account, set `existingOpenAiResourceId` and provide the name of a model
deployment already present in that account. The account's key-authentication policy and
network access are the owner's responsibility. Resource IDs must be in the selected
subscription. Set `logSearchWorkspaceResourceId` separately to enable long-term
search after configuring ingestion. If an equivalent role assignment already exists
under a different assignment name, Azure can return `RoleAssignmentExists`. Resolve
that assignment at its scope before repeating the deployment.

The template configures the user-assigned identity for App Service Key Vault references.
For a reference such as `@Microsoft.KeyVault(SecretUri=<secret-uri>)`, grant that
identity **Key Vault Secrets User** on an RBAC-enabled vault or equivalent secret
Get access before applying the setting. Store secret values in the vault.
[Key Vault references](https://learn.microsoft.com/en-us/azure/app-service/app-service-key-vault-references)

Private endpoints and VNet integration are later options. This setup uses reachable
service endpoints with identity-based authentication.

## Option B — provision resources manually

Follow planning steps 1–3 and portal provisioning steps 4–10, then complete all
remaining steps 11–31 for your selected features.

## Plan the deployment

1. Choose the features and identify a test user for Teams. Decide whether you will deliver reports to SharePoint, by email or by webhook. Review where the selected model deployment and telemetry services process data. [Security and privacy](SECURITY-AND-PRIVACY.md)
2. Choose a region with Flex Consumption and .NET 10 isolated. Check model availability, Responses API tool support and quota in the chosen model region. Check that the resource providers used by Functions, Storage, Managed Identity, Azure OpenAI, Azure Bot and monitoring are registered.

   ```powershell
   az functionapp list-flexconsumption-runtimes --location '<region>' --runtime dotnet-isolated
   az provider list --query "[?registrationState=='Registered'].namespace" --output table
   ```

3. Record deployment values in a private worksheet.

   | Area | Record |
   |---|---|
   | Azure and Entra | Subscription, tenant, region, resource group, identity name, client ID, principal ID and resource ID |
   | Functions and telemetry | Function App name and HTTPS host, host/worker storage account, Flex deployment account and container, Application Insights resource and workspace |
   | Model | Azure OpenAI resource HTTPS endpoint, exact model deployment name and deployment region |
   | Teams | Azure Bot name, bot Microsoft App ID, Teams manifest app ID, allowed group object ID or test user object IDs |
   | Reports | Composite site ID, document library, existing folder, shared mailbox, out-of-scope mailbox, approved recipients and organisation domain |

   [Flex requirements](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to), [Responses API models](https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/responses).

## Provision the identity

4. Create the resource group and a **User Assigned Managed Identity** in Azure. Record its three IDs from **Overview**. The client ID selects the identity in app settings, the principal ID identifies the service principal in grants, and the resource ID selects the identity in Azure resource configuration.

   ```powershell
   az group create --name '<resource-group>' --location '<region>'
   az identity create --resource-group '<resource-group>' --name '<identity-name>'
   ```

## Provision storage

5. Create a general-purpose v2 storage account with blob, queue and table support. Under **Data storage → Containers**, create the private `agent-state` container. Assign the identity **Storage Blob Data Owner** for host storage and **Storage Table Data Contributor** for worker tables. The default setup shares the blob connection with the host, so the host blob role also covers worker state. The timer uses host blob locks. The app has no queue trigger. Check any queue permissions required by the selected host configuration.

   ```powershell
   az role assignment create --assignee-object-id '<identity-principal-id>' --assignee-principal-type ServicePrincipal --role 'Storage Blob Data Owner' --scope '<host-storage-resource-id>'
   az role assignment create --assignee-object-id '<identity-principal-id>' --assignee-principal-type ServicePrincipal --role 'Storage Table Data Contributor' --scope '<worker-table-storage-resource-id>'
   ```

6. Create a separate private blob container for the Flex deployment package, or use the container provisioned by the Flex setup wizard. A separate deployment account needs **Storage Blob Data Contributor** for the attached identity. Current Flex documentation specifies Contributor for deployment-package storage. The host timer requires Blob Data Owner at the host account. Record the deployment container and select user-assigned identity authentication for it when creating the app.
7. Under **Data management → Lifecycle management**, set a one-day blob deletion rule scoped to `agent-state/`. Review the rule if you extend chat memory retention or use soft delete or versioning. Check the filter before enabling it.

   [Flex deployment storage](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#configure-deployment-settings), [timer storage](https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-timer#connections).

## Create and configure the Azure resources

8. In Azure, create **Function App → Flex Consumption** with Linux and the **.NET 10 isolated** stack. Select the host storage account and configure its UAMI connection. In **Identity → User assigned**, verify the identity is attached. In **Deployment settings**, select the deployment container and confirm it uses the same identity. If changing an automatically created app from a storage connection string, switch the deployment storage configuration before removing the string it references. The CLI also supports selecting a precreated deployment container and identity at creation time. [Flex provisioning commands](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#configure-deployment-settings)
9. Enable Application Insights on the Function App's creation **Monitoring** tab. Select or create the Application Insights resource and its workspace. Verify the connection string is configured. If you use Entra-based telemetry ingestion, select the identity, configure the authentication setting and grant **Monitoring Metrics Publisher**. Verify the application can reach its Azure and Microsoft 365 dependencies and Azure Bot Service can reach the Function App over HTTPS. [Functions monitoring](https://learn.microsoft.com/en-us/azure/azure-functions/configure-monitoring)
10. Create an Azure OpenAI resource and deploy a model that supports Responses API tool calling and the request options (including `reasoning.encrypted_content`). Record the resource URL and exact deployment name. In **Access control (IAM)**, assign **Cognitive Services OpenAI User** on that resource to the identity. Leave the API key and Key Vault key selector unset. [OpenAI roles](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/how-to/role-based-access-control?view=foundry-classic)

## Look up the workload destinations

11. In **Entra ID → Groups**, create or select an assigned security group with visible membership. Add an enabled test member from the configured tenant. Record the group object ID. You can also authorise individual user object IDs.
12. For SharePoint output, create or select the site, library and folder. In Graph Explorer, use `GET /sites/<sharepoint-host>:/sites/<site-path>` and record the returned `id`. Confirm the library and precreate the folder. The person granting site access needs membership in the target site. [Site lookup by path](https://learn.microsoft.com/en-us/graph/api/site-getbypath)
13. For email, create or select an Exchange Online shared mailbox and identify a distinct mailbox outside its intended scope. Record both primary SMTP addresses, the intended scope name, recipients and the internal domain. [Shared mailboxes](https://learn.microsoft.com/en-us/exchange/collaboration-exo/shared-mailboxes)

## Grant workload access

14. Select runtime application roles for the enabled features from [Permissions](PERMISSIONS.md). Pass those roles to the grant script with the identity's principal ID. The example enables caller checks using a group. Add the feature roles and the optional Defender role array only as needed. Run the command with `-WhatIf` first, then without it.

    ```powershell
    ./scripts/Grant-ManagedIdentityApiPermissions.ps1 -ManagedIdentityObjectId '<identity-principal-id>' -GraphPermissions User.Read.All,GroupMember.Read.All
    ```

    **All features.** If you enabled every feature, pass the complete managed-identity Graph and Defender role lists. Configure mail separately with the scoped Exchange role in step 16.

    ```powershell
    ./scripts/Grant-ManagedIdentityApiPermissions.ps1 -ManagedIdentityObjectId '<identity-principal-id>' `
        -GraphPermissions Application.Read.All,AuditLog.Read.All,DeviceManagementConfiguration.Read.All,DeviceManagementManagedDevices.Read.All,GroupMember.Read.All,IdentityRiskEvent.Read.All,SecurityIncident.Read.All,SecurityEvents.Read.All,Sites.Selected,ThreatHunting.Read.All,User.Read.All `
        -DefenderPermissions Machine.Read.All,SecurityRecommendation.Read.All,Vulnerability.Read.All
    ```

15. If uploading reports, include `Sites.Selected` in the Graph role grant and create the site-level write grant.

   ```powershell
   ./scripts/Grant-SiteWriteAccess.ps1 -SiteId '<site-id>' -ManagedIdentityAppId '<identity-client-id>' -DisplayName 'Security Agent'
   ```

16. If sending mail, scope Exchange application RBAC to the report mailbox. Resolve any tenant-wide Graph `Mail.Send` assignment, which is additive.

   ```powershell
   ./scripts/Set-ReportMailboxSendScope.ps1 -ManagedIdentityAppId '<identity-client-id>' -ManagedIdentityObjectId '<identity-principal-id>' -Mailbox 'reports@example.com' -OutOfScopeMailbox 'outside@example.com' -ScopeName '<report-mail-scope>'
   ```

## Verify grants and allow for propagation

17. Export the Graph and Defender app assignments. Store the export outside this repo and compare it with the selected feature permissions.

   ```powershell
   ./scripts/Export-ServicePrincipalApiPermissions.ps1 -ServicePrincipalObjectId '<identity-principal-id>' -Path '<private-folder>/api-grants.csv'
   ```

18. Check Azure role assignments, the site write grant and both Exchange tests. Allow time for service-side role and policy changes, and test effective access again after deployment. An initial 403 can reflect propagation. Managed identity role claims can take around 24 hours to refresh, and Exchange caches app permissions for 30 minutes to two hours depending on usage. Restarting the app can refresh process caches. [Managed identity caching](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq), [Exchange Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)

## Set app configuration before first start

19. In the Function App's **Settings → Environment variables → App settings**, set the values for your selected path. Save and verify the identity and runtime stack. Use the [configuration reference](CONFIGURATION.md) for the full setting schema.

   | App setting | Value |
   |---|---|
   | `AgentConfiguration__TenantId` | `<tenant-id>` |
   | `AgentConfiguration__ManagedIdentityClientId` | `<identity-client-id>` |
   | `AgentConfiguration__OpenAiEndpoint` | `<azure-openai-resource-https-url>` |
   | `AgentConfiguration__DeploymentName` | `<model-deployment-name>` |
   | `BotConfiguration__AuthType` | `UserManagedIdentity` |
   | `AgentConfiguration__AuthorizedGroupId` or `AgentConfiguration__AuthorizedUserObjectIds` | The recorded group or user IDs |
   | `AzureWebJobsStorage__accountName` | `<host-storage-account>` for the default shared host and worker account |
   | `AzureWebJobsStorage__credential` | `managedidentity` |
   | `AzureWebJobsStorage__clientId` | `<identity-client-id>` |
   | `APPLICATIONINSIGHTS_CONNECTION_STRING` | The connection value set or confirmed during Function App creation |

   Set bot auth mode and model deployment explicitly. The bot inherits its ID and tenant from the agent settings when bot overrides are blank. With the identity-based host connection, remove any remaining `AzureWebJobsStorage` connection string once the deployment container uses its own identity configuration.

20. For report delivery set the SharePoint site ID, library and folder. If sending mail, set the shared mailbox, recipients and organisation domain. For example, use `AgentConfiguration__ReportSharedMailbox=reports@example.com` and `AgentConfiguration__OrganizationDomain=example.com` in a synthetic configuration. Apply the optional choices below before publishing.

### Optional features

- **Monthly KPI report.** Set `AgentConfiguration__KpiReportEnabled=false` before publishing if you do not want scheduled delivery. To enable delivery, provision its source grants and SharePoint destination and verify on-demand KPI output. [Schedule and delivery](FEATURES.md#reports)
- **Credential expiry monitor.** Grant `Application.Read.All` to run it. Choose whether to inherit report alert channels or set `none` for a channel. If omitting the monitor, set `AzureWebJobs.CredentialMonitorTimer.Disabled=true`. If enabling it, create an Azure Monitor log alert on the app or workspace for the scheduled-failure message and attach an action group. Confirm the alert can notify someone without this app's identity. [Alert queries](TROUBLESHOOTING.md#application-insights-queries)
- **Long-term search.** Configure and verify ingestion before enabling the tools. [Long-term log search](LONG-TERM-LOGS.md)
- **Teams webhooks.** Create a Teams Workflow webhook that accepts the app's unauthenticated POST. Use a Key Vault reference for the URL and confirm workflow delivery after provider acceptance. [Teams webhook setup](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)
- **Report branding and memory.** Set the organisation profile, time zone, optional base64 SVG, colours and chat memory limits as needed. To encode a logo in PowerShell, use `[Convert]::ToBase64String([IO.File]::ReadAllBytes('<logo-svg-path>'))`. The lifecycle policy affects how long idle blobs remain. [Configuration](CONFIGURATION.md)

## Publish the app

21. Sign in to Azure and select the recorded subscription. From the project folder, let Core Tools build and publish the project.

   ```powershell
   az account set --subscription '<subscription-id>'
   func azure functionapp publish '<function-app-name>'
   ```

22. In **Function App → Functions**, check the [trigger inventory](FEATURES.md#functions-and-http). The portal can show a disabled timer as disabled. Check for startup errors and verify host/storage bindings before proceeding. For automated deployment, see [Azure Pipelines](DEPLOYMENT.md).

    With SCM basic authentication disabled, publish with current Azure Functions Core
    Tools signed in through Azure CLI, or use the Flex-aware Azure Pipelines task with
    an Azure service connection. For a prebuilt ZIP, use the Azure CLI publish path.
    [Flex deployment](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to)

    ```powershell
    az functionapp deployment source config-zip --resource-group '<resource-group>' --name '<function-app-name>' --src '<package-zip>'
    ```

## Connect and install the bot

23. Create an **Azure Bot**, choose **User-Assigned Managed Identity**, and select the existing identity. In **Settings → Channels**, enable **Microsoft Teams**. In **Settings → Configuration**, set the messaging endpoint to `https://<function-app-host>/api/messages` and apply. Record the Microsoft App ID and confirm it matches the identity client ID. [Create the Azure Bot](https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/azure-bot-create-managed-identity)
24. Make an unauthenticated POST to confirm the endpoint returns HTTP 401 and logs the missing token rejection. Verify the Bot Service profile after sending a real Teams message. If the verified profile is **Bot Service Entra**, set the caller app ID filter to the verified Bot Service caller ID for this deployment, then confirm messaging again.

   ```powershell
   curl.exe -i -X POST 'https://<function-app-host>/api/messages'
   ```

25. Check Teams policies before uploading. A Teams Administrator can upload an organisational app and make it available to the test user. A tester can sideload when the assigned app setup policy allows custom app upload and app availability permits it. Catalog upload and user installation are separate actions. [Custom app policy](https://learn.microsoft.com/en-us/microsoftteams/teams-custom-app-policies-and-settings)
26. Build the ZIP with the recorded Bot ID and a new Teams App ID for the test import. Validate it in **Developer Portal → Apps → Import app**. Upload using the chosen path and install it in personal scope for the authorised test user. [Package instructions](../teams-app/README.md)

## Smoke test

27. Ask an authorised user to send a simple question such as “What can you help me investigate?” Check that the bot responds and the accepted-token and model-run logs appear. Confirm a test user outside the allowed list/group is refused.
28. When hunting is enabled, request a custom, narrow query and approve its card. Verify acknowledgement, a card update and a single result. When Intune or sign-in telemetry is enabled, ask a question using that workload and compare against known data.
29. For configured reports, generate one report, open the uploaded file in the intended library and confirm any requested email and attachment. Check that email stays within the configured domain and that mailbox scope tests still show positive and negative results.
30. For credential monitoring, run the keyed credential preview and check the Graph read and alert-table response. Where enabled, verify the next scheduled check and its alert telemetry. [Credential monitor](FEATURES.md#credential-expiry-monitor)
31. Check **Application Insights → Failures** after the smoke tests. Follow [Troubleshooting](TROUBLESHOOTING.md) for refusals or missing data.

## Remove a test deployment

For a disposable group, delete the model deployment created for the test, then delete
the group. Accounts and model deployments reused by the test remain under their
owner's control. Run the purge command only for the deleted Azure OpenAI account
created for this test. The name and associated quota can remain reserved for up to
48 hours unless you purge the account. Purge is permanent and requires
`Microsoft.CognitiveServices/locations/resourceGroups/deletedAccounts/delete`
at subscription scope, for example through subscription-scoped Cognitive Services
Contributor. Use the original account region and resource group name.
[Recover or purge an account](https://learn.microsoft.com/en-us/azure/ai-services/recover-purge-resources)
[Azure OpenAI quota](https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/quota)

```powershell
az cognitiveservices account deployment delete --subscription '<subscription-id>' --resource-group '<resource-group>' --name '<openai-account>' --deployment-name '<model-deployment>'
az group delete --subscription '<subscription-id>' --name '<resource-group>' --yes
az cognitiveservices account list-deleted --subscription '<subscription-id>' --output table
az cognitiveservices account purge --subscription '<subscription-id>' --resource-group '<resource-group>' --location '<openai-region>' --name '<openai-account>'
```

## What to do next

Review the [expected schedules](FEATURES.md#reports) and [operating costs](COSTS.md),
watch Application Insights during the initial observation period, and use the
[deployment runbook](DEPLOYMENT.md) for pipeline updates and rollback.
