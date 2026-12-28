# Configuration

## Bicep-managed settings

The [Bicep setup in Option A](SETUP.md) applies
the tenant, managed identity client ID, Azure OpenAI endpoint and deployment, bot auth
mode, identity-based host storage, and Application Insights connection on every run.
It also applies the Application Insights authentication string and long-term log-search
workspace GUID when their respective options are configured.

Only the first run writes the schedule defaults, nonblank authorised group, time zone,
report destination and mail parameters, and `extraAppSettings`. The credential monitor
and scheduled reports start disabled and KPI delivery is off. Edit these settings on
the app thereafter. Reruns add or update managed keys and retain every other setting.
If you turn off an optional managed integration after enabling it, remove its app
setting explicitly. `extraAppSettings` accepts nonblank string values and excludes
managed keys and prefixes `AzureWebJobsStorage`, `APPLICATIONINSIGHTS_`, `FUNCTIONS_`
and `WEBSITE_`.

Use double underscores in Azure, for example `AgentConfiguration__TenantId`. The local template uses a colon, for example `AgentConfiguration:TenantId`. Template samples and effective fallback values are distinct from code defaults.

Malformed typed values such as a nonnumeric integer or an invalid Boolean can fail binding at startup. Range fallbacks apply after successful binding. Store secret values securely, for example using [Key Vault references](https://learn.microsoft.com/en-us/azure/app-service/app-service-key-vault-references). Use [Setup](SETUP.md) to configure the required settings for each feature.

## Identity and authentication

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__TenantId` | Empty | Teams | Nonempty tenant GUID for caller authorisation and the bot tenant fallback. |
| `AgentConfiguration__ManagedIdentityClientId` | Empty | Managed identity | Nonempty client GUID of the attached user-assigned identity. Blank selects legacy client credentials for outbound APIs. |

## Azure OpenAI

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__OpenAiEndpoint` | Empty | Yes | HTTPS resource URL. The app normalises the resource root, /openai or /openai/v1 to /openai/v1. Queries, fragments and embedded credentials are refused. |
| `AgentConfiguration__DeploymentName` | `gpt-41-mini-security-agent` | Yes for setup | Set to the exact name of the provisioned Responses-compatible deployment. |
| `AgentConfiguration__OpenAiTokenScope` | `https://cognitiveservices.azure.com/.default` | Optional | Scope for Azure OpenAI Entra authentication. |
| `AgentConfiguration__Temperature` | Unset | Optional | Leave unset for reasoning deployments that do not support this option. Set `0.1` on compatible chat deployments to reproduce the previous value. |
| `AgentConfiguration__ReasoningEffort` | Empty | Optional | Blank uses the deployment default. The worker recognises none, minimal, low, medium, high, xhigh and max, ignoring others with a warning. Check support on the deployed model. |

## Teams bot

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `BotConfiguration__AuthType` | `ClientSecret` | Managed identity | ClientSecret or UserManagedIdentity, case-insensitive. Blank uses ClientSecret. Other values fail startup. |
| `BotConfiguration__MicrosoftAppId` | Empty | Optional | Nonempty GUID after resolution. Inherits the identity client ID in managed-identity mode or the agent client ID in client-secret mode. |
| `BotConfiguration__MicrosoftAppTenantId` | Empty | Optional | Nonempty GUID after resolution. Inherits the agent tenant ID. |
| `BotConfiguration__AllowedCallerAppIds` | Empty | Optional | Comma-separated nonempty application GUIDs. Malformed entries fail startup. An empty list adds no caller app-ID filter to the Bot Service Entra profile. |
| `BotConfiguration__AllowedServiceUrlHosts` | Empty list | Optional | When blank, resolution supplies smba.trafficmanager.net,*.botframework.com. Use comma-separated hosts and a leading *. for subdomains. Service URLs must use HTTPS. |

## Access control

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__AuthorizedUserObjectIds` | Empty | One caller rule for Teams | Comma- or semicolon-separated Entra user object IDs. |
| `AgentConfiguration__AuthorizedGroupId` | Empty | One caller rule for Teams | Entra group object ID. An empty user list and group deny Teams access. Use visible membership. |

## Organisation and time zone

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__OrganizationDomain` | Empty | Report email | Used to classify internal addresses and restrict mail to the domain and subdomains. Normalised to lowercase with an optional leading @ removed. Invalid values are treated as unset. |
| `AgentConfiguration__OrganizationName` | Empty | Optional | Full organisation display name. The display falls back to the agent display name, which uses the short name if configured. |
| `AgentConfiguration__OrganizationShortName` | Empty | Optional | Short report and agent branding name. Falls back to the full name for branding. |
| `AgentConfiguration__TimeZoneId` | `UTC` | Optional | Time zone for displayed dates. Invalid values fall back to UTC. |
| `AgentConfiguration__TimeZoneLabelStandard` | Empty | Optional | Standard-time label. Defaults to the UTC offset label. |
| `AgentConfiguration__TimeZoneLabelDaylight` | Empty | Optional | Daylight-time label. Defaults to the UTC offset label. |

## Reports

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__ReportSharePointSiteId` | Empty | Report upload | Composite Graph site ID. Blank skips upload. |
| `AgentConfiguration__ReportDocumentLibrary` | `Documents` | Optional | Named drive. If unavailable, the upload may use the first drive returned by Graph. |
| `AgentConfiguration__ReportFolderPath` | Empty | Optional | Existing folder relative to the library root. Blank uses the root. |
| `AgentConfiguration__ReportSharedMailbox` | Empty | Email | Sender mailbox with the configured application send scope. |
| `AgentConfiguration__ReportRecipients` | Empty | Optional | Comma-separated default report recipients. |
| `AgentConfiguration__ReportTeamsWebhookUrl` | Empty | Optional | Secret. Optional report webhook and fallback for credential alert webhook. |
| `AgentConfiguration__ReportGuestInactiveDays` | `90` | Optional | Guest inactivity threshold. Values below one fall back to the default. |
| `AgentConfiguration__ReportGuestInvitationPendingDays` | `30` | Optional | Pending guest invitation threshold. Values below one fall back to the default. |

## KPI report

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__KpiReportEnabled` | `true` | Optional | Controls scheduled delivery. On-demand KPI reports remain available when false. |
| `AgentConfiguration__KpiPatchTargetPercent` | `95` | Optional | Windows patch compliance target from 1 to 100. Invalid values use the code default. |
| `AgentConfiguration__KpiCoverageTargetPercent` | `100` | Optional | Endpoint protection coverage target from 1 to 100. Invalid values use the code default. |
| `AgentConfiguration__KpiExcludedUpdateIds` | Empty | Optional | Comma-separated update IDs for configured false positives. Use digits with an optional `KB` prefix. |

## Credential monitor

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__CredentialAlertThresholdDays` | `30,14,7` | Optional | Comma-separated integers from 1 through Int32.MaxValue minus one. Invalid entries are ignored. Uses 30,14,7 if none are valid. |
| `AgentConfiguration__CredentialAlertRecipients` | Empty | Optional | Falls back to report recipients. Use `none` to disable email alerts. |
| `AgentConfiguration__CredentialAlertTeamsWebhookUrl` | Empty | Optional | Secret. Blank inherits the report webhook. Use none to disable. Requires an absolute HTTPS URL without user info. |
| `AgentConfiguration__CredentialMonitorExcludedAppIds` | Empty | Optional | Comma-separated app client IDs excluded from credential monitoring and the bot credential tool. |

## Hunting and limits

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__GraphBaseUrl` | `https://graph.microsoft.com/v1.0` | Optional | Graph API endpoint. |
| `AgentConfiguration__GraphScope` | `https://graph.microsoft.com/.default` | Optional | Graph token scope. |
| `AgentConfiguration__DefenderBaseUrl` | `https://api.securitycenter.microsoft.com/api` | Optional | Defender for Endpoint API endpoint. |
| `AgentConfiguration__DefenderScope` | `https://api.securitycenter.microsoft.com/.default` | Optional | Defender token scope. |
| `AgentConfiguration__MaxAgentIterations` | `15` | Optional | Model loop iteration limit. |
| `AgentConfiguration__MaxHuntingResults` | `500` | Optional | Row cap when packaging hunting query results for the model. Negative values become zero. Individual query templates and report queries have separate limits. |
| `AgentConfiguration__MaxHuntingResultChars` | `60000` | Optional | Character budget when packaging hunting results for the model. The effective floor is 2. |
| `AgentConfiguration__HuntingTimeoutSeconds` | `180` | Optional | Advanced Hunting request deadline in seconds, with an effective floor of 1. |
| `AgentConfiguration__BotTurnTimeoutSeconds` | `300` | Optional | Teams turn budget. Values below 30 use 300, values above 4,294,967 use that maximum, and either adjustment logs a warning. Nonnumeric settings fail binding. |

## Long-term log search

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__LongTermLogWorkspaceId` | Empty | Optional | Workspace GUID. Blank or invalid disables both long-term tools. |
| `AgentConfiguration__LongTermLogTables` | `AuditLogs,SigninLogs,AADNonInteractiveUserSignInLogs,AADServicePrincipalSignInLogs,AADManagedIdentitySignInLogs,MicrosoftGraphActivityLogs,IntuneAuditLogs,CloudAppEvents,DeviceEvents,DeviceFileEvents,DeviceLogonEvents,EmailEvents,EmailUrlInfo,UrlClickEvents,IdentityLogonEvents` | Optional | Comma-separated allowlist. Invalid table identifiers are ignored. |
| `AgentConfiguration__LongTermLogLakeTables` | `AADNonInteractiveUserSignInLogs,MicrosoftGraphActivityLogs,CloudAppEvents,DeviceEvents,DeviceFileEvents,DeviceLogonEvents,EmailEvents,EmailUrlInfo,UrlClickEvents` | Optional | Allowlisted tables sent to the Logs search endpoint. Entries outside the main allowlist are ignored. |
| `AgentConfiguration__LongTermLogDataStartDate` | Empty | Optional | Collection start date in yyyy-MM-dd format. Invalid values are treated as unset. |
| `AgentConfiguration__LongTermLogMaxWindowDays` | `366` | Optional | Integer 1–366. Invalid values use 366. |
| `AgentConfiguration__LongTermLogMaxScanGb` | `25` | Optional | Integer 1–1000. Invalid values use 25. Unknown-volume requests are capped at 31 days. |

## Conversation memory

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__ConversationMemoryTurns` | `10` | Optional | Completed turns kept per Teams personal chat. `0` turns memory off. Values outside 0–50 use the default and log a warning. |
| `AgentConfiguration__ConversationMemoryMaxChars` | `40000` | Optional | Saved question and answer character budget per chat. Values below 12,000 use the default and log a warning. |
| `AgentConfiguration__ConversationMemoryIdleMinutes` | `720` | Optional | Minutes before Teams chat memory is treated as empty on the next question. Values below 10 use the default and log a warning. |

## Report branding

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__ReportLogoSvgBase64` | Empty | Optional | Base64-shaped text for the SVG logo. The worker validates the character pattern only. Unset or rejected text uses a heading. |
| `AgentConfiguration__ReportPrimaryColor` | `#1f4e79` | Optional | Primary report colour. Accepts six-digit hex with a leading #. Invalid values use the code default. |
| `AgentConfiguration__ReportPrimaryDarkColor` | `#163a5a` | Optional | Dark report header gradient colour. Accepts six-digit hex with a leading #. Invalid values use the code default. |
| `AgentConfiguration__ReportPrimaryLightColor` | `#e8eef5` | Optional | Light report background colour. Accepts six-digit hex with a leading #. Invalid values use the code default. |
| `AgentConfiguration__ReportAccentColor` | `#2e7d32` | Optional | Positive status colour. Accepts six-digit hex with a leading #. Invalid values use the code default. |
| `AgentConfiguration__ReportAccentLightColor` | `#e8f5e9` | Optional | Light positive status background colour. Accepts six-digit hex with a leading #. Invalid values use the code default. |

## Worker storage

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AzureWebJobsStorage` | Unset | Conditional | Secret connection string. Takes precedence for worker blob and table clients. With no relevant settings the worker uses the local emulator. |
| `AzureWebJobsStorage__accountName` | Unset | Conditional | Derives public-cloud service URLs. Use 3–24 lowercase letters or digits. Without it, supply both worker service endpoints. |
| `AzureWebJobsStorage__blobServiceUri` | Unset | Conditional | Absolute HTTPS blob service endpoint. Overrides the derived worker blob endpoint. |
| `AzureWebJobsStorage__tableServiceUri` | Unset | Conditional | Absolute HTTPS table service endpoint. Overrides the derived worker table endpoint. |
| `AzureWebJobsStorage__clientId` | Unset | Explicit UAMI selection | Nonempty client GUID. The worker falls back to the agent managed identity, then DefaultAzureCredential. |
| `AzureWebJobsStorage__managedIdentityResourceId` | Unset | Unsupported by worker | A nonblank value fails on the worker identity-based path. Use the client ID. |

## Key Vault

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `KeyVaultUri` | Empty | Optional | Vault URI for explicit application secret lookups. Platform Key Vault references do not require this setting. |
| `KeyVault__ClientSecretName` | `SecurityAgent-ClientSecret` | Optional | Vault secret name for legacy credentials when needed. |
| `KeyVault__OpenAiKeyName` | Empty | Optional | Optional vault secret name. A nonblank value read from the vault overrides the configured OpenAI key. |

## Legacy app registration

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AgentConfiguration__ClientId` | Empty | Legacy agent | Legacy agent app registration ID. |
| `AgentConfiguration__ClientSecret` | Empty | Legacy agent | Secret. May be supplied through an Azure Key Vault lookup. |
| `AgentConfiguration__OpenAiApiKey` | Empty | Legacy agent | Secret. A nonblank key takes precedence, including one supplied by Key Vault. Leave both key sources unset for Entra authentication. |
| `BotConfiguration__MicrosoftAppPassword` | Empty | Legacy bot | Secret. Inherits the agent client secret in client-secret mode. Ignored in managed-identity mode. |

## Host and platform settings

The host uses the shared connection keys in [Worker storage](#worker-storage) plus the host-specific keys below. Configure the Flex deployment container and its authentication in deployment settings. Leave the host on UTC.

| Setting | Code default | Required? | Effective behaviour |
|---|---|---|---|
| `AzureWebJobsStorage__credential` | Platform default | UAMI host storage | Set managedidentity for the Functions host. The worker selects its own credential. |
| `AzureWebJobsStorage__queueServiceUri` | Unset | When required by host setup | Explicit host queue service endpoint. This project has no queue trigger or worker queue client. |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Unset | Application Insights | Set during app provisioning to route telemetry to Application Insights. |
| `APPLICATIONINSIGHTS_AUTHENTICATION_STRING` | Unset | Entra ingestion | Select the telemetry identity and grant it Monitoring Metrics Publisher. |
| `FUNCTIONS_WORKER_RUNTIME` | Unset | Local tooling | Use dotnet-isolated locally. Flex chooses the worker through the app runtime stack. |
| `AzureWebJobs.CredentialMonitorTimer.Disabled` | Unset | Conditional | Set true to disable the scheduled trigger. The HTTP and Teams credential checks are separate. |
