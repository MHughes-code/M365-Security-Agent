# Outbound API permissions

These are application permissions for the app's runtime calls. Owner scripts use delegated
administrator sessions. Paths below are relative to the configured Graph or Defender base URL.

## Microsoft Graph

| Method and path | Calling service and feature | Least application permission | Notes |
|---|---|---|---|
| `GET /users` | `GraphApiService.ResolveUserAsync` | `User.Read.All` | [User lookup][users]. |
| `GET /users` | `GraphApiService.GetGuestUsersWithCancellationAsync`, guest tool and external access report | `User.Read.All` and `AuditLog.Read.All` for `signInActivity` | The primary request also requires Entra ID P1 or P2. After HTTP 400 or 403, the service restarts the paged list with guest state fields only using `User.Read.All`. [List users][users]. |
| `GET /users/{id}` | `GraphApiService.GetGuestUserDetailsAsync` | `User.Read.All` and `AuditLog.Read.All` | Selects `signInActivity`, which also requires Entra ID P1 or P2. [Get user][user] · [User properties][user-properties]. |
| `GET /users/{id}` | `GraphCallerDirectory`, caller identity and authorization | `User.Read.All` | Reads account status, user type and contact fields. [Get user][user]. |
| `POST /users/{id}/checkMemberGroups` | `GraphCallerDirectory`, optional allowed-group check | `User.ReadBasic.All` and `GroupMember.Read.All` | The existing `User.Read.All` grant covers the user side. Hidden membership additionally requires `Member.Read.Hidden`. [Check group membership][groups]. |
| `GET /identityProtection/riskDetections` | `GraphApiService.GetRiskDetectionsAsync` | `IdentityRiskEvent.Read.All` | [List risk detections][risk]. |
| `GET /auditLogs/signIns` | `GraphApiService.GetRiskySignInsAsync` | `AuditLog.Read.All` | [List sign-ins][signins]. |
| `GET /security/incidents` | Incident tool and paged monthly KPI incident counts | `SecurityIncident.Read.All` | [List incidents][incidents]. |
| `GET /security/secureScores` | Monthly KPI Secure Score and peer benchmark | `SecurityEvents.Read.All` | [List Secure Scores][secure-scores]. |
| `POST /security/runHuntingQuery` | `AdvancedHuntingService`, template hunting, approved hunting and report queries | `ThreatHunting.Read.All` | Uses the Graph resource and scope. [Run hunting query][hunting]. |
| `GET /applications` | `GraphCredentialSource`, expiry tool and credential monitor | `Application.Read.All` | Selects credential metadata. Paging and bounded retries use the same permission. [List applications][applications]. |
| `GET /servicePrincipals` | `GraphCredentialSource`, expiry tool and credential monitor | `Application.Read.All` | Selects credential metadata and service principal type. Paging and bounded retries use the same permission. [List service principals][principals]. |
| `GET /deviceManagement/managedDevices` | `IntuneService`, compliance summary, noncompliant devices, device details, devices by user, stale devices, and inventory for the coverage tool and devices report | `DeviceManagementManagedDevices.Read.All` | Summary and report inventory follow `@odata.nextLink`. [List managed devices][devices]. |
| `GET /deviceManagement/deviceCompliancePolicies` | `IntuneService.GetCompliancePoliciesAsync` | `DeviceManagementConfiguration.Read.All` | [List compliance policies][policies]. |
| `GET /deviceManagement/deviceConfigurations` | `IntuneService.GetWindowsUpdateRingsAsync` | `DeviceManagementConfiguration.Read.All` | Both the type-filtered request and the unfiltered fallback. [List configurations][configurations]. |
| `GET /deviceManagement/softwareUpdateStatusSummary` | `IntuneService.GetWindowsUpdateStatusAsync` | `DeviceManagementConfiguration.Read.All` | [Get software update status summary][update-status]. |
| `GET /sites/{siteId}/drives` | `SharePointService.UploadReportAsync`, report library lookup | `Sites.Selected` with the target site's write grant | The general [List Drives][drives] table lists `Files.Read.All` for unscoped application access. Verify lookup with the configured site grant. [Selected permissions][selected]. |
| `PUT /drives/{driveId}/root:/{path}:/content` | `SharePointService.UploadReportAsync`, report file upload | `Sites.Selected` with the target site's write grant | The general [Upload file][upload] table lists `Files.ReadWrite.All` for unscoped access. Verify upload using only the site grant. [Selected permissions][selected]. |
| `POST /users/{mailbox}/sendMail` | `EmailService`, scheduled and on-demand reports and credential alerts | Scoped Exchange `Application Mail.Send` | The managed identity uses Exchange application RBAC scoped to the shared report mailbox. [Send mail][sendmail] · [Exchange RBAC][exchange]. |

### Managed identity Graph application permissions

- `Application.Read.All`
- `AuditLog.Read.All`
- `DeviceManagementConfiguration.Read.All`
- `DeviceManagementManagedDevices.Read.All`
- `GroupMember.Read.All` when using the caller group check
- `IdentityRiskEvent.Read.All`
- `SecurityIncident.Read.All`
- `SecurityEvents.Read.All`
- `Sites.Selected` with the report site's write grant
- `ThreatHunting.Read.All`
- `User.Read.All`

If the configured authorization group hides its membership, confirm that behavior with the
owner before granting `Member.Read.Hidden`. Configure report and credential alert mail with
Exchange RBAC. The SharePoint report's source data comes from Graph user lookups and hunting.

## Defender for Endpoint

| Method and path | Calling service and feature | Least application permission | Notes |
|---|---|---|---|
| `GET /machines` | `DefenderApiService.GetMachinesAsync` for the vulnerable machines tool and `GetAllMachinesWithCancellationAsync` for paged inventory for the coverage tool and devices report | `Machine.Read.All` | [List machines][machines]. |
| `GET /machines/{machineId}/vulnerabilities` | `DefenderApiService.GetMachineVulnerabilitiesAsync` and machine vulnerabilities tool | `Vulnerability.Read.All` | [Get discovered vulnerabilities][vulnerabilities]. |
| `GET /recommendations` | `DefenderApiService.GetRecommendationsAsync` for the security recommendations tool and `GetTopRecommendationsWithCancellationAsync` for the top fixes section of the devices report | `SecurityRecommendation.Read.All` | [Get security recommendations][recommendations]. |

### Managed identity Defender application permissions (WindowsDefenderATP)

- `Machine.Read.All`
- `SecurityRecommendation.Read.All`
- `Vulnerability.Read.All`

The scheduled report and credential monitor can also POST to configured Teams webhook URLs. Those calls need no Graph or Defender application permission.

## Azure runtime roles

| Scope | Runtime grant | Used for |
|---|---|---|
| Host storage account | Storage Blob Data Owner | Functions host metadata and timer locks. Also covers app state blobs on the same account. |
| Worker blob operations | Covered by host Storage Blob Data Owner in shared setup | Create the state container and read, write and delete state blobs. Storage Blob Data Contributor covers these operations at the blob account if assigning worker access separately. Both host and worker read the shared storage settings. |
| Worker table account | Storage Table Data Contributor | Create and use CredentialAlerts and KpiSnapshots. |
| Separate Flex deployment storage account | Storage Blob Data Contributor | Deployment package access using the attached identity. |
| Azure OpenAI resource | Cognitive Services OpenAI User | Inference on the configured Responses deployment. |
| Optional Log Analytics workspace | Log Analytics Data Reader at workspace scope | Long-term search through `/query` and `/search`, including `Usage` reads through `/query`. If `/search` returns HTTP 403, use workspace-scoped **Log Analytics Reader** as the documented fallback. [Long-term log search](LONG-TERM-LOGS.md) |
| Optional RBAC-enabled Key Vault | Key Vault Secrets User | Read configured secrets. Use secret Get for access policy vaults. |
| Optional Entra-enabled Application Insights | Monitoring Metrics Publisher | Authenticate telemetry ingestion. |

See [storage setup](SETUP.md#provision-storage) and [Flex deployment storage](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#configure-deployment-settings).

## Azure Monitor Logs

For optional long-term log search, assign **Log Analytics Data Reader** to the agent's managed identity at the Log Analytics workspace scope. The agent uses `POST /v1/workspaces/{id}/query` for Analytics tables and `Usage`, and `POST /v1/workspaces/{id}/search` for configured data lake tables. The Logs API token scope is `https://api.loganalytics.io/.default`.

See the [long-term log search deployment steps](LONG-TERM-LOGS.md) for verifying `/search` access.

For the app-registration path, see [Migration](UPGRADING-FROM-APP-REGISTRATION.md).

## Verifying effective grants

Run [Export-ServicePrincipalApiPermissions.ps1](../scripts/Export-ServicePrincipalApiPermissions.ps1)
with each relevant enterprise application's service principal object ID. Keep the exports
outside the repository. Compare the resource and role value columns to this inventory and the
deployment's enabled features. The existing code has no call requiring `Directory.Read.All`
with the narrower directory roles above. It has no call to the Microsoft Threat Protection
hunting endpoint, so an effective `AdvancedHunting.Read.All` grant on that resource is a
removal candidate. Actual grants depend on the tenant export.

For the managed identity, also verify the site grant and Exchange in-scope and out-of-scope
mailbox access. The CSV records Entra app roles. Site-level grants and Exchange RBAC
assignments are checked separately. See [Setup](SETUP.md#verify-grants-and-allow-for-propagation).

[users]: https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0
[user]: https://learn.microsoft.com/graph/api/user-get?view=graph-rest-1.0
[user-properties]: https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0
[groups]: https://learn.microsoft.com/graph/api/directoryobject-checkmembergroups?view=graph-rest-1.0
[risk]: https://learn.microsoft.com/graph/api/riskdetection-list?view=graph-rest-1.0
[signins]: https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0
[incidents]: https://learn.microsoft.com/graph/api/security-list-incidents?view=graph-rest-1.0
[secure-scores]: https://learn.microsoft.com/graph/api/security-list-securescores?view=graph-rest-1.0
[hunting]: https://learn.microsoft.com/graph/api/security-security-runhuntingquery?view=graph-rest-1.0
[applications]: https://learn.microsoft.com/graph/api/application-list?view=graph-rest-1.0
[principals]: https://learn.microsoft.com/graph/api/serviceprincipal-list?view=graph-rest-1.0
[devices]: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0
[policies]: https://learn.microsoft.com/graph/api/intune-deviceconfig-devicecompliancepolicy-list?view=graph-rest-1.0
[configurations]: https://learn.microsoft.com/graph/api/intune-deviceconfig-deviceconfiguration-list?view=graph-rest-1.0
[update-status]: https://learn.microsoft.com/graph/api/intune-deviceconfig-softwareupdatestatussummary-get?view=graph-rest-1.0
[drives]: https://learn.microsoft.com/graph/api/drive-list?view=graph-rest-1.0
[upload]: https://learn.microsoft.com/graph/api/driveitem-put-content?view=graph-rest-1.0
[selected]: https://learn.microsoft.com/graph/permissions-selected-overview
[sendmail]: https://learn.microsoft.com/graph/api/user-sendmail?view=graph-rest-1.0
[exchange]: https://learn.microsoft.com/exchange/permissions-exo/application-rbac
[machines]: https://learn.microsoft.com/defender-endpoint/api/get-machines
[vulnerabilities]: https://learn.microsoft.com/defender-endpoint/api/get-discovered-vulnerabilities
[recommendations]: https://learn.microsoft.com/defender-endpoint/api/get-all-recommendations
