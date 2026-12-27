# Security and privacy

## Data flows

| Destination | Data and purpose |
|---|---|
| Microsoft Entra ID | Application authentication and channel token metadata. The identity obtains tokens for the configured services. |
| Azure Bot Service and Teams | Incoming activities, conversation and sender identifiers, outgoing answers, approval cards and card updates. |
| Azure OpenAI Responses API | System instructions, the current question, saved turns, caller context (display name, UPN and internal email when available), tool parameters and results. Results can include sign-in details, user and device names, email metadata, file names, sharing evidence and credential expiry metadata. |
| Microsoft Graph, Defender for Endpoint and Intune | Directory and workload queries. Graph also reads Defender XDR hunting data, uploads report files and requests mail delivery. |
| SharePoint Online and Exchange Online | HTML report files, report messages and attachments, or credential alert digests. |
| Azure Blob Storage and Table Storage | Application and host state. A separate Flex deployment container stores the code package. |
| Application Insights and Azure Monitor | Invocation and application telemetry. When enabled, the agent also queries allowlisted Log Analytics tables, their schemas and usage data. |
| Configured Teams webhooks | Scheduled report links and credential alert messages. The URL grants access to the configured workflow trigger. |
| Optional Azure Key Vault | Reads configured secrets through the platform's app setting references or the application's explicit secret lookups. |

The Responses client sets `StoredOutputEnabled = false` (`store: false`) to
disable stored response objects for the request. Review the configured model's
deployment type and geography for processing location, and Microsoft's data
handling and abuse monitoring terms for service retention. [Azure OpenAI data,
privacy and security](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy).

## Data at rest

- `agent-state` stores approval proposals, card resolution markers, saved
  continuations including query results, and Teams memory with recent questions
  and delivered answers. Approvals and saved continuations are usable for 60
  minutes. Use the blob lifecycle rule for physical cleanup. Memory reset and
  the next read after idle expiry overwrite saved turns with an empty document.
  An idle chat can retain its blob until cleanup. Check retention with soft
  deletion and versioning enabled.
- `CredentialAlerts` tracks alert history and removes entries that leave the
  monitoring window or otherwise cease to qualify. `KpiSnapshots` stores
  delivered monthly KPI snapshots. Apply your storage retention controls.
- Uploaded reports and delivered email follow the site's and mailbox's
  retention rules.
- Application logging omits full Teams message bodies and records message
  length, structured caller and conversation fields, tool names, token totals
  and diagnostic outcomes. Review the resulting telemetry and its access,
  sampling and retention. Treat identifiers as sensitive data.

## Access and operational controls

- Use the user-assigned managed identity for Teams and outbound APIs. Grant
  only the scoped writes and feature-specific reads in [Permissions](PERMISSIONS.md).
  Tenant-wide directory and security reads remain sensitive. Recheck the
  authorised group and the app's Teams availability regularly.
- The bot checks same-tenant membership, enabled accounts and the configured
  user list or group. It refuses guests and handles personal chats. Keep the
  Azure Bot endpoint's bearer validation reachable over HTTPS.
- Custom hunting and long-term proposals require explicit approval. Teams
  approvals bind to the requester and conversation. Function-key endpoints
  have no Teams caller context. Treat function and host keys as privileged
  credentials and grant access only to suitable operators.
- Use Key Vault references for webhook URLs. Apply the state container's
  lifecycle rule and configure an independent failure alert if credential
  monitoring is enabled. [Setup](SETUP.md)
- Treat model answers as investigation leads. The model can make mistakes and
  can read attacker-controlled text in fields such as email subjects, URLs and
  file names. Inspect proposed queries and verify material findings against
  the underlying service before acting.
