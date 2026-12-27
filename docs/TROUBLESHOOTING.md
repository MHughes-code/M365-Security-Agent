# Troubleshooting

## Teams

| Symptom | Checks and action |
|---|---|
| The bot never replies | Confirm the Teams channel, exact HTTPS /api/messages endpoint, personal installation, manifest bot ID and UAMI auth settings. Send the unauthenticated POST from [Setup](SETUP.md#connect-and-install-the-bot) and expect 401. Then inspect the token profile or rejection logs for a real message. Check custom app availability and the verified caller ID if using the Bot Service Entra caller filter. |
| The user is refused | Verify the user is an enabled member in the configured tenant and authorised by object ID or group membership. Check the Graph caller roles and the group visibility configuration. Guests are refused. |
| The bot asks for a personal chat | Open a personal chat with the installed app. Check that the package declares personal scope only. |
| Card says expired or already approved | Check that the original requester acted in the same conversation within the approval window. Run a fresh proposal when the original was superseded, expired or already claimed. |
| Teams says “Something went wrong” under a card | Check for background handoff, inline fallback because the runner was full/stopping, or delivery and timeout logs. If the action was accepted, wait for an update or result before asking again. A host restart can interrupt acknowledged work. |
| Teams closes its request or model access is busy | The worker can continue within its turn budget after the inbound connection closes. Inspect the timeout and background logs. If the bot says it saved the query result, send continue or retry. For a new request use a shorter range or narrower target. |

## Permissions and incomplete data

| Symptom | Checks and action |
|---|---|
| Graph 401/403 | Check the agent identity, tenant, Graph token scope and feature app role. Verify workload entitlement and allow for propagation. |
| Defender 401/403 | Check the Defender token scope and WindowsDefenderATP app role. For a Graph Advanced Hunting call check the Graph hunting app role instead. |
| Azure OpenAI 401/403 | Verify the resource endpoint, deployment, configured Entra scope, Cognitive Services OpenAI User assignment and absence of an unintended key. |
| Storage 401/403 or startup failure | Check the host account, the worker's connection and identity, and the separate deployment container and authentication. Verify role scope, service endpoints and networking for the failing use. |
| Long-term query is refused or returns 403 | Check workspace ID, allowlist, table plan, ingestion, retention, time and scan limits, and workspace roles. Verify both query routes. [Long-term search setup](LONG-TERM-LOGS.md) |
| Hunting throttles or returns `too_expensive` | Wait as directed for throttling. For high query cost, narrow the dates and filter to the relevant device, user or other evidence. |
| Results are truncated | Ask for a count or summary and requery a smaller cohort or range. Check the hunting row/character limits and tool-specific caps. |
| A report looks empty | A failed read is not a zero. Look for an unavailable section and the corresponding Graph, Defender or Intune status. Check actual workload licence, data ingestion and app roles. [Feature behaviour](FEATURES.md#missing-data-and-permissions) |
| The report uploads to the wrong place or upload fails | Check the composite site ID, exact drive name, existing folder and the `Sites.Selected` site write grant. If the library name is missing, inspect the actual returned URL for a fallback drive. |
| Email is missing | Verify the shareable report path, sender mailbox, internal-domain allowlist and recipients. Test scoped Exchange send access in and out of scope and check transport delivery after the API accepts the send. |
| Scheduled KPI has not arrived | Check enablement, local month boundary, SharePoint upload and any required mail delivery. Inspect `KpiSnapshots` and month-end/first-day traces. The timer's daily check does not imply daily reports. |

Use [Permissions](PERMISSIONS.md) for the exact resource roles and
[Configuration](CONFIGURATION.md) for settings.

## Application Insights queries

Run these in Application Insights **Logs** where the table is `traces`.
From the linked workspace use `AppTraces` and its `TimeGenerated`,
`Message`, and `Properties` columns in place of `timestamp`, `message`,
and `customDimensions`. Verify the telemetry connection and configured
log levels if expected rows are missing. The host timeout and sampling
settings are described in [Operating costs](COSTS.md).

```kusto
traces
| where timestamp > ago(1d)
| where message startswith "Bot request rejected:"
    or message startswith "Bot token profile:"
    or message startswith "Card action handed to background after"
    or message startswith "Background card action ran inline:"
| project timestamp, message, customDimensions
```

```kusto
traces
| where timestamp > ago(1d)
| where message startswith "Agent run finished:"
| project timestamp, message, customDimensions
```

```kusto
traces
| where timestamp > ago(1d)
| where message startswith "Scheduled credential check failed:"
    or message startswith "Credential check:"
    or message startswith "Scheduled KPI report upload failed"
    or message startswith "Scheduled KPI report email failed"
| project timestamp, message, customDimensions
```

For the credential failure alert, filter to the scheduled credential failure
prefix and the target application. Send a test notification through the action
group to verify independent delivery.
