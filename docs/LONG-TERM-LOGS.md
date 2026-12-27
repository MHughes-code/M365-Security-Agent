# Long-term log search

Enable this optional feature to query historical telemetry in Azure Monitor
Logs or workspace-only sources such as Entra and Intune diagnostic logs.
Custom searches require approval. The app queries one allowlisted table per
proposal and does not create search jobs.

1. Select a Log Analytics workspace and configure its sources. Check actual
   table names, table plans and retention before setting the app allowlist.
   As a starting point, keep Entra audit/sign-in and Intune audit data needed
   for investigations. Keep Defender cloud, device, identity and email
   tables according to your investigation needs and ingestion costs. Map
   the [default table lists](CONFIGURATION.md#long-term-log-search) to the
   tables that actually receive data. Keep only supported Auxiliary/Lake
   tables in the lake subset. Check the workspace's data availability rather
   than assuming the default list provisions anything.
2. Assign **Log Analytics Data Reader** at the workspace scope. Check
   access to the intended tables and `Usage`.

   ```powershell
   az role assignment create --assignee-object-id '<identity-principal-id>' --assignee-principal-type ServicePrincipal --role 'Log Analytics Data Reader' --scope '<workspace-resource-id>'
   ```

3. Copy **Workspace ID** (the GUID) from **Log Analytics workspace → Overview**
   into `AgentConfiguration__LongTermLogWorkspaceId`. Set the allowlist and
   lake subset. Set the collection start date if known. Review window and
   estimated scan caps in [Configuration](CONFIGURATION.md#long-term-log-search).
4. Ask “Who was added to an admin role in the last 60 days?” when `AuditLogs`
   contains known events. Review the table and date range and approve the
   proposal. Ask for a small query over a known lake table and check the
   returned data. If the lake route returns 403 after propagation, verify
   table and workspace permissions, then retry with workspace-scoped
   **Log Analytics Reader** if needed. [Log Analytics access](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access).

The agent uses the query route for Analytics and Usage data and the search
route for configured lake tables. Availability depends on table plan and
retention. Data accessible only through search jobs is outside this feature.
The approval card scan estimate uses recent `Usage` data, can be unknown,
and is not the eventual bill. Unknown-volume requests are limited to 31 days.
Some schema lookups incur a scan charge. Review actual billed scans in the
workspace and see [Operating costs](COSTS.md). [Azure Monitor Logs REST API](https://learn.microsoft.com/en-us/azure/azure-monitor/azure-monitor-rest-api-index).
