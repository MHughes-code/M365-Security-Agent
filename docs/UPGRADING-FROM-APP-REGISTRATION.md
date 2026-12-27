# Migrate from an app registration

Use this procedure when a deployment uses an app registration and client secret. For a new deployment follow [Setup](SETUP.md). Choose an observation period and agree on the results required before revoking grants or deleting credentials.

## Legacy setup reference

For deployments that cannot use Azure managed identity, create a single-tenant Entra app registration with a client secret. Grant and admin-consent the application roles needed by the enabled features in the [permission inventory](PERMISSIONS.md). Use the legacy Graph `Mail.Send` grant for report and credential alert email and grant SharePoint access for the report destination. Set the agent tenant ID, application client ID and secret, plus the Azure OpenAI endpoint, deployment name and API key. Keep the identity client ID empty. Store secrets in Key Vault when available. Use a storage connection string if identity-based storage is unavailable. For a client-secret bot, select ClientSecret. If the bot uses a different registration, set its app ID, tenant ID and secret explicitly.


Graph Mail.Send is tenant-wide for a legacy registration. Use scoped Exchange RBAC after migration. Keep the legacy registration while bot or API calls still rely on its credentials. Keep the old SharePoint grant until the selected-site write grant is verified.

## Managed identity migration

### Phase A — prepare

Keep a secure record of your current settings, including their values, before changing them.
The owner scripts require PowerShell 7, the applicable Microsoft Graph PowerShell modules,
and Exchange Online PowerShell for the mailbox step. Use `-WhatIf` to preview changes.

1. Run [Export-ServicePrincipalApiPermissions.ps1](../scripts/Export-ServicePrincipalApiPermissions.ps1)
   for the legacy enterprise application's object ID. Keep the CSV outside this repository.
2. Create a user-assigned managed identity in the Function App's resource group and region.
   Record its client ID and object (principal) ID. Attach it under **Function App → Identity → User assigned**.
3. Run [Grant-ManagedIdentityApiPermissions.ps1](../scripts/Grant-ManagedIdentityApiPermissions.ps1)
   with the Graph and WindowsDefenderATP roles in the [permission inventory](PERMISSIONS.md).
   Include the Microsoft Graph application role `SecurityEvents.Read.All` for Secure Score.
4. Run [Grant-SiteWriteAccess.ps1](../scripts/Grant-SiteWriteAccess.ps1) for the report site.
   The delegated operator must have admin-consented `Sites.FullControl.All`, the SharePoint
   Administrator role or higher, and membership in the target site.
5. Run [Set-ReportMailboxSendScope.ps1](../scripts/Set-ReportMailboxSendScope.ps1) for the
   configured shared report mailbox and a second mailbox outside the scope. Resolve any
   warning about a tenant-wide Graph `Mail.Send` grant and verify both authorization results.
6. Assign **Cognitive Services OpenAI User** on the OpenAI resource. Assign **Storage Blob Data
   Owner** and **Storage Table Data Contributor** on the
   Function App's storage account. Assign **Storage Blob Data Contributor** on a separate deployment-package account. Grant **Key Vault Secrets User** on an RBAC-enabled vault, or
   grant **Get** for secrets through the vault access policy.

Preparation leaves the running app on its current credentials. After any grant, allow up
to 30 minutes before initial troubleshooting. A restart clears worker-side caches. Azure's
managed identity token cache can retain earlier role claims for longer, potentially up to
24 hours. [Microsoft managed identity guidance](https://learn.microsoft.com/azure/app-service/overview-managed-identity)

### Smoke tests

Run after each phase.

1. Ask for your own sign-ins to verify caller lookup and Graph hunting.
2. Ask for security recommendations and confirm the Defender API call succeeded.
3. Generate both the devices and SharePoint reports with email delivery. Confirm that each
   email arrives and that its SharePoint link opens the uploaded file.
4. Approve an Advanced Hunting question that requests approval. Verify that the pending
   approval was saved and retrieved from blob storage and that the approved query completed.
5. Call `POST /api/credential-check?dryRun=true` with a function key. Confirm the dry-run
   result indicates successful Graph and alert-table reads.

### Phase B — Graph, Defender and Key Vault

Set `AgentConfiguration__ManagedIdentityClientId` to the identity's client ID. Apply, wait
for permissions, and run the smoke tests. Both report drive lookup and upload should succeed
using only the site grant. To roll back, restore the prior identity setting or delete it if
it was previously absent.

### Phase C — Azure OpenAI

Remove `KeyVault__OpenAiKeyName` and `AgentConfiguration__OpenAiApiKey` wherever configured.
Run the smoke tests and verify that the model configuration log on first use shows
`OpenAI auth: entra`. The default scope is `https://cognitiveservices.azure.com/.default`.
If the resource returns HTTP 401, try setting `AgentConfiguration__OpenAiTokenScope` to
`https://ai.azure.com/.default`. To roll back, restore the removed settings and the previous
scope setting if it changed.

### Phase D — storage

1. Record the current `AzureWebJobsStorage` connection string and the deployment storage
   container, authentication type and any setting it references.
2. Add `AzureWebJobsStorage__accountName`, `AzureWebJobsStorage__credential=managedidentity`
   and `AzureWebJobsStorage__clientId`. Delete `AzureWebJobsStorage`. Keep the same storage
   account to preserve pending approvals and credential alert history.
3. Under **Function App → Deployment settings**, switch storage authentication to the
   user-assigned identity.
4. Run a pipeline deployment and the smoke tests. Confirm the next scheduled check produced
   the expected `Credential check:` result in Application Insights.

To roll back, first restore the recorded deployment storage authentication and any referenced
setting. Then restore `AzureWebJobsStorage` and remove the three added identity-based settings.

### Phase E — remove the legacy API grants

After your agreed observation period and successful checks, export the enterprise application's grants again and
compare them with Phase A. Remove Graph, WindowsDefenderATP and any Microsoft Threat
Protection API permissions from the app registration and revoke the corresponding enterprise
application grants. Keep the registration and secret for Teams. Run the smoke tests again.

After revocation, restore the API permissions from the CSV and grant admin consent before
rolling back Phases D, C and B.

## Teams bot cut-over

### A. Verify the existing bot on the Agents SDK

1. Keep your current settings and bot. In a Teams personal chat, try a normal question,
   a table response, an Advanced Hunting request followed by `approve`, and a slow turn
   such as a 30-day hunt. Check that the slow turn sends one reply. If Teams closes the
   connection first, verify the `Channel closed the bot request` log and that the turn
   continues under `BotTurnTimeoutSeconds`. If the worker budget expires, verify the
   timeout reply or budget-expiry log. Confirm an account
   outside the authorized group is refused.
   For a slow approval card submit, check that Teams acknowledges the click and
   the bot updates the card and sends the result. Admitted card submits run in the
   background under their own turn budget. When the four background slots are full
   or the host is stopping, the submit runs inline and Teams may time out waiting
   for the acknowledgement. On shutdown, the bot tries to send "The service
   restarted before your query finished. Ask again to run it." A restart may
   interrupt an acknowledged turn.
   Check for `Card action handed to background after {Seconds} s` and
   `Background card action finished in {Seconds} s`, or
   `Background card action ran inline: {Reason}` with `full` or `stopping`.
2. In Application Insights `traces`, verify `Bot channel auth: client-secret` and record
   the profile, issuer and caller from `Bot token profile:`. Check for token rejections
   and `Duplicate activity ignored`.
3. An unauthenticated POST to `https://<function-app-host>/api/messages` should return
   401 and log a `missing` rejection.

### B. Switch to the managed-identity bot

1. Create a new **Azure Bot** with Global data residency and **Type of App → User-Assigned
   Managed Identity**. Select the identity attached to the Function App. Copy the old bot's
   messaging endpoint, then enable the Microsoft Teams channel on the new bot.
2. Record every existing `BotConfiguration__*` setting for rollback. Set
   `BotConfiguration__AuthType=UserManagedIdentity` and
   `BotConfiguration__MicrosoftAppId=<identity-client-id>`. Saving restarts the app.
   The old bot's tokens will fail audience validation after the change.
3. In the Teams app package, change `bots[0].botId` to the new bot App ID and increase
   `version`. Keep the manifest `id` and retain any separately configured SSO metadata. Upload the manifest and
   icons as a new version in Teams admin center. Allow the update to propagate.
4. Repeat the checks in Phase A in the new thread. Pending approvals from the old thread
   are lost. Confirm `Bot channel auth: user-managed-identity` and check the new
   `Bot token profile:` line. If the profile is **Bot Service Entra**, set
   `BotConfiguration__AllowedCallerAppIds` to the observed caller ID, restart, and send
   another message.

To roll back, restore every `BotConfiguration__*` value recorded in step 2, remove any
added settings, and re-upload the previous Teams manifest. Keep the old bot and secret
until Phase C.

### C. Retire the legacy bot credentials

1. After your agreed observation period and successful checks, delete the old Azure Bot resource.
2. Remove `BotConfiguration__MicrosoftAppPassword`, `KeyVault__ClientSecretName` and
   `AgentConfiguration__ClientSecret` wherever configured. Remove `KeyVaultUri` if the
   vault has no remaining consumer. Restart and verify a Teams message.
3. Delete the secret in Key Vault and the corresponding Entra client secret.
4. After [Phase E](#phase-e--remove-the-legacy-api-grants) is complete and both bot and
   downstream calls use the identity, retire the old app registration and remove
   `AgentConfiguration__ClientId`. Run the credential check dry run again.
