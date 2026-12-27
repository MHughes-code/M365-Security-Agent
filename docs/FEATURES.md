# Features

## Teams bot

Use a personal chat with the installed Teams app. The bot can resolve user
identities, query compliance and vulnerabilities, review sign-ins, investigate
email and cloud activity, list credential expiries and generate HTML reports.
Try “How many devices are compliant?”, “Which app certificates expire in the
next 30 days?” or “Generate the devices report.” Use an onboarded workload and
synthetic test data during setup. Built-in commands, cards and messages are in English.

Template hunts run without an approval card. A custom hunting or long-term
query proposal shows its query and scope. In Teams select **Run query** or
**Cancel**, or send a typed reply such as “yes, approved.” A pending approval
is valid for 60 minutes and bound to the requester and conversation. The app
claims it once before execution. Approval for these custom queries is built in.

Approval-card clicks admitted by the background runner receive a prompt HTTP
acknowledgement. The runner has four slots per worker. When full or stopping,
the app handles the click inline, and Teams may time out waiting for the
acknowledgement. In-flight work can be interrupted by a restart. There is no
durable queue. Typed replies use the usual turn path.

If the model is rate-limited after an approved query completes and its result
is saved, reply **continue** or **retry** within the validity window. A
continuation uses the stored result. **Cancel** discards it.

Recent completed turns can be recalled in the same personal chat. Say
**new topic**, **new chat**, **start over**, **reset** or **forget this conversation**
to clear the saved turns. Date displays can use the configured organisation time
zone with labels. The default zone and UTC query boundaries use UTC labels as
applicable. [Memory and time settings](CONFIGURATION.md).

## Tools

| Tool | Purpose | Service |
|---|---|---|
| `resolve_user` | Resolve a user from a name, email address or UPN. | Graph directory |
| `get_risk_detections` | Read Identity Protection risk detections. | Graph identity protection |
| `get_risky_sign_ins` | Read sign-in log records and risk fields. | Graph sign-in logs |
| `get_vulnerable_machines` | List Defender-managed machines and their exposure details. | Defender for Endpoint |
| `get_machine_vulnerabilities` | List discovered vulnerabilities for a machine. | Defender for Endpoint |
| `get_security_recommendations` | List endpoint security recommendations. | Defender for Endpoint |
| `get_incidents` | List Defender security incidents. | Graph Security |
| `get_device_compliance_summary` | Summarise managed-device compliance. | Graph Intune |
| `get_noncompliant_devices` | List noncompliant managed devices. | Graph Intune |
| `get_devices_by_user` | Find managed devices associated with a user. | Graph Intune |
| `get_compliance_policies` | List Intune device compliance policies. | Graph Intune |
| `get_windows_update_rings` | Read Windows update ring configuration. | Graph Intune |
| `get_windows_update_status` | Read the software update status summary. | Graph Intune |
| `get_intune_device_details` | Read details for a managed device. | Graph Intune |
| `get_stale_devices` | Find devices that have not synced recently. | Graph Intune |
| `hunt_emails` | Find email events by sender or recipient. | Graph Advanced Hunting |
| `hunt_emails_by_subject` | Find email events by subject text. | Graph Advanced Hunting |
| `hunt_sign_in_activity` | Find identity logon activity. | Graph Advanced Hunting |
| `hunt_device_activity` | Find endpoint activity. | Graph Advanced Hunting |
| `hunt_file_activity` | Find endpoint file events. | Graph Advanced Hunting |
| `hunt_usb_activity` | Find removable storage events. | Graph Advanced Hunting |
| `get_hunting_table_schema` | Look up and cache columns and types for a hunting table. | Graph Advanced Hunting |
| `resolve_time_window` | Resolve local or relative time windows to UTC. | No outbound API |
| `hunt_cloud_activity` | Find cloud app events. | Graph Advanced Hunting |
| `hunt_email_urls` | Find URL evidence in email or URL-click telemetry. | Graph Advanced Hunting |
| `hunt_device_vulnerabilities` | Summarise endpoint vulnerability evidence. | Graph Advanced Hunting |
| `hunt_exploitable_vulnerabilities` | Find endpoint vulnerabilities with exploit evidence. | Graph Advanced Hunting |
| `get_top_security_fixes` | Rank applicable endpoint security fixes. | Defender for Endpoint |
| `get_windows_update_gaps` | Join missing Windows update evidence to classified device inventory. | Graph Advanced Hunting, Graph Intune and Defender for Endpoint |
| `get_coverage_gaps` | Compare managed devices against Defender inventory. | Graph Intune and Defender for Endpoint |
| `hunt_device_vulnerabilities_detail` | Retrieve detailed vulnerability evidence for a device. | Graph Advanced Hunting |
| `get_guest_users` | List guest accounts with sign-in activity when available. | Graph directory |
| `get_guest_user_details` | Read details for a guest account. | Graph directory |
| `hunt_external_sharing` | Find SharePoint and OneDrive external sharing evidence. | Graph Advanced Hunting |
| `hunt_user_sharing_activity` | Find sharing activity associated with a user. | Graph Advanced Hunting |
| `hunt_guest_activity` | Find cloud activity associated with a guest. | Graph Advanced Hunting |
| `propose_advanced_hunting_query` | Prepare a custom hunting query for approval. | No outbound API during proposal; Graph Advanced Hunting after approval |
| `get_expiring_credentials` | Read app and service principal credential expiry metadata. | Graph directory |
| `generate_security_report` | Build a report, upload it and optionally send an email. | Graph and Defender for sources; Graph for SharePoint and Exchange delivery |
| `get_long_term_table_schema` | Read the schema for an allowlisted workspace table when long-term search is enabled. | Azure Monitor Logs |
| `propose_long_term_log_query` | Prepare a bounded workspace query when long-term search is enabled. | Azure Monitor Logs for scan estimation and approved execution |

## Reports

| Report | Scheduled UTC trigger | Output |
|---|---|---|
| Devices & Vulnerabilities | 11:00 on the 1st and 15th (`0 0 11 1,15 * *`) | Device compliance, vulnerabilities, update and coverage evidence. |
| SharePoint & External Access | Same scheduled function as the devices report | External sharing and guest activity evidence. |
| Monthly security KPI | Daily check at 12:00 (`0 0 12 * * *`), delivers on the configured local last day, with a check for a missing previous month on local day one | Secure Score and similar-size benchmark, patch and endpoint coverage and incident counts. Includes historical comparisons when snapshots are available. |

The display time zone does not change the Functions cron schedule. Leave
`WEBSITE_TIME_ZONE` and `TZ` unset on Linux Flex. [Functions timer time zones](https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-timer#ncrontab-time-zones).
Both
regular reports can upload to SharePoint, email HTML attachments and notify a
configured Teams webhook. Scheduled KPI delivery needs a successful SharePoint
upload, followed by email when recipients are configured. It then records the
delivered month in `KpiSnapshots`. On-demand KPI uses month-to-date data, a
separate file name and no snapshot write. Use the bot or the report endpoint below.

## Credential expiry monitor

`CredentialMonitorTimer` runs at 11:30 UTC daily (`0 30 11 * * *`). It reads
expiry metadata for secrets and certificates on app registrations and service
principals. It does not use credential values or key material. Thresholds use
the organisation's local calendar. The default buckets are 30, 14 and 7 days
and expired. The expiry instant starts the expired bucket. The check selects
the current bucket and omits credentials expired for more than 30 local days.

An accepted digest on either channel advances the stored bucket. A second
channel failure is not retried for that bucket. Expiry changes, exclusions and
credentials leaving the window or directory reset or remove saved history.
Concurrent checks or a failed state write can yield duplicate digests. A
provider accepting a message does not establish final delivery.

Preview with an authorised function key and `dryRun=true`. Test live delivery
with `dryRun=false` only when your configured channels are ready. Confirm a
second check reports `nothing-new` for the same bucket. The bot also answers
expiry questions with the same time zone and exclusions. An independent
failure alert remains useful when the app cannot authenticate. [Monitor setup](SETUP.md#optional-features)

## Functions and HTTP

| Function | Trigger |
|---|---|
| `BotMessages` | `POST /api/messages`, Azure Bot Service token validation. |
| `SecurityAgent` | `POST /api/security-agent`, function key. |
| `ScheduledReportGeneration` | Regular report timer as above. |
| `ScheduledKpiReport` | KPI timer as above. |
| `GenerateReportOnDemand` | `POST /api/generate-report`, function key. |
| `CredentialMonitorTimer` | Credential monitor timer as above. |
| `CredentialCheck` | `POST /api/credential-check`, function key. |

Send the key in `x-functions-key` for the keyed endpoints. They have no Teams
caller context. Example request bodies:

- `/api/security-agent`: `{"question":"Show noncompliant devices"}`. The response
  includes the conversation ID. For an approval, resubmit that ID and the
  returned proposal ID using
  `{"conversationId":"<conversation-id>","approval":{"proposalId":"<proposal-id>","decision":"approve"}}`.
  Use `reject` to cancel. A new question using the same conversation ID
  abandons the pending approval. A continuation response with
  `resultsSaved: true` includes a proposal ID to resubmit or reject. Any caller
  with the necessary function key and matching IDs can submit a decision.
- `/api/generate-report`: `{"report":"both","email":true}`. Report values are
  `devices`, `sharepoint`, `kpi` and `both` (the two regular reports). Omit
  email to skip email or use `"emailTo":"user@example.com"` for an explicit
  destination when email is enabled. An empty body defaults to both without email.
- `/api/credential-check`: omit `dryRun` or set `?dryRun=true` to preview
  without sending or changing alert state. Use `?dryRun=false` for a live check.

## Missing data and permissions

| Feature | What to expect |
|---|---|
| Teams | Unavailable caller lookup or group verification refuses access. Teams app policy can prevent install or interaction. |
| Hunting and endpoint vulnerability data | Missing telemetry can yield no data. Missing entitlement, API roles or unavailable tables can yield a query/API failure. |
| Sign-in and guest tools | Restricted risk fields may be hidden. A rejected guest list projection can retry without sign-in activity. The guest details call still requests that activity and can fail. |
| Intune | Source errors can appear as explicit tool errors. In reports, a source may be unavailable rather than have zero devices. |
| Incidents and Secure Score | Failed KPI sources are rendered as unavailable, for example “Not available this month (data source error).” Other inputs can still display. |
| SharePoint | A blank site ID skips upload. If the requested library is missing, the app can fall back to another returned drive. A denied upload can block delivery of scheduled KPI. |
| Email and credential notifications | Report email can be skipped or fail if sender, domain, recipients or scope are invalid. The credential digest can use either configured channel. A credential directory failure can fail the check. |
| Long-term logs | Without a valid workspace ID the tools are absent. Incorrect roles, table plans, retention and allowlists can cause errors or missing data. |

See [Troubleshooting](TROUBLESHOOTING.md) for checks by symptom.
