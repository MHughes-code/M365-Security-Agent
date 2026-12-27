using OpenAI.Chat;
using SecurityAgent.Config;
using System.Text.Json;

namespace SecurityAgent.Services;

public class ToolDefinitionService(LogAnalyticsQueryService? longTermLogs = null)
{
    private static readonly object LookbackHours = new
    {
        type = "integer",
        minimum = 1,
        maximum = 720,
        description = "Rolling window ending now, in hours (for example 24 for 'last 24 hours'). Use instead of start_date and end_date."
    };

    public IList<ChatTool> GetAllTools()
    {
        var tools = new List<ChatTool>
        {
            // ═══════════════════════════════════════════════════
            // TIER 1: Targeted API Queries (auto-execute)
            // ═══════════════════════════════════════════════════

            ChatTool.CreateFunctionTool(
                functionName: "resolve_user",
                functionDescription: "Look up an Entra ID user by display name, UPN, or email. Returns user ID, UPN, and display name.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        search_term = new { type = "string", description = "Username, display name, or email to search for" }
                    },
                    required = new[] { "search_term" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_risk_detections",
                functionDescription: "Get risk detections for a user within a date range. Returns risk level, detection type, IP, location, timestamp.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user_id = new { type = "string", description = "Entra ID user object ID" },
                        since = new { type = "string", description = "ISO 8601 date — return detections after this date" }
                    },
                    required = new[] { "user_id" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_risky_sign_ins",
                functionDescription: "Get the Entra sign-in log for a user, optionally filtered by risk level. Returns local time, application, device, location, conditional access, result, and risk.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user_id = new { type = "string", description = "Entra ID user object ID" },
                        since = new { type = "string", description = "ISO 8601 date" },
                        risk_level = new { type = "string", description = "Filter: low, medium, high, or none" }
                    },
                    required = new[] { "user_id" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_vulnerable_machines",
                functionDescription: "Get machines from Defender for Endpoint filtered by type and exposure. Returns name, OS, health, exposure level.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        device_type = new { type = "string", description = "e.g., Laptop, Desktop, Server" },
                        min_exposure = new { type = "string", description = "Minimum exposure: Low, Medium, High" }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_machine_vulnerabilities",
                functionDescription: "Get CVEs affecting a specific machine. Returns CVE ID, severity, affected software, description.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        machine_id = new { type = "string", description = "Defender machine ID" },
                        min_severity = new { type = "string", description = "Minimum CVSS: Low, Medium, High, Critical" }
                    },
                    required = new[] { "machine_id" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_security_recommendations",
                functionDescription: "Get security recommendations from Defender, optionally filtered by software. For CVEs on a specific device, use hunt_device_vulnerabilities_detail.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        related_software = new { type = "string", description = "Filter by software product name" }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_incidents",
                functionDescription: "Get security incidents from Defender XDR. Returns incident ID, title, severity, status, affected entities.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        severity = new { type = "string", description = "Filter: informational, low, medium, high" },
                        status = new { type = "string", description = "Filter: active, resolved, redirected" },
                        since = new { type = "string", description = "ISO 8601 date" }
                    }
                })
            ),

            // ── Intune / Device Management ──

            ChatTool.CreateFunctionTool(
                functionName: "get_device_compliance_summary",
                functionDescription: "Get a summary of Intune device compliance across the tenant. Returns total devices, compliant/noncompliant/unknown counts, and breakdown by OS. Use for questions like 'how many devices are compliant' or 'device compliance overview'.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_noncompliant_devices",
                functionDescription: "Get a list of noncompliant devices from Intune with device name, OS, user, and last sync time. Optionally filter by OS (Windows, iOS, Android, macOS).",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        os_filter = new { type = "string", description = "Optional OS filter: Windows, iOS, Android, macOS" }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_devices_by_user",
                functionDescription: "Get all devices assigned to a specific user in Intune. Search by UPN (email) or partial username. Returns device name, compliance state, OS, model, and last sync. Use this when asked 'what device does [user] have' or 'which device is assigned to [user]'.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user = new { type = "string", description = "User principal name (email) or partial username to search for" }
                    },
                    required = new[] { "user" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_compliance_policies",
                functionDescription: "Get Intune device compliance policies with their assignments and status overview. Shows which policies are deployed and their compliance rates.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_windows_update_rings",
                functionDescription: "Get Windows Update for Business configuration rings. Shows update ring settings and deployment status.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_windows_update_status",
                functionDescription: "Get Windows Update deployment status summary. Shows how many devices have pending updates, failed updates, and successful updates.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_intune_device_details",
                functionDescription: "Get detailed Intune information for a specific device by name. Returns compliance state, OS, encryption status, storage, enrollment date, and user assignment.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        device_name = new { type = "string", description = "Device/computer name to look up" }
                    },
                    required = new[] { "device_name" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_stale_devices",
                functionDescription: "Get devices that haven't synced with Intune recently. Useful for finding abandoned or offline devices. Default is 30 days of inactivity.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        days_inactive = new { type = "integer", description = "Number of days since last sync (default: 30)" }
                    }
                })
            ),

            // ═══════════════════════════════════════════════════
            // TIER 2: Template Hunting Queries (auto-execute)
            // ═══════════════════════════════════════════════════

            ChatTool.CreateFunctionTool(
                functionName: "hunt_emails",
                functionDescription: "Search email events by sender/recipient address within a date range. Auto-executes a pre-built KQL template against Advanced Hunting.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        email_address = new { type = "string", description = "Sender or recipient email address to search for" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601, e.g. 2026-01-15)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    },
                    required = new[] { "email_address" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_emails_by_subject",
                functionDescription: "Search emails by subject keyword within a date range. Auto-executes a pre-built KQL template.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        keyword = new { type = "string", description = "Subject keyword to search for" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    },
                    required = new[] { "keyword" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_sign_in_activity",
                functionDescription: "Get Entra ID and identity logons (AD, AD FS, Cloud Apps) for a user. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user_upn = new { type = "string", description = "User principal name (email)" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." },
                        include_non_interactive = new { type = "boolean", description = "Include non-interactive user sign-ins in the Entra leg. Defaults to false." }
                    },
                    required = new[] { "user_upn" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_device_activity",
                functionDescription: "Get process, network, and file activity for a device from Advanced Hunting. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        device_name = new { type = "string", description = "Device/computer name" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." },
                        activity = new { type = "string", @enum = AdvancedHuntingService.DeviceActivities, description = "Activity type. Defaults to all." },
                        detail = new { type = "string", @enum = AdvancedHuntingService.DeviceActivityDetails, description = "Summary groups events across the whole window (default). Recent returns the newest raw events." }
                    },
                    required = new[] { "device_name" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_file_activity",
                functionDescription: "Search SharePoint and OneDrive file audit events for an exact user UPN. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user_upn = new { type = "string" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date in the organisation time zone." },
                        end_date = new { type = "string", description = "Optional end date. Omit for now." },
                        actions = new { type = "array", minItems = 1, items = new { type = "string", @enum = AdvancedHuntingService.FileActions.Keys.ToArray() },
                            description = "Friendly actions to include. Omit for all." },
                        site_contains = new { type = "string", description = "Filter the source site URL." },
                        file_name_contains = new { type = "string", description = "Filter the source file name." }
                    },
                    required = new[] { "user_upn" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_usb_activity",
                functionDescription: "Summarise endpoint storage, portable-device and optional other connection and policy events. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date. Defaults to seven days before the effective end." },
                        end_date = new { type = "string", description = "Optional end date. Omit for now." },
                        device_name = new { type = "string", description = "Optional exact endpoint name." },
                        include_other = new { type = "boolean", description = "Include events in the Other category. Defaults to false." }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_hunting_table_schema",
                functionDescription: "Read column names and types for a single Advanced Hunting table. No approval needed.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { table_name = new { type = "string", pattern = "^[A-Za-z_][A-Za-z0-9_]{0,63}$" } },
                    required = new[] { "table_name" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "resolve_time_window",
                functionDescription: "Resolve organisation-local dates or a lookback in hours to a UTC window and return its KQL predicate. No approval needed.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date in the organisation time zone." },
                        end_date = new { type = "string", description = "Optional end date. Omit for now." }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_cloud_activity",
                functionDescription: "Get cloud app activity (SharePoint, OneDrive, Teams, Exchange) for a user. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user_name = new { type = "string", description = "User display name or UPN" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    },
                    required = new[] { "user_name" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_email_urls",
                functionDescription: "Search for URLs in emails — by URL pattern or by recipient. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        url_pattern = new { type = "string", description = "URL or domain to search for (partial match)" },
                        email_address = new { type = "string", description = "Filter by recipient email" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_device_vulnerabilities",
                functionDescription: "Rank devices by distinct CVEs, critical CVEs, exploitable CVEs, or maximum CVSS. Returns counts and the five highest-scoring CVEs per device.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        severity = new { type = "string", description = "Comma-separated severities. Defaults to Critical,High." },
                        sort_by = new { type = "string", @enum = new[] { "total", "critical", "exploitable", "max_cvss" } },
                        top = new { type = "integer", minimum = 1, maximum = 100, @default = 50 }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_exploitable_vulnerabilities",
                functionDescription: "List vulnerabilities with known exploits, ranked by affected-device count and CVSS.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        severity = new { type = "string", description = "Optional comma-separated severities. Omit for all." },
                        top = new { type = "integer", minimum = 1, maximum = 100, @default = 50 }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_top_security_fixes",
                functionDescription: "Rank active Defender security recommendations by exposure impact.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { top = new { type = "integer", minimum = 1, maximum = 50, @default = 10 } }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_windows_update_gaps",
                functionDescription: "List Defender-observed missing Windows security updates and managed devices with unknown update coverage.",
                functionParameters: BinaryData.FromObjectAsJson(new { type = "object", properties = new { } })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_coverage_gaps",
                functionDescription: "List recently synced Intune Windows and macOS devices missing from Defender, not onboarded, or no longer reporting, plus discovered devices that could be onboarded.",
                functionParameters: BinaryData.FromObjectAsJson(new { type = "object", properties = new { } })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_device_vulnerabilities_detail",
                functionDescription: "Get detailed CVE list for a specific device — individual CVEs with CVSS scores, affected software, exploit availability, and recommended updates. If RecommendedSecurityUpdateId contains only digits, report it as KB{id}; otherwise report the ID as given. Use after hunt_device_vulnerabilities to drill into a specific machine. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        device_name = new { type = "string", description = "Device/computer name to get vulnerabilities for" },
                        min_severity = new { type = "string", description = "Minimum severity: Critical, High, Medium, Low. Can combine: 'Critical,High'" }
                    },
                    required = new[] { "device_name", "min_severity" }
                })
            ),

            // ── SharePoint / Guest Access ──

            ChatTool.CreateFunctionTool(
                functionName: "get_guest_users",
                functionDescription: "List all guest/external users in the tenant. Returns display name, email, account status, and when they were invited. Use when asked about external users, guests, or outside access.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_guest_user_details",
                functionDescription: "Get details on a specific guest user including sign-in activity and account state. Requires the guest user's Entra ID (object ID).",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        guest_id = new { type = "string", description = "Guest user's Entra ID object ID" }
                    },
                    required = new[] { "guest_id" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_external_sharing",
                functionDescription: "Search SharePoint and OneDrive for in-period external sharing evidence. One row per event with Timestamp, ActionType, AccountDisplayName, Target, TargetType, ObjectId, SiteUrl, EventData, LinkId, LinkScope, Permission, Recipient and LinkKind. Use Recipient as the external person's address for AddedToSharingLink, AddedToSecureLink, SharingInvitationCreated, guest SharingSet and SharingRevoked. AddedToSharingLink and AddedToSecureLink pairs describe one addition. A LinkKind on a link-group row describes a link instead of a person. Anonymous events describe Anyone links. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_user_sharing_activity",
                functionDescription: "Search for all sharing activity by a specific user in SharePoint and OneDrive. Shows what they shared, with whom, and when. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        user_name = new { type = "string", description = "User display name or UPN to search for" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    },
                    required = new[] { "user_name" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "hunt_guest_activity",
                functionDescription: "Search for what a specific guest/external user has accessed in SharePoint and OneDrive. Shows files viewed, downloaded, and sites visited. Auto-executes.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        guest_email = new { type = "string", description = "Guest user's email address" },
                        guest_name = new { type = "string", description = "Guest user's display name (optional, used as fallback)" },
                        lookback_hours = LookbackHours,
                        start_date = new { type = "string", description = "Start date (ISO 8601)" },
                        end_date = new { type = "string", description = "Optional end date in the organisation time zone. Omit for now." }
                    },
                    required = new[] { "guest_email" }
                })
            ),

            // ═══════════════════════════════════════════════════
            // TIER 3: Dynamic KQL (requires human approval)
            // ═══════════════════════════════════════════════════

            ChatTool.CreateFunctionTool(
                functionName: "propose_advanced_hunting_query",
                functionDescription: "Propose a custom KQL query for Advanced Hunting. The query is checked; if it is invalid, the result lists the problems so you can fix it. If valid, the system shows it to the user for approval and, if approved, runs it and returns the hunting result as this tool's result. If cancelled, the result says so. Use only when no other tool can answer. Do not write the KQL in your message text.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        kql_query = new { type = "string", description = "The full KQL query to execute against Advanced Hunting" },
                        explanation = new { type = "string", description = "Plain-English explanation of what this query does and what tables/data it accesses" },
                        estimated_scope = new { type = "string", description = "Estimated data scope: narrow (single user/device), medium (department/timeframe), broad (tenant-wide)" }
                    },
                    required = new[] { "kql_query", "explanation", "estimated_scope" }
                })
            ),

            ChatTool.CreateFunctionTool(
                functionName: "get_expiring_credentials",
                functionDescription: "List app registration and enterprise app secrets and certificates that expire within the given number of days, including any that expired in the last 30 days. Metadata only.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        days_ahead = new { type = "integer", description = "Days to look ahead, from 1 to 365. Defaults to 30." }
                    }
                })
            ),

            // ── Report Generation Tools ──
            ChatTool.CreateFunctionTool(
                functionName: "generate_security_report",
                functionDescription: "Generate branded HTML security reports and upload to SharePoint. Optionally email the report. Use when the user asks to 'generate a report', 'create the security report', 'email me the report', etc.",
                functionParameters: BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        report_type = new { type = "string", @enum = new[] { "devices", "sharepoint", "kpi", "both" }, description = "Use 'devices' for Devices & Vulnerabilities, 'sharepoint' for SharePoint & External Access, 'kpi' for the monthly security KPI summary, or 'both' for Devices and SharePoint" },
                        send_email = new { type = "boolean", description = "If true, also send email notification with link to the report" },
                        email_to_self = new { type = "boolean", description = "Send the report to the current user. Use this when the user says 'me' instead of putting an address in email_to." },
                        email_to = new { type = "string", description = "Additional explicit recipient addresses, comma-separated. Never put the current user's address here; use email_to_self." }
                    },
                    required = new[] { "report_type" }
                })
            )
        };
        if (longTermLogs is { Options.Enabled: true })
        {
            tools.Add(ChatTool.CreateFunctionTool(LogAnalyticsQueryService.SchemaTool,
                "Get columns and types for an allowlisted long-term log table. Data lake schema lookups may incur a small query charge.",
                BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new { table = new { type = "string" } },
                    required = new[] { "table" }
                })));
            tools.Add(ChatTool.CreateFunctionTool(LogAnalyticsQueryService.ProposalTool,
                "Propose a bounded, read-only log query for user approval. Supply a pipeline starting with | and a date or rolling window.",
                BinaryData.FromObjectAsJson(new
                {
                    type = "object",
                    properties = new
                    {
                        table = new { type = "string" },
                        query_body = new { type = "string", maxLength = 5000 },
                        start_date = new { type = "string", description = "ISO 8601 start in the organisation time zone or with an explicit offset." },
                        end_date = new { type = "string", description = "ISO 8601 end. Omit for now." },
                        lookback_hours = new { type = "integer", minimum = 1, maximum = LongTermLogOptions.MaxLookbackHours,
                            description = "Whole hours ending now. Use instead of start_date and end_date." },
                        explanation = new { type = "string", description = "Plain-English explanation shown to the user." }
                    },
                    required = new[] { "table", "query_body", "explanation" }
                })));
        }
        return tools;
    }
}
