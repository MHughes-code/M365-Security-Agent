# Development

Install the [.NET, Functions and Azure tools](PREREQUISITES.md#installer-tools).
Copy the [local settings template](../local.settings.template.json) to
`local.settings.json` in your local checkout and replace placeholders
privately. Keep the local file and populated Teams packages out of Git.

The local emulator connection uses Azurite. Start its blob, queue and table
services, or use a development storage account. For app calls made outside
Azure, use the [separately documented development credentials](UPGRADING-FROM-APP-REGISTRATION.md#legacy-setup-reference)
in a test tenant. This project selects a managed-identity credential when
the identity client ID is configured. A UAMI bot requires an Azure host for
authentication and cannot be debugged through a local tunnel. [Azure Bot UAMI](https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/azure-bot-create-managed-identity).

```powershell
func start
```

Run verification from the project root.

```powershell
dotnet restore SecurityAgent.sln
dotnet build SecurityAgent.sln --configuration Release --no-restore
dotnet test SecurityAgent.sln --configuration Release --no-build
```

See [repository instructions](../AGENTS.md) for the conditional public-safety
check and task workflow. Tests use local fixtures rather than live credentials.

| Path | Purpose |
|---|---|
| `Program.cs`, `Config/`, `host.json` | Startup, configuration binding and host settings. |
| `Bot/` | Teams activities, token validation, approval cards and text formatting. |
| `Functions/` | Bot and keyed HTTP endpoints, report and credential timers, and background card dispatch. |
| `Services/` | Responses orchestration, tool schemas/dispatch, workload API clients, reports, credential monitoring, and state. |
| `Models/` | Agent and service data types. |
| `tests/SecurityAgent.Tests/` | Automated verification. |
| `teams-app/`, `scripts/` | Teams packaging and owner permission scripts. |
| `docs/`, `azure-pipelines.yml` | Operator documentation and CI/CD configuration. |

Task specs are kept in the private repository. See [AGENTS.md](../AGENTS.md)
for the task workflow and [Public publishing](PUBLISHING.md) for snapshot verification.
