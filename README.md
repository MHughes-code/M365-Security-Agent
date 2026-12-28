# Microsoft 365 Security Agent

Microsoft 365 Security Agent is a Teams bot and scheduled reporting app for
Microsoft 365 security operations. An Azure Functions worker sends questions
to Azure OpenAI and uses read-only investigation tools to query Microsoft
Graph, Defender and Intune. It can also publish HTML reports and send
notifications using scoped access.

## What it does

- Answers questions about users, sign-ins, managed devices, vulnerabilities,
  email events and external sharing.
- Prompts users to approve custom hunting and long-term log queries.
- Generates devices and external-access reports, monthly KPIs and credential
  expiry alerts.

The app serves a single tenant and uses Teams personal chats. Built-in commands,
cards and messages are in English. Investigation tools read data. The app
writes report files to the configured SharePoint site, sends mail from the
configured mailbox, posts to configured webhooks, and writes its own Azure
Blob and Table state. See [Features](docs/FEATURES.md).

## Architecture

```text
Teams personal chat ↔ Azure Bot Service ↔ Functions / Agents SDK
                                              │
                                              ├─ Azure OpenAI Responses API
                                              ├─ Graph / Defender / Intune
                                              ├─ Blob and Table Storage
                                              └─ Optional Log Analytics workspace
```

The worker validates the bot activity and checks the caller before starting
a turn. The Responses API requests tools, and the worker invokes the APIs
with the deployment identity. Custom query proposals wait for approval and
use blob state to track decisions and saved results. Blob storage also holds
recent chat turns, and tables track credential alerts and delivered KPI snapshots.

## Getting started

Provision the Azure resources with the [Bicep template in setup Option A](docs/SETUP.md).

Check the [prerequisites](docs/PREREQUISITES.md) for Azure, Microsoft 365 licences,
administrator roles and tooling. The [setup guide](docs/SETUP.md) has 31 steps
from choosing services to installing, testing and operating the bot.

## Documentation

| Document | Contents |
|---|---|
| [Prerequisites](docs/PREREQUISITES.md) | Licensing, Azure services, roles and tools. |
| [Setup](docs/SETUP.md) | Provision, deploy and test a managed-identity deployment. |
| [Configuration](docs/CONFIGURATION.md) | Settings, defaults and effective behaviour. |
| [Features](docs/FEATURES.md) | Tools, approvals, reports, schedules and endpoints. |
| [Security and privacy](docs/SECURITY-AND-PRIVACY.md) | Data flows, storage and access controls. |
| [Security reporting](SECURITY.md) | Report a vulnerability privately. |
| [Operating costs](docs/COSTS.md) | Usage, cost drivers and measurements. |
| [Long-term logs](docs/LONG-TERM-LOGS.md) | Configure and verify optional workspace searches. |
| [Migration](docs/UPGRADING-FROM-APP-REGISTRATION.md) | Move an app registration deployment to managed identity. |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Diagnose setup, data, delivery and runtime issues. |
| [Development](docs/DEVELOPMENT.md) | Run and test locally. |
| [Public publishing](docs/PUBLISHING.md) | Verify and publish a snapshot from a private primary repository. |
| [Azure Pipelines](docs/DEPLOYMENT.md) | Configure CI/CD, smoke test and roll back. |
| [Permissions](docs/PERMISSIONS.md) | Runtime permissions by feature. |
| [Teams package](teams-app/README.md) | Fill, build and upload the personal app package. |
| [Local settings template](local.settings.template.json) | Sample values for development. |
| [Repository instructions](AGENTS.md) | Repository layout and task workflow. |
| [MIT licence](LICENSE) | Terms for use and redistribution. |

This is an independent project. Verify AI-generated answers and tool
interpretations before acting. The deploying organisation is responsible for
its security, privacy and compliance obligations.
