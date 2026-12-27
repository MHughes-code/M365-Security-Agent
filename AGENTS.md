# AGENTS.md

Instructions for coding agents working in this repository.

## What this project is

An Azure Functions app (.NET isolated worker, C#) that exposes a Microsoft Teams bot and
HTTP endpoints. A user asks a security question; `AgentOrchestrator` runs an Azure OpenAI
tool-calling loop; tools call Microsoft Graph, Defender for Endpoint, Intune and Advanced
Hunting. A timer function also builds two HTML security reports.

## This code is published publicly

The primary repository is private. A copy of `main` is published to a public repository.
Everything committed must therefore be generic:

- No organisation names or abbreviations, domains, tenant IDs, user names, e-mail
  addresses, site paths, device names, locations or brand colours of any real
  organisation, in code, comments, tests, docs or commit messages.
- Anything organisation-specific is a configuration value (`AgentConfiguration`) with a
  neutral default, and is documented in `local.settings.template.json` with a placeholder.
- No secrets or keys, ever.

If you find an existing organisation-specific value that the current task does not cover,
leave it and list it under "Questions and deviations".

## Layout

| Path | Contents |
|---|---|
| `Program.cs` | DI registration and startup |
| `Config/` | `AgentConfiguration`, `BotConfiguration` |
| `Functions/` | HTTP and timer triggers |
| `Bot/` | Teams bot handler, Adaptive Card and text formatting |
| `Services/AgentOrchestrator.cs` | Model loop and the system prompt |
| `Services/ToolDefinitionService.cs` | Tool schemas given to the model |
| `Services/ToolExecutionService.cs` | Routes tool calls to services |
| `Services/AdvancedHuntingService.cs` | KQL templates and query execution |
| `Services/*ApiService.cs`, `IntuneService.cs` | Graph / Defender / Intune calls |
| `Services/ReportGeneratorService.cs`, `SharePointService.cs`, `EmailService.cs` | Reports |
| `tests/SecurityAgent.Tests/` | xUnit tests (created by task 00) |
| `docs/tasks/` | Task specs in the private repository. One spec = one branch |
| `docs/` | Setup, configuration, features, permissions, operations and development guides |
| `teams-app/` | Teams personal app manifest template, icons and packaging script |
| `review/` | Your review output. Git-ignored, never committed |

## How work is assigned

Each task has two phases. Do only the phase you are asked for.

### Phase 1: spec review (no code changes)

When asked to review `docs/tasks/NN-name.md`:

1. Read the spec, `AGENTS.md`, and every file the spec names.
2. Write `review/NN-spec-review.md` listing, numbered:
   - statements in the spec that are wrong about the current code;
   - ambiguities where two reasonable implementations would behave differently;
   - risks or missing cases the spec should handle;
   - anything that looks impossible with the installed package versions.
   If there is nothing, say so.
3. Change no other file. Do not create a branch.

### Phase 2: implementation

When asked to implement `docs/tasks/NN-name.md`:

1. `git switch main && git pull`, then `git switch -c task/NN-short-name`.
2. Implement the spec and nothing else. The spec is the source of truth; where it is
   silent, make the smallest reasonable choice and record it.
3. Build and test (commands below). Both must pass.
4. Commit on the task branch with a message starting `NN: `. Do **not** push.
5. Write `review/NN-report.md` using the report format below.
6. Write the full diff: `git diff main...HEAD > review/NN.diff`

If asked to apply review corrections, make them as new commits on the same branch,
then regenerate `review/NN.diff` and append a "Corrections" section to the report.

## Commands

Run from the repository root.

```bash
dotnet restore SecurityAgent.sln
dotnet build SecurityAgent.sln --configuration Release --no-restore
dotnet test SecurityAgent.sln --configuration Release --no-build
```

If `scripts/Test-PublicSafe.ps1` exists and `.public-denylist` is present, also run:

```powershell
pwsh -NoProfile -File scripts/Test-PublicSafe.ps1 -Commit HEAD
```

You cannot run the app against a real tenant. Do not add code, tests or scripts that need
live Microsoft 365, Azure OpenAI or Azure Storage credentials.

## Rules

- Change only the files the spec names, plus files that must change for the build to pass.
  No drive-by refactors, renames, reformatting or comment rewrites.
- Do not add, remove or upgrade NuGet packages unless the spec says so.
- Do not change the target framework unless the spec says so.
- Do not edit KQL templates, the system prompt or tool definitions unless the spec says so.
- Never create, read, print or commit `local.settings.json` or `.public-denylist`.
- Never log secrets, tokens, or full message bodies. Existing truncated logging is fine.
- Match the existing style: file-scoped namespaces, nullable enabled, `System.Text.Json`
  for our own JSON, constructor injection, `ILogger<T>`.
- New logic that can be tested without network access gets xUnit tests.
- Keep public behaviour that the spec does not mention exactly as it is.

## Report format (`review/NN-report.md`)

```
# NN — <task title>

Branch: task/NN-short-name
Commits: <short sha> <subject> (one per line)

## What changed
- path: one line per file

## Verification
- restore / build / test: result and test counts
- public-safety check: result, or "not run" and why

## Spec items
For each numbered section of the spec: Done / Partly / Not done, with one line.

## Questions and deviations
- anything the spec did not cover, and what you chose

## Things a reviewer should look at closely
- the parts you are least sure of
```

## Code review rules

- A change outside the spec's listed files needs a stated reason in the report.
- Flag any string that looks like a real organisation name, domain, UPN, tenant ID, key
  or secret.
- Flag any new code path where model output is executed or sent without the checks the
  spec requires.
