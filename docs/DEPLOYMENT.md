# Deployment with Azure Pipelines

## One-time setup

Complete [Azure app setup](SETUP.md) before the first deployment. The service connection, variable group and environment names below match the YAML. If you rename them, update their references in the YAML together.

1. In **Project settings → Service connections**, configure `security-agent-prod` as an **Azure Resource Manager** connection using **Workload identity federation**. Scope it to the Function App's resource group. Leave **Grant access permission to all pipelines** unchecked. In the connection's **Security → Pipeline permissions**, grant access to this pipeline only. Under **Approvals and checks**, add **Branch control**, allow only `refs/heads/main`, and enable **Verify branch protection**.
2. In **Pipelines → Library**, create the `security-agent-deploy` variable group. Set `functionAppName` to the Azure Function App name. Under **Pipeline permissions**, grant access to this pipeline only.
3. In **Pipelines → Environments**, create `security-agent-prod` with resource type **None**. In its **Security → Pipeline permissions**, grant access to this pipeline only. Under **Approvals and checks**, add **Branch control** for `refs/heads/main` with **Verify branch protection** enabled, and add **Exclusive lock**. Add a deployment approval check if manual approval is required.
4. In **Repos → Branches**, configure **Branch policies** for `main` so changes require a pull request with at least one approval. Add this pipeline as a required, automatic **Build validation** policy.

## How deployment works

Pull-request validation builds, tests and packages the Release output. The checked-in `AzureFunctionApp@2` task deploys the ZIP with the Linux Flex option enabled. The Deploy stage is skipped. On `main`, successful CI runs deploy the packaged build. To redeploy the current `main` revision, queue a manual run on `main`.

The Restore step logs the package, version and advisory URL for NuGet Audit findings and fails the build for High (`NU1903`) or Critical (`NU1904`) advisories.

CI batching combines pushes received while a CI run is active. The next batch waits for the whole run, including any deployment approval. The Deploy stage uses `runLatest` with the environment's exclusive lock. When runs compete for the lock, a newer waiting run supersedes older waiting runs.

See **Pipelines → Environments → security-agent-prod** for deployment history. The first deployment verifies Azure DevOps template expansion, artefact upload and download, and authorization for the production resources.

## Runtime version

On Linux Flex Consumption, the Function App's **Stack settings** must use the .NET isolated language version targeted by the build. If the required runtime is unavailable, the worker can exit at start-up with code `150`. The language version is configured separately from the Azure Functions v4 host (`~4`).

Before changing the target framework, check that its isolated stack is offered in the app's region.

```bash
az functionapp list-flexconsumption-runtimes --location <region> --runtime dotnet-isolated
```

Hold the Deploy stage for the runtime change, for example with an environment approval check. Merge the framework change, switch the .NET version under **Function App → Settings → Configuration → Stack settings**, then let the matching run deploy. If that run is no longer available to deploy, queue a manual run on `main` after switching the stack.

## Smoke test after deployment

Record when deployment completed, then follow the [feature-specific smoke tests](SETUP.md#smoke-test). Check Application Insights for new failures after the deploy.

## Rollback

- **Preferred:** Revert the merged pull request in Azure Repos. Complete the revert pull request through normal validation and approval so `main` rebuilds and deploys the previous code.
- **Faster:** Open the last known-good production run and rerun its **Deploy** stage while its `functionapp` artefact is still available. The retention periods for runs and artefacts are listed in **Project settings → Pipelines → Settings**. Check both periods before relying on a prior run.
- If the .NET stack changed, switch back to the stack the rollback build targets before letting it deploy.
- If the first deployment fails at start-up, collect the error from Application Insights or the Function App log stream and fix forward. If a rollback is needed, switch back to the former isolated stack if it is still offered, then redeploy the previous known-good build with the original deployment method.

## See also

The [project-folder publish command](SETUP.md#publish-the-app) also works from CI with Core Tools and Azure authentication. See [Troubleshooting](TROUBLESHOOTING.md) for runtime and deployment diagnostics.
