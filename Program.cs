using Azure.Data.Tables;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Services;

var host = new HostBuilder()
    .ConfigureFunctionsWebApplication()
    .ConfigureServices((context, services) =>
    {
        // Bind configuration
        var config = context.Configuration;
        var agentConfig = new AgentConfiguration();
        config.GetSection("AgentConfiguration").Bind(agentConfig);
        agentConfig.ManagedIdentityClientId = AppCredentialFactory.ValidateManagedIdentityClientId(
            config["AgentConfiguration:ManagedIdentityClientId"] ?? agentConfig.ManagedIdentityClientId) ?? "";
        agentConfig.OpenAiTokenScope = config["AgentConfiguration:OpenAiTokenScope"] ?? agentConfig.OpenAiTokenScope;
        var managedIdentity = agentConfig.ManagedIdentityClientId.Length > 0
            ? new AppCredentialFactory(agentConfig)
            : null;

        var botAuthType = BotConfiguration.ReadAuthType(config);
        BotConfiguration.LoadVaultSecrets(config, agentConfig, botAuthType, vaultUri =>
        {
            var secretClient = new SecretClient(
                vaultUri,
                managedIdentity?.Credential ?? new DefaultAzureCredential());
            return name => secretClient.GetSecret(name).Value.Value;
        });

        // Ensure required config is present
        agentConfig.TenantId = config["AgentConfiguration:TenantId"] ?? agentConfig.TenantId;
        agentConfig.ClientId = config["AgentConfiguration:ClientId"] ?? agentConfig.ClientId;
        agentConfig.OpenAiEndpoint = config["AgentConfiguration:OpenAiEndpoint"] ?? agentConfig.OpenAiEndpoint;
        agentConfig.DeploymentName = config["AgentConfiguration:DeploymentName"] ?? agentConfig.DeploymentName;
        var botConfiguration = BotConfiguration.Resolve(config, agentConfig, botAuthType);
        var botConnections = botConfiguration.CreateConnectionConfiguration();
        AppCredentialFactory.ValidateOpenAiAuthentication(agentConfig.ManagedIdentityClientId, agentConfig.OpenAiApiKey);
        var credentials = managedIdentity ?? new AppCredentialFactory(agentConfig);
        var tableClients = new TableClientFactory(config, credentials);
        var blobClients = new BlobClientFactory(config, credentials);

        // Report configuration
        agentConfig.ReportSharePointSiteId = config["AgentConfiguration:ReportSharePointSiteId"] ?? agentConfig.ReportSharePointSiteId;
        agentConfig.ReportDocumentLibrary = config["AgentConfiguration:ReportDocumentLibrary"] ?? agentConfig.ReportDocumentLibrary;
        agentConfig.ReportFolderPath = config["AgentConfiguration:ReportFolderPath"] ?? agentConfig.ReportFolderPath;
        agentConfig.ReportSharedMailbox = config["AgentConfiguration:ReportSharedMailbox"] ?? agentConfig.ReportSharedMailbox;
        agentConfig.ReportRecipients = config["AgentConfiguration:ReportRecipients"] ?? agentConfig.ReportRecipients;
        agentConfig.ReportTeamsWebhookUrl = config["AgentConfiguration:ReportTeamsWebhookUrl"] ?? agentConfig.ReportTeamsWebhookUrl;
        agentConfig.CredentialAlertThresholdDays = config["AgentConfiguration:CredentialAlertThresholdDays"] ?? agentConfig.CredentialAlertThresholdDays;
        agentConfig.CredentialAlertRecipients = config["AgentConfiguration:CredentialAlertRecipients"] ?? agentConfig.CredentialAlertRecipients;
        agentConfig.CredentialAlertTeamsWebhookUrl = config["AgentConfiguration:CredentialAlertTeamsWebhookUrl"] ?? agentConfig.CredentialAlertTeamsWebhookUrl;
        agentConfig.CredentialMonitorExcludedAppIds = config["AgentConfiguration:CredentialMonitorExcludedAppIds"] ?? agentConfig.CredentialMonitorExcludedAppIds;
        agentConfig.ReportLogoSvgBase64 = config["AgentConfiguration:ReportLogoSvgBase64"] ?? agentConfig.ReportLogoSvgBase64;
        agentConfig.OrganizationDomain = config["AgentConfiguration:OrganizationDomain"] ?? agentConfig.OrganizationDomain;

        services.AddSingleton(agentConfig);
        services.AddSingleton(credentials);
        services.AddSingleton<OrganizationProfile>();
        services.AddSingleton(TimeProvider.System);

        // Register services
        services.AddSingleton<TokenService>();
        services.AddTransient<TransientRetryHandler>();
        services.AddHttpClient(TransientRetryHandler.ClientName, client =>
                client.Timeout = Timeout.InfiniteTimeSpan)
            .RemoveAllLoggers()
            .AddHttpMessageHandler<TransientRetryHandler>();
        services.AddHttpClient(GraphCallerDirectory.ClientName).RemoveAllLoggers();
        services.AddHttpClient(EmailService.ReportClientName).RemoveAllLoggers();
        services.AddHttpClient(SecurityAgent.Functions.ReportFunction.TeamsClientName).RemoveAllLoggers();
        services.AddHttpClient(AdvancedHuntingService.ClientName, client =>
            client.Timeout = Timeout.InfiniteTimeSpan).RemoveAllLoggers();
        services.AddMemoryCache();
        services.AddSingleton<ICallerDirectory, GraphCallerDirectory>();
        services.AddSingleton<CallerAuthorizationService>();
        services.AddSingleton<GraphApiService>();
        services.AddSingleton<DefenderApiService>();
        services.AddSingleton<IntuneService>();
        services.AddSingleton<CoverageGapService>();
        services.AddSingleton<AdvancedHuntingService>();
        services.AddHttpClient(LogAnalyticsQueryService.ClientName, client =>
            client.Timeout = Timeout.InfiniteTimeSpan).RemoveAllLoggers();
        services.AddSingleton<LogAnalyticsQueryService>();
        services.AddSingleton<ToolDefinitionService>();
        services.AddSingleton<ToolExecutionService>();
        services.AddSingleton<AgentOrchestrator>();

        // Report generation services
        services.AddSingleton<ReportGeneratorService>();
        services.AddSingleton<KpiService>();
        services.AddSingleton<KpiSnapshotStore>();
        services.AddSingleton<SharePointService>();
        services.AddSingleton<EmailService>();
        services.AddHttpClient(GraphCredentialSource.ClientName).RemoveAllLoggers()
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        services.AddHttpClient(TeamsNotifier.ClientName).RemoveAllLoggers()
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        services.AddSingleton<CredentialMonitorOptions>();
        services.AddSingleton<ICredentialSource, GraphCredentialSource>();
        services.AddSingleton<ITeamsNotifier, TeamsNotifier>();
        services.AddSingleton<INotificationEmailSender>(sp => sp.GetRequiredService<EmailService>());
        services.AddSingleton<CredentialMonitorService>();

        // Credential alerts and pending approvals use the Function App storage account
        services.AddSingleton(sp => tableClients.Create(sp.GetRequiredService<ILogger<TableClientFactory>>()));
        services.AddSingleton<ICredentialAlertStore>(sp =>
            new CredentialAlertStore(sp.GetRequiredService<TableServiceClient>()));
        services.AddSingleton(sp => blobClients.Create(sp.GetRequiredService<ILogger<BlobClientFactory>>()));
        services.AddSingleton<IPendingApprovalStore, BlobPendingApprovalStore>();
        services.AddSingleton<IConversationMemoryStore, BlobConversationMemoryStore>();

        services.AddSingleton(botConfiguration);
        services.AddSingleton<IConnections>(sp => new ConfigurationConnections(sp, botConnections));
        services.AddSingleton<IChannelServiceClientFactory, RestChannelServiceClientFactory>();
        services.AddSingleton<AdapterWithErrorHandler>();
        services.AddSingleton<BotTokenValidator>();
        services.AddSingleton<IAgent, SecurityAgentBot>();
        services.AddSingleton<SecurityAgent.Functions.BackgroundTurnRunner>();
        services.PostConfigure<LoggerFilterOptions>(BotTokenValidator.ConfigureSdkLogging);
    })
    .Build();

if (host.Services.GetRequiredService<BotConfiguration>().PasswordIgnored)
{
    host.Services.GetRequiredService<ILogger<BotConfiguration>>()
        .LogWarning("The bot password is ignored in UserManagedIdentity mode.");
}

_ = host.Services.GetRequiredService<Azure.Storage.Blobs.BlobServiceClient>();
host.Run();
