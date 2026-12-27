using System.Buffers.Binary;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using SecurityAgent.Config;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class DocumentationTests
{
    private static readonly string Root = FindRepositoryRoot();
    private static readonly Regex InlineLink = new(@"!?\[[^\]\r\n]+\]\(\s*(?:<(?<target>[^>]+)>|(?<target>[^\s)]+))[^\r\n)]*\)");
    private static readonly Regex ReferenceDefinition = new(@"(?m)^ {0,3}\[(?<id>[^\]\r\n]+)\]:[ \t]*(?:<(?<target>[^>]+)>|(?<target>[^\s]+))");
    private static readonly Regex ReferenceUse = new(@"!?\[(?<label>[^\]\r\n]+)\]\[(?<id>[^\]\r\n]*)\]");
    private static readonly Regex Heading = new(@"(?m)^ {0,3}#{1,6}[ \t]+(?<title>.+?)(?:[ \t]+#+)?[ \t]*\r?$");
    private static readonly Regex Address = new(@"(?i)[\w.+-]+@(?<domain>(?:[a-z0-9-]+\.)+[a-z0-9-]+)");
    private static readonly Regex GuidText = new(@"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b");

    [Fact]
    public void NuGetAuditFailsRestoreForHighAndCriticalAdvisoriesOnlyInAzurePipelines()
    {
        var project = XElement.Load(Path.Combine(Root, "Directory.Build.props"));
        var properties = Assert.Single(project.Elements("PropertyGroup"));
        Assert.Null(properties.Attribute("Condition"));
        Assert.Equal("true", (string?)properties.Element("NuGetAudit"));
        Assert.Equal("all", (string?)properties.Element("NuGetAuditMode"));
        Assert.Equal("low", (string?)properties.Element("NuGetAuditLevel"));

        var warningsAsErrors = Assert.Single(properties.Elements("WarningsAsErrors"));
        Assert.Equal("'$(TF_BUILD)' == 'True'", (string?)warningsAsErrors.Attribute("Condition"));
        Assert.Equal(new[] { "$(WarningsAsErrors)", "NU1903", "NU1904" }, warningsAsErrors.Value.Split(';'));
    }

    [Fact]
    public void ConfigurationDocumentsEachSettingOnce()
    {
        string[] additionalKeys =
        [
            // Root Key Vault settings and keys owned by the Functions and storage configuration.
            "KeyVaultUri", "KeyVault__ClientSecretName", "KeyVault__OpenAiKeyName",
            "AzureWebJobsStorage", "AzureWebJobsStorage__accountName", "AzureWebJobsStorage__blobServiceUri",
            "AzureWebJobsStorage__tableServiceUri", "AzureWebJobsStorage__clientId",
            "AzureWebJobsStorage__managedIdentityResourceId", "AzureWebJobsStorage__credential",
            "AzureWebJobsStorage__queueServiceUri", "AzureWebJobs.CredentialMonitorTimer.Disabled",
            "APPLICATIONINSIGHTS_CONNECTION_STRING", "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
            "FUNCTIONS_WORKER_RUNTIME"
        ];
        using var template = ReadJson("local.settings.template.json");
        var expected = SettingNames<AgentConfiguration>().Concat(SettingNames<BotConfiguration>())
            .Concat(additionalKeys)
            .Concat(template.RootElement.GetProperty("Values").EnumerateObject()
                .Select(property => property.Name.Replace(":", "__", StringComparison.Ordinal)))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal);
        var actual = Regex.Matches(WithoutFences(File.ReadAllText(Path.Combine(Root, "docs", "CONFIGURATION.md"))),
                @"(?m)^\|\s*`([^`]+)`\s*\|")
            .Select(match => match.Groups[1].Value)
            .Order(StringComparer.Ordinal);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void AllFeaturesGrantExampleMatchesDocumentedRuntimeRoles()
    {
        var setup = File.ReadAllText(Path.Combine(Root, "docs", "SETUP.md"));
        var permissions = File.ReadAllText(Path.Combine(Root, "docs", "PERMISSIONS.md"));
        var example = Regex.Match(setup,
            @"\*\*All features\.\*\*[^\r\n]*\s+```powershell\s+(?<command>.*?)\s+```", RegexOptions.Singleline);
        Assert.True(example.Success, "SETUP.md is missing the All features PowerShell example.");
        var command = example.Groups["command"].Value;
        Assert.Contains("./scripts/Grant-ManagedIdentityApiPermissions.ps1", command, StringComparison.Ordinal);
        Assert.DoesNotContain("Mail.Send", command, StringComparison.OrdinalIgnoreCase);

        foreach (var api in new[] { "Graph", "Defender" })
        {
            var arguments = Regex.Match(command, $@"-{api}Permissions[ \t]+(?<roles>[\w.,]+)");
            Assert.True(arguments.Success, $"The All features example has no {api} role list.");
            var section = Regex.Match(permissions,
                $@"(?m)^### Managed identity {api} application permissions[^\r\n]*\r?\n(?<list>(?:(?!^#)[^\r\n]*\r?\n)*)");
            Assert.True(section.Success, $"PERMISSIONS.md has no managed identity {api} role section.");
            var documented = Regex.Matches(section.Groups["list"].Value, @"(?m)^- `(?<role>[\w.]+)`")
                .Select(match => match.Groups["role"].Value);

            Assert.Equal(documented.Order(StringComparer.Ordinal),
                arguments.Groups["roles"].Value.Split(',').Order(StringComparer.Ordinal));
        }
    }

    [Fact]
    public void RelativeLinksHaveCaseCorrectTargetsAndValidAnchors()
    {
        foreach (var file in MarkdownFiles())
        {
            var markdown = WithoutFences(File.ReadAllText(file));
            var references = ReferenceDefinition.Matches(markdown)
                .ToLookup(match => match.Groups["id"].Value, StringComparer.OrdinalIgnoreCase);
            foreach (Match usage in ReferenceUse.Matches(markdown))
            {
                var id = usage.Groups["id"].Value;
                if (id.Length == 0)
                    id = usage.Groups["label"].Value;
                Assert.True(references.Contains(id), $"{Relative(file)} has no definition for [{id}].");
            }

            // Definitions also cover shortcut links such as [name] and definitions used later in the page.
            var links = InlineLink.Matches(markdown).Concat(ReferenceDefinition.Matches(markdown));
            foreach (var match in links)
                CheckLink(file, match.Groups["target"].Value);
        }
    }

    [Fact]
    public void HeadingSlugsFollowGitHubExamplesAndDeduplicate()
    {
        const string fixture = """
            # This'll be a *Helpful* Section!
            ## Phase E — Remove grants
            ## Résumé + Findings
            ## Same heading
            ## Same heading
            ## Same heading-1
            ## Same heading
            ~~~markdown
            ## Ignore this
            ~~~
            """;
        Assert.Equal(
            ["thisll-be-a-helpful-section", "phase-e--remove-grants", "résumé--findings",
                "same-heading", "same-heading-1", "same-heading-1-1", "same-heading-2"],
            Anchors(fixture));
    }

    [Fact]
    public void ManifestTemplateDescribesOnePersonalBot()
    {
        using var document = ReadJson(Path.Combine("teams-app", "manifest.template.json"));
        var manifest = document.RootElement;
        Assert.Equal("1.30", manifest.GetProperty("manifestVersion").GetString());
        Assert.Equal("https://developer.microsoft.com/json-schemas/teams/v1.30/MicrosoftTeams.schema.json",
            manifest.GetProperty("$schema").GetString());
        Assert.Matches(@"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$", manifest.GetProperty("version").GetString()!);
        Assert.Matches(@"^#[0-9a-fA-F]{6}$", manifest.GetProperty("accentColor").GetString()!);
        Assert.Equal("{{APP_ID}}", manifest.GetProperty("id").GetString());
        Assert.Equal("{{APP_NAME}}", manifest.GetProperty("name").GetProperty("short").GetString());
        var developer = manifest.GetProperty("developer");
        Assert.Equal("{{DEVELOPER_NAME}}", developer.GetProperty("name").GetString());
        Assert.Equal("{{DEVELOPER_URL}}", developer.GetProperty("websiteUrl").GetString());
        Assert.Equal("{{PRIVACY_URL}}", developer.GetProperty("privacyUrl").GetString());
        Assert.Equal("{{TERMS_URL}}", developer.GetProperty("termsOfUseUrl").GetString());
        var description = manifest.GetProperty("description");
        Assert.InRange(description.GetProperty("short").GetString()!.Length, 1, 80);
        Assert.InRange(description.GetProperty("full").GetString()!.Length, 1, 4000);
        var bot = Assert.Single(manifest.GetProperty("bots").EnumerateArray());
        Assert.Equal("{{BOT_ID}}", bot.GetProperty("botId").GetString());
        Assert.Equal("personal", Assert.Single(bot.GetProperty("scopes").EnumerateArray()).GetString());
        Assert.False(manifest.TryGetProperty("validDomains", out _));
        Assert.False(manifest.TryGetProperty("webApplicationInfo", out _));
        Assert.False(manifest.TryGetProperty("authorization", out _));
        var icons = manifest.GetProperty("icons");
        Assert.Equal("color.png", icons.GetProperty("color").GetString());
        Assert.Equal("outline.png", icons.GetProperty("outline").GetString());
    }

    [Theory]
    [InlineData("color.png", 192)]
    [InlineData("outline.png", 32)]
    public void PackageIconsHaveExpectedPngDimensions(string name, int size)
    {
        using var stream = File.OpenRead(Path.Combine(Root, "teams-app", name));
        Span<byte> header = stackalloc byte[24];
        stream.ReadExactly(header);
        Assert.True(header[..8].SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }));
        Assert.Equal(13u, BinaryPrimitives.ReadUInt32BigEndian(header[8..12]));
        Assert.True(header[12..16].SequenceEqual("IHDR"u8));
        Assert.Equal(size, BinaryPrimitives.ReadInt32BigEndian(header[16..20]));
        Assert.Equal(size, BinaryPrimitives.ReadInt32BigEndian(header[20..24]));
    }

    [Fact]
    public void PublicDocumentationUsesExampleAddressesAndPublicIds()
    {
        string[] exampleDomains = ["example.com", "example.org", "example.net"];
        string[] publicIds =
        [
            Guid.Empty.ToString("D"),
            "00000003-0000-0000-c000-000000000000", // Microsoft Graph application ID.
            "fc780465-2017-40d4-a0c5-307022471b92"  // Defender for Endpoint application ID.
        ];
        var files = MarkdownFiles().Concat(new[] { "AGENTS.md", "local.settings.template.json" }
                .Select(name => Path.Combine(Root, name)))
            .Concat(Directory.EnumerateFiles(Path.Combine(Root, "teams-app"))
                .Where(file => Path.GetExtension(file) is not ".png"))
            .Distinct(StringComparer.Ordinal);
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            foreach (Match match in Address.Matches(text))
                Assert.True(exampleDomains.Contains(match.Groups["domain"].Value, StringComparer.OrdinalIgnoreCase),
                    $"{Relative(file)} contains an email address outside the example domains.");
            foreach (Match match in GuidText.Matches(text))
                Assert.True(publicIds.Contains(match.Value, StringComparer.OrdinalIgnoreCase),
                    $"{Relative(file)} contains a GUID outside the public allowlist.");
        }
    }

    private static string FindRepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "SecurityAgent.sln")))
                return directory.FullName;
        }

        throw new DirectoryNotFoundException("SecurityAgent.sln was not found above the test output directory.");
    }

    private static IEnumerable<string> SettingNames<T>() => typeof(T)
        .GetProperties(BindingFlags.Public | BindingFlags.Instance)
        .Where(property => property.SetMethod?.IsPublic is true)
        .Select(property => $"{typeof(T).Name}__{property.Name}");

    private static JsonDocument ReadJson(string file) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, file)));

    private static IEnumerable<string> MarkdownFiles() =>
        new[] { "README.md", "SECURITY.md", Path.Combine("teams-app", "README.md") }
            .Select(name => Path.Combine(Root, name))
            .Concat(Directory.EnumerateFiles(Path.Combine(Root, "docs"), "*.md"));

    private static string Relative(string file) => Path.GetRelativePath(Root, file);

    private static void CheckLink(string source, string link)
    {
        if (link.StartsWith("//", StringComparison.Ordinal) ||
            Regex.IsMatch(link, @"^[a-zA-Z][a-zA-Z0-9+.-]*:"))
            return;

        var pieces = link.Split('#', 2);
        var path = Uri.UnescapeDataString(pieces[0]);
        var target = path.Length == 0
            ? source
            : Path.GetFullPath(Path.Combine(Path.GetDirectoryName(source)!, path));
        Assert.True(ExistsWithExactCase(target), $"{Relative(source)} has a missing or mis-cased target: {link}");
        if (pieces.Length == 2 && pieces[1].Length > 0)
        {
            var fragment = Uri.UnescapeDataString(pieces[1]);
            Assert.True(Path.GetExtension(target) == ".md" && Anchors(File.ReadAllText(target)).Contains(fragment),
                $"{Relative(source)} has a missing heading anchor: {link}");
        }
    }

    private static bool ExistsWithExactCase(string path)
    {
        var relative = Relative(path);
        if (Path.IsPathRooted(relative))
            return false;

        var current = Root;
        foreach (var segment in relative.Split(Path.DirectorySeparatorChar))
        {
            if (segment == ".." || !Directory.Exists(current) ||
                !Directory.EnumerateFileSystemEntries(current).Any(entry =>
                    string.Equals(Path.GetFileName(entry), segment, StringComparison.Ordinal)))
                return false;
            current = Path.Combine(current, segment);
        }

        return File.Exists(current) || Directory.Exists(current);
    }

    private static IEnumerable<string> Anchors(string markdown)
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match heading in Heading.Matches(WithoutFences(markdown)))
        {
            var title = InlineLink.Replace(heading.Groups["title"].Value, match =>
                match.Value[(match.Value.IndexOf('[') + 1)..match.Value.IndexOf(']')]);
            title = Regex.Replace(title, @"<[^>]+>", "");
            var slug = Regex.Replace(title.ToLowerInvariant().Replace(' ', '-'), @"[^\p{L}\p{M}\p{N}_-]", "");
            var unique = slug;
            for (var number = 1; !used.Add(unique); number++)
                unique = $"{slug}-{number}";
            yield return unique;
        }
    }

    private static string WithoutFences(string markdown)
    {
        using var reader = new StringReader(markdown);
        var lines = new List<string>();
        string? fence = null;
        while (reader.ReadLine() is { } line)
        {
            var marker = Regex.Match(line, @"^ {0,3}(?<mark>`{3,}|~{3,})(?<tail>.*)$");
            if (fence is null && marker.Success)
                fence = marker.Groups["mark"].Value;
            else if (fence is not null && marker.Success && marker.Groups["mark"].Value.StartsWith(fence, StringComparison.Ordinal)
                     && string.IsNullOrWhiteSpace(marker.Groups["tail"].Value))
                fence = null;
            else if (fence is null)
                lines.Add(line);
        }

        return string.Join('\n', lines);
    }
}
