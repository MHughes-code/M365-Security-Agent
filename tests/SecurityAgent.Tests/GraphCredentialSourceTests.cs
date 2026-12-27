using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

using Xunit;

namespace SecurityAgent.Tests;

public class GraphCredentialSourceTests
{
    private const string BaseUrl = "https://graph.example.test/v1.0";
    private const string EmptyPage = """{"value":[]}""";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ReadsBothCollectionsAndProjectsOnlyAllowedFields()
    {
        var valid = new
        {
            keyId = Guid.NewGuid(), displayName = new string('A', 105), startDateTime = "bad",
            endDateTime = "2026-12-01T00:00:00Z", hint = "ignored", key = "ignored",
            customKeyIdentifier = "ignored", secretText = string.Concat("ig", "nored")
        };
        var owner = new { id = Guid.NewGuid(), appId = Guid.NewGuid(), displayName = new string('B', 105) };
        var ownerWithoutCredentials = new { id = Guid.NewGuid(), appId = Guid.NewGuid() };
        var pages = new[]
        {
            JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["value"] = new object[]
                {
                    new { owner.id, owner.appId, owner.displayName, passwordCredentials = new object[] { valid, new { keyId = "bad" } } },
                    new { id = "bad", appId = Guid.NewGuid() },
                    ownerWithoutCredentials
                },
                ["@odata.nextLink"] = BaseUrl + "/applications?$skiptoken=opaque"
            }),
            EmptyPage,
            JsonSerializer.Serialize(new
            {
                value = new object[]
                {
                    new { owner.id, owner.appId, owner.displayName, keyCredentials = new[] { valid } },
                    new { id = Guid.NewGuid(), appId = "bad" }
                }
            })
        };
        var (source, handler, _) = Create((index, _) => Response(pages[index]));

        var scan = await source.ScanAsync(Ct);

        Assert.Equal(2, scan.Owners.Count);
        Assert.DoesNotContain(scan.Owners, candidate => candidate.ObjectId == ownerWithoutCredentials.id);
        Assert.Equal(2, scan.SkippedOwners);
        Assert.Equal(1, scan.SkippedCredentials);
        Assert.Equal(CredentialKind.Secret, Assert.Single(scan.Owners[0].Credentials).Kind);
        Assert.Equal(CredentialKind.Certificate, Assert.Single(scan.Owners[1].Credentials).Kind);
        Assert.Null(scan.Owners[0].Credentials[0].StartDateTime);
        Assert.Equal(100, scan.Owners[0].Credentials[0].DisplayName!.Length);
        Assert.Equal(100, scan.Owners[0].DisplayName.Length);
        var records = JsonSerializer.Serialize(scan);
        Assert.DoesNotContain("ignored", records);
        foreach (var field in new[] { "hint", "secretText", "key", "customKeyIdentifier" })
            Assert.DoesNotContain($"\"{field}\"", records, StringComparison.OrdinalIgnoreCase);

        const string selection = "$select=id,appId,displayName,passwordCredentials,keyCredentials";
        Assert.Equal(BaseUrl + $"/applications?{selection}&$top=999", handler.Urls[0]);
        Assert.Equal(BaseUrl + "/applications?$skiptoken=opaque", handler.Urls[1]);
        Assert.Equal(BaseUrl + $"/servicePrincipals?{selection},servicePrincipalType&$top=100", handler.Urls[2]);
    }

    [Fact]
    public async Task IgnoresManagedIdentitiesBeforeValidatingIdsOrCredentialsOnLaterPages()
    {
        var nextLink = BaseUrl + "/servicePrincipals?$skiptoken=opaque";
        var appPrincipalId = Guid.NewGuid();
        var keyCredential = new { keyId = Guid.NewGuid(), endDateTime = "2026-12-01T00:00:00Z" };
        var pages = new[]
        {
            EmptyPage,
            JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["value"] = Array.Empty<object>(),
                ["@odata.nextLink"] = nextLink
            }),
            JsonSerializer.Serialize(new
            {
                value = new object[]
                {
                    new
                    {
                        id = Guid.NewGuid(), appId = "bad", servicePrincipalType = "managedidentity",
                        keyCredentials = new[] { keyCredential }, passwordCredentials = new[] { new { keyId = "bad" } }
                    },
                    new
                    {
                        id = appPrincipalId, appId = Guid.NewGuid(), servicePrincipalType = "Application",
                        keyCredentials = new[] { keyCredential }
                    }
                }
            })
        };
        var (source, handler, _) = Create((index, _) => Response(pages[index]));

        var scan = await source.ScanAsync(Ct);

        Assert.Equal(appPrincipalId, Assert.Single(scan.Owners).ObjectId);
        Assert.Equal(1, scan.ManagedIdentities);
        Assert.Equal(0, scan.SkippedOwners);
        Assert.Equal(0, scan.SkippedCredentials);
        Assert.Equal(nextLink, handler.Urls[2]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CapsEachCollectionAtOneHundredPages(bool exceed)
    {
        var (source, handler, _) = Create((index, uri) =>
        {
            var page = index % 100 + 1;
            var next = uri.AbsolutePath.Contains("applications", StringComparison.Ordinal) ? "applications" : "servicePrincipals";
            return Response(page < 100 || exceed
                ? JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["value"] = Array.Empty<object>(),
                    ["@odata.nextLink"] = $"{BaseUrl}/{next}?page={page + 1}"
                })
                : EmptyPage);
        });

        if (exceed)
        {
            var error = await Assert.ThrowsAsync<DirectoryResponseException>(() => source.ScanAsync(Ct));
            Assert.Equal((HttpStatusCode)0, error.StatusCode);
        }
        else
        {
            await source.ScanAsync(Ct);
        }

        Assert.Equal(exceed ? 100 : 200, handler.Urls.Count);
    }

    [Theory]
    [InlineData("https://graph.example.test.other.test/v1.0/applications")]
    [InlineData("http://graph.example.test/v1.0/applications")]
    [InlineData("https://graph.example.test:8443/v1.0/applications")]
    [InlineData("/v1.0/applications")]
    public async Task RejectsMalformedOrOffOriginNextLink(string nextLink)
    {
        var (source, handler, _) = Create((_, _) => Response(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["value"] = Array.Empty<object>(),
            ["@odata.nextLink"] = nextLink
        })));
        var error = await Assert.ThrowsAsync<DirectoryResponseException>(() => source.ScanAsync(Ct));
        Assert.Equal("0", error.Message);
        Assert.Single(handler.Urls);
    }

    [Theory]
    [InlineData(false, 90, 60)]
    [InlineData(true, null, 10)]
    public async Task AppliesOneBoundedRetry(bool fail, int? retryAfter, int expectedDelay)
    {
        var (source, handler, delays) = Create((index, _) =>
        {
            if (index > 0 && !fail)
                return Response(EmptyPage);

            var response = Response("ignored", HttpStatusCode.TooManyRequests);
            if (retryAfter is { } seconds)
                response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(seconds));
            return response;
        });

        if (fail)
        {
            var error = await Assert.ThrowsAsync<DirectoryResponseException>(() => source.ScanAsync(Ct));
            Assert.Equal("429", error.Message);
        }
        else
        {
            await source.ScanAsync(Ct);
        }

        Assert.Equal(TimeSpan.FromSeconds(expectedDelay), Assert.Single(delays));
        Assert.Equal(handler.Urls[0], handler.Urls[1]);
        Assert.Equal(fail ? 2 : 3, handler.Urls.Count);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "private error body", "403")]
    [InlineData(HttpStatusCode.OK, "not JSON", "0")]
    [InlineData(HttpStatusCode.OK, "{}", "0")]
    [InlineData(HttpStatusCode.OK, "{\"value\":null}", "0")]
    public async Task ErrorsContainOnlyTheStatus(HttpStatusCode status, string body, string expected)
    {
        var (source, _, _) = Create((_, _) => Response(body, status));
        var error = await Assert.ThrowsAsync<DirectoryResponseException>(() => source.ScanAsync(Ct));
        Assert.Equal(expected, error.Message);
        Assert.Null(error.InnerException);
    }

    private static HttpResponseMessage Response(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body) };

    private static (GraphCredentialSource Source, Handler Handler, List<TimeSpan> Delays)
        Create(Func<int, Uri, HttpResponseMessage> getPage)
    {
        var handler = new Handler(getPage);
        var delays = new List<TimeSpan>();
        var source = new GraphCredentialSource(handler, _ => Task.FromResult("example-token"),
            new AgentConfiguration { GraphBaseUrl = BaseUrl }, (delay, token) =>
            {
                Assert.True(token.CanBeCanceled);
                delays.Add(delay);
                return Task.CompletedTask;
            });
        return (source, handler, delays);
    }

    private sealed class Handler(Func<int, Uri, HttpResponseMessage> getPage) : HttpMessageHandler,
        IHttpClientFactory
    {
        public List<string> Urls { get; } = [];

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.True(ct.CanBeCanceled);
            var index = Urls.Count;
            Urls.Add(request.RequestUri!.AbsoluteUri);
            return Task.FromResult(getPage(index, request.RequestUri));
        }
    }
}
