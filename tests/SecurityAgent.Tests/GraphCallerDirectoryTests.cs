using System.Net;
using System.Text.Json;
using SecurityAgent.Config;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class GraphCallerDirectoryTests
{
    private const string GraphUrl = "https://graph.example.com/v1.0";
    private static readonly Guid UserId = Guid.Parse("10000000-0000-0000-0000-00000000000a");
    private static readonly Guid GroupId = Guid.Parse("20000000-0000-0000-0000-00000000000b");

    [Fact]
    public async Task GetUserRequestsExpectedFieldsAndReadsValidUser()
    {
        var body = $$"""
            {"id":"{{UserId:D}}","displayName":"Example User","userPrincipalName":"user@example.com",
              "mail":"mail@example.com","accountEnabled":true,"userType":"Member"}
            """;
        var handler = new StubHandler(HttpStatusCode.OK, body);

        var user = await Create(handler).GetUserAsync(UserId, TestContext.Current.CancellationToken);

        Assert.Equal(new DirectoryUser(UserId.ToString("D"), "Example User", "user@example.com",
            "mail@example.com", true, "Member"), user);
        Assert.Equal(HttpMethod.Get, handler.Method);
        Assert.Equal($"{GraphUrl}/users/{UserId:D}?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType",
            handler.RequestUrl);
    }

    [Fact]
    public async Task GetUserReturnsNullFor404()
    {
        var directory = Create(new(HttpStatusCode.NotFound, ""));

        Assert.Null(await directory.GetUserAsync(UserId, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GetUserFailureOnlyIncludesStatusCode()
    {
        var directory = Create(new(HttpStatusCode.InternalServerError, "example response body"));

        var exception = await Assert.ThrowsAsync<DirectoryResponseException>(() =>
            directory.GetUserAsync(UserId, TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.InternalServerError, exception.StatusCode);
        Assert.Equal("500", exception.Message);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("""{"id":"20000000-0000-0000-0000-00000000000b","userPrincipalName":"user@example.com","accountEnabled":true,"userType":"Member"}""")]
    [InlineData("""{"id":"10000000-0000-0000-0000-00000000000a","userPrincipalName":"user@example.com","userType":"Member"}""")]
    [InlineData("""{"id":"10000000-0000-0000-0000-00000000000a","userPrincipalName":"user@example.com","accountEnabled":"true","userType":"Member"}""")]
    [InlineData("""{"id":"10000000-0000-0000-0000-00000000000a","userPrincipalName":"user@example.com","accountEnabled":true}""")]
    [InlineData("""{"id":"10000000-0000-0000-0000-00000000000a","userPrincipalName":" ","accountEnabled":true,"userType":"Member"}""")]
    public async Task GetUserRejectsInvalidDirectoryPayload(string body)
    {
        var directory = Create(new(HttpStatusCode.OK, body));

        var exception = await Assert.ThrowsAsync<DirectoryResponseException>(() =>
            directory.GetUserAsync(UserId, TestContext.Current.CancellationToken));

        Assert.Null(exception.InnerException);
        Assert.Equal("Invalid directory response.", exception.Message);
    }

    [Theory]
    [InlineData("""{"value":["{20000000-0000-0000-0000-00000000000B}"]}""", true)]
    [InlineData("""{"value":["10000000-0000-0000-0000-00000000000a"]}""", false)]
    [InlineData("""{"value":[]}""", false)]
    public async Task GroupCheckPostsCanonicalIdAndComparesAsGuid(string responseBody, bool expected)
    {
        var handler = new StubHandler(HttpStatusCode.OK, responseBody);

        var result = await Create(handler).IsMemberOfGroupAsync(UserId, GroupId, TestContext.Current.CancellationToken);

        Assert.Equal(expected, result);
        Assert.Equal(HttpMethod.Post, handler.Method);
        Assert.Equal($"{GraphUrl}/users/{UserId:D}/checkMemberGroups", handler.RequestUrl);
        using var requestBody = JsonDocument.Parse(Assert.IsType<string>(handler.RequestBody));
        Assert.Equal(GroupId.ToString("D"), Assert.Single(requestBody.RootElement.GetProperty("groupIds").EnumerateArray()).GetString());
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"value":"unexpected"}""")]
    [InlineData("""{"value":["20000000-0000-0000-0000-00000000000b",5]}""")]
    public async Task GroupCheckRejectsInvalidValue(string body)
    {
        var directory = Create(new(HttpStatusCode.OK, body));

        await Assert.ThrowsAsync<DirectoryResponseException>(() =>
            directory.IsMemberOfGroupAsync(UserId, GroupId, TestContext.Current.CancellationToken));
    }

    private static GraphCallerDirectory Create(StubHandler handler) =>
        new(new StubClientFactory(handler), _ => Task.FromResult("test-token"), new AgentConfiguration { GraphBaseUrl = GraphUrl });

    private sealed class StubClientFactory(StubHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler);
    }

    private sealed class StubHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public HttpMethod? Method { get; private set; }
        public string? RequestUrl { get; private set; }
        public string? RequestBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Method = request.Method;
            RequestUrl = request.RequestUri?.AbsoluteUri;
            if (request.Content is not null)
                RequestBody = await request.Content.ReadAsStringAsync(cancellationToken);

            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal("test-token", request.Headers.Authorization?.Parameter);
            return new HttpResponseMessage(status) { Content = new StringContent(body) };
        }
    }
}
