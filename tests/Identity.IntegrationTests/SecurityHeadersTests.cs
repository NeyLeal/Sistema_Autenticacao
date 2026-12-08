using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Identity.IntegrationTests;

public sealed class SecurityHeadersTests
{
    private const string TransportSecurityHeader = "Strict-Transport-Security";
    private const string ForeignHost = "evil.example";
    private const int MinimumTransportSecuritySeconds = 31536000;

    private static readonly Uri SecureAddress = new("https://localhost");
    private static readonly Uri PlainAddress = new("http://localhost");

    [Theory]
    [InlineData("/health/live", null, HttpStatusCode.OK)]
    [InlineData("/health/live", ForeignHost, HttpStatusCode.BadRequest)]
    [InlineData("/unknown", null, HttpStatusCode.Unauthorized)]
    [InlineData(ApiFactory.FailingPath, null, HttpStatusCode.InternalServerError)]
    [InlineData("/health/ready", null, HttpStatusCode.ServiceUnavailable)]
    public async Task Response_OfAnyStatus_CarriesSecurityHeaders(string path, string? host, HttpStatusCode status)
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = CreateClient(factory, SecureAddress);

        using var response = await SendAsync(client, path, host);

        Assert.Equal(status, response.StatusCode);
        Assert.Equal("default-src 'none'; frame-ancestors 'none'", Header(response, "Content-Security-Policy"));
        Assert.Equal("nosniff", Header(response, "X-Content-Type-Options"));
        Assert.Equal("no-referrer", Header(response, "Referrer-Policy"));
        Assert.Equal("DENY", Header(response, "X-Frame-Options"));
    }

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/unknown")]
    [InlineData(ApiFactory.FailingPath)]
    public async Task Production_SecureResponse_EnforcesTransportSecurityWithoutPreload(string path)
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = CreateClient(factory, SecureAddress);

        using var response = await SendAsync(client, path);
        var value = Header(response, TransportSecurityHeader);

        Assert.StartsWith("max-age=", value, StringComparison.Ordinal);
        Assert.True(int.Parse(value!["max-age=".Length..], null) >= MinimumTransportSecuritySeconds);
        Assert.DoesNotContain("preload", value, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("Development", "https://localhost")]
    [InlineData("Production", "http://localhost")]
    public async Task Response_InDevelopmentOrOverPlainHttp_OmitsTransportSecurity(string environment, string address)
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString, environment);
        using var client = CreateClient(factory, new Uri(address));

        using var response = await SendAsync(client, "/health/live");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains(TransportSecurityHeader));
    }

    [Fact]
    public async Task PlainRequest_WithHttpsPort_RedirectsToHttps()
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        await using var redirecting = factory.WithWebHostBuilder(builder => builder.UseSetting("https_port", "5443"));
        using var client = CreateClient(redirecting, PlainAddress);

        using var response = await SendAsync(client, "/health/live");

        Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        Assert.Equal(new Uri("https://localhost:5443/health/live"), response.Headers.Location);
    }

    [Fact]
    public async Task PlainRequest_WithForeignHost_IsRejectedInsteadOfRedirected()
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        await using var redirecting = factory.WithWebHostBuilder(builder => builder.UseSetting("https_port", "5443"));
        using var client = CreateClient(redirecting, PlainAddress);

        using var response = await SendAsync(client, "/health/live", ForeignHost);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal("nosniff", Header(response, "X-Content-Type-Options"));
    }

    private static HttpClient CreateClient(WebApplicationFactory<Program> factory, Uri address) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = address, AllowAutoRedirect = false });

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, string path, string? host = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Host = host;

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) || response.Content.Headers.TryGetValues(name, out values)
            ? string.Join(",", values)
            : null;
}
