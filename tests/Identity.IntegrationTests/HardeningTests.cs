using System.Net;
using System.Text.Json;

namespace Identity.IntegrationTests;

public sealed class HardeningTests
{
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Startup_WithoutConnectionString_FailsNamingOnlyTheKey(string connectionString)
    {
        using var factory = new ApiFactory(connectionString);

        var exception = Assert.Throws<InvalidOperationException>(() => factory.CreateClient());

        Assert.Equal("Configuração obrigatória ausente: ConnectionStrings:Identity", exception.Message);
    }

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/health/ready")]
    public async Task Request_WithForeignHost_ReturnsBadRequest(string path)
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Host = "evil.example";

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("/unknown")]
    [InlineData("/openapi/v1.json")]
    [InlineData("/swagger")]
    public async Task Production_UnmappedRoute_ReturnsNotFoundWithoutInternals(string path)
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(path, TestContext.Current.CancellationToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.DoesNotContain("Exception", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("   at ", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Production_UnhandledException_ReturnsProblemDetailsWithoutInternals()
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(ApiFactory.FailingPath, TestContext.Current.CancellationToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        using var problem = JsonDocument.Parse(body);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(
            ["status", "title", "traceId", "type"],
            problem.RootElement.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(ApiFactory.FailureMessage, body, StringComparison.Ordinal);
    }
}
