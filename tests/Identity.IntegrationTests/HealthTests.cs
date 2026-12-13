using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace Identity.IntegrationTests;

public sealed class HealthTests
{
    private const string LocalConnectionString =
        "Server=localhost;Database=master;Integrated Security=True;TrustServerCertificate=True";

    private static readonly TimeSpan ReadinessLimit = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task Live_WithUnreachableDatabase_ReturnsHealthy()
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = factory.CreateClient();

        using var response = await client.GetAsync("/health/live", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Ready_WithReachableDatabase_ReturnsHealthy()
    {
        var connectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Identity");
        await using var factory = new ApiFactory(
            string.IsNullOrWhiteSpace(connectionString) ? LocalConnectionString : connectionString);
        using var client = factory.CreateClient();

        using var response = await client.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Ready_WithUnreachableDatabase_ReturnsUnhealthyWithoutDetails()
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableConnectionString);
        using var client = factory.CreateClient();
        var elapsed = Stopwatch.StartNew();

        using var response = await client.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        Assert.True(elapsed.Elapsed < ReadinessLimit);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("Unhealthy", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.NotEmpty(factory.Logs.Entries);
        Assert.All(factory.Logs.Entries, entry =>
        {
            Assert.DoesNotContain("Server=", entry, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Database=", entry, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Integrated Security", entry, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public async Task Ready_WithSilentServer_StopsAtTheCheckTimeout()
    {
        using var silentServer = new TcpListener(IPAddress.Loopback, 0);
        silentServer.Start();
        var port = ((IPEndPoint)silentServer.LocalEndpoint).Port;
        await using var factory = new ApiFactory(
            $"Server=127.0.0.1,{port};Database=SilentCatalog;Integrated Security=True;Connect Timeout=30");
        using var client = factory.CreateClient();
        var elapsed = Stopwatch.StartNew();

        using var response = await client.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        Assert.True(elapsed.Elapsed < ReadinessLimit);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("Unhealthy", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
}
