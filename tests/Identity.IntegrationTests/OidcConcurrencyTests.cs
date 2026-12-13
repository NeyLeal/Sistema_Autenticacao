using System.Net;
using Identity.Api.Commands;
using Identity.Api.Oidc;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.IntegrationTests;

public sealed class OidcConcurrencyTests : IAsyncLifetime
{
    private static readonly TimeSpan Settle = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    private readonly DatabaseFixture _database = new();
    private readonly string _masterKey = OidcKeyHarness.NewMasterKey();

    public ValueTask InitializeAsync() => _database.InitializeAsync();

    public ValueTask DisposeAsync() => _database.DisposeAsync();

    [Fact]
    public async Task EmergencyRotation_WaitsForTheKeySetResponseInFlight()
    {
        var pause = new Pause();
        await using var first = await StartAsync(
            register: false,
            services: collection => collection.AddOpenIddict().AddServer(server =>
                server.AddEventHandler<ApplyJsonWebKeySetResponseContext>(handler => handler
                    .UseInlineHandler(async _ => await pause.HoldAsync())
                    .SetOrder(int.MinValue + 100_000))));
        await using var second = await StartAsync(register: false);
        var compromised = await second.KeyIdsAsync();

        pause.Arm();
        var publication = first.KeyIdsAsync();
        await pause.Reached.WaitAsync(Limit, TestContext.Current.CancellationToken);
        var rotation = RotateAsync(second);
        await Task.Delay(Settle, TestContext.Current.CancellationToken);

        Assert.False(rotation.IsCompleted);

        pause.Release();

        Assert.Equal(compromised, await publication);
        Assert.Equal(EmergencyKeyRotationCommand.Success, await rotation);
        Assert.Empty((await first.KeyIdsAsync()).Intersect(compromised));
        Assert.Empty((await second.KeyIdsAsync()).Intersect(compromised));
    }

    [Fact]
    public async Task EmergencyRotation_WaitsForTheValidationInFlight()
    {
        var pause = new Pause();
        await using var first = await StartAsync(
            services: collection => collection.AddOpenIddict().AddServer(server =>
                server.AddEventHandler<HandleIntrospectionRequestContext>(handler => handler
                    .UseInlineHandler(async _ => await pause.HoldAsync())
                    .SetOrder(int.MaxValue - 50_000))));
        await using var second = await StartAsync(register: false);
        var resource = await first.RegisterResourceAsync();
        var service = await first.RegisterServiceAsync(resource.Id);
        var (_, issued, _) = await first.ServiceTokenAsync(service);
        var token = issued.Text("access_token");

        pause.Arm();
        var validation = first.IsActiveAsync(resource, token);
        await pause.Reached.WaitAsync(Limit, TestContext.Current.CancellationToken);
        var rotation = RotateAsync(second);
        await Task.Delay(Settle, TestContext.Current.CancellationToken);

        Assert.False(rotation.IsCompleted);

        pause.Release();

        Assert.True(await validation);
        Assert.Equal(EmergencyKeyRotationCommand.Success, await rotation);
        Assert.False(await first.IsActiveAsync(resource, token));
        Assert.False(await second.IsActiveAsync(resource, token));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Revocation_WhileAnotherInstanceIsIssuing_LeavesTheWholeChainInactive(bool tokensAlreadyCreated)
    {
        var pause = new Pause();
        await using var first = await StartAsync();
        await using var second = await StartAsync(
            register: false,
            services: collection => collection.AddOpenIddict().AddServer(server =>
            {
                if (tokensAlreadyCreated)
                {
                    server.AddEventHandler<ApplyTokenResponseContext>(handler => handler
                        .UseInlineHandler(async _ => await pause.HoldAsync())
                        .SetOrder(int.MinValue + 100_000));
                }
                else
                {
                    server.AddEventHandler<ProcessSignInContext>(handler => handler
                        .UseInlineHandler(async _ => await pause.HoldAsync())
                        .SetOrder(int.MinValue + 100_000));
                }
            }));
        var resource = await first.RegisterResourceAsync();
        var client = await first.RegisterApplicationAsync(resource.Id);
        Assert.Equal(HttpStatusCode.NoContent, await first.Browser.TrySignInAsync(first.Email));
        var tokens = await first.LoginAsAsync(client);

        pause.Arm();
        var issuance = second.RefreshAsAsync(client, tokens.Text("refresh_token"));
        await pause.Reached.WaitAsync(Limit, TestContext.Current.CancellationToken);
        var (revoked, _) = await first.PostTokenAsync(
            OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));

        Assert.Equal(HttpStatusCode.OK, revoked);
        Assert.False(await first.IsActiveAsync(resource, tokens.Text("access_token")));

        pause.Release();
        var (status, body, _) = await issuance;

        if (tokensAlreadyCreated)
        {
            Assert.Equal(HttpStatusCode.OK, status);
        }

        if (status != HttpStatusCode.OK)
        {
            Assert.False(body.TryGetProperty("access_token", out _));
            return;
        }

        foreach (var instance in new[] { first, second })
        {
            Assert.False(await instance.IsActiveAsync(resource, body.Text("access_token")));
            Assert.Equal(HttpStatusCode.Unauthorized, (await instance.UserInfoAsync(body.Text("access_token"))).Status);
            var (renewal, _, _) = await instance.RefreshAsAsync(client, body.Text("refresh_token"));
            Assert.Equal(HttpStatusCode.BadRequest, renewal);
        }
    }

    private static Task<int> RotateAsync(OidcHarness oidc) =>
        EmergencyKeyRotationCommand.RotateAsync(
            oidc.Host.Services,
            oidc.Host.Services.GetRequiredService<OidcSettings>(),
            TextWriter.Null,
            TestContext.Current.CancellationToken);

    private Task<OidcHarness> StartAsync(bool register = true, Action<IServiceCollection>? services = null) =>
        OidcHarness.StartAsync(
            _database.ApplicationConnectionString,
            OidcKeyHarness.Managed(_masterKey),
            register: register,
            signIn: false,
            account: register,
            configureServices: services);

    private sealed class Pause
    {
        private readonly TaskCompletionSource _reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _armed;

        public Task Reached => _reached.Task;

        public void Arm() => Interlocked.Exchange(ref _armed, 1);

        public void Release() => _released.TrySetResult();

        public async Task HoldAsync()
        {
            if (Interlocked.CompareExchange(ref _armed, 0, 1) != 1)
            {
                return;
            }

            _reached.TrySetResult();
            await _released.Task.WaitAsync(Limit);
        }
    }
}
