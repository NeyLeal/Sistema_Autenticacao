using Identity.Application.Oidc;
using Identity.Domain.Oidc;

namespace Identity.UnitTests;

public sealed class OidcRulesTests
{
    [Theory]
    [InlineData("https://app.example/callback", false, true)]
    [InlineData("https://app.example:8443/cb?x=1", false, true)]
    [InlineData("http://127.0.0.1:5000/cb", true, true)]
    [InlineData("http://[::1]:5000/cb", true, true)]
    [InlineData("http://127.0.0.1:5000/cb", false, false)]
    [InlineData("http://localhost/cb", true, false)]
    [InlineData("http://app.example/cb", true, false)]
    [InlineData("javascript:alert(1)", false, false)]
    [InlineData("https://app.example/cb#frag", false, false)]
    [InlineData("https://app.example/cb#", false, false)]
    [InlineData("https://*.app.example/cb", false, false)]
    [InlineData("https://user:pass@app.example/cb", false, false)]
    [InlineData("https://app.example/a\\b", false, false)]
    [InlineData("https://app.example/a b", false, false)]
    [InlineData("/relativo", false, false)]
    [InlineData("", false, false)]
    [InlineData(null, false, false)]
    public void ClientUri_AcceptsOnlySafeAddresses(string? value, bool allowLoopbackHttp, bool expected) =>
        Assert.Equal(expected, ClientUriRules.IsAcceptable(value, allowLoopbackHttp));

    [Fact]
    public void ClientUri_RefusesVeryLongAddresses() =>
        Assert.False(ClientUriRules.IsAcceptable($"https://app.example/{new string('a', 2100)}", false));

    [Theory]
    [InlineData("/connect/authorize?client_id=a&state=b", true)]
    [InlineData("/connect/authorize?", true)]
    [InlineData("//evil.example", false)]
    [InlineData("/\\evil.example", false)]
    [InlineData("%2F%2Fevil.example", false)]
    [InlineData("/%2Fevil.example", false)]
    [InlineData("https://evil.example/connect/authorize?x=1", false)]
    [InlineData("/connect/authorizeX", false)]
    [InlineData("/connect/authorize?x=1\r\nLocation: https://evil.example", false)]
    [InlineData("/connect/authorize?x=%0d%0a", false)]
    [InlineData("/connect/authorize?x=\\evil", false)]
    [InlineData("/connect/authorize/../../x", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void ReturnPath_AcceptsOnlyTheAuthorizeEndpoint(string? value, bool expected) =>
        Assert.Equal(expected, AuthorizationReturnPath.IsValid(value));

    [Fact]
    public void ReturnPath_RefusesVeryLongValues() =>
        Assert.False(AuthorizationReturnPath.IsValid($"{AuthorizationReturnPath.Prefix}{new string('a', 5000)}"));

    [Fact]
    public async Task RegisterClient_ConfidentialClientGetsASecretShownOnce()
    {
        var store = new FakeClientStore();

        var result = await new RegisterClient(store, allowLoopbackHttp: false).HandleAsync(
            Request(confidential: true), TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.Registered, result.Status);
        Assert.NotNull(result.Secret);
        Assert.True(result.Secret!.Length >= 43);
        Assert.Equal(result.Secret, store.Created.Single().Secret);
        Assert.DoesNotContain(result.Secret, result.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(result.Secret, store.Created.Single().ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RegisterClient_PublicClientHasNoSecret()
    {
        var result = await new RegisterClient(new FakeClientStore(), false).HandleAsync(
            Request(confidential: false), TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.Registered, result.Status);
        Assert.Null(result.Secret);
    }

    [Theory]
    [InlineData("ab")]
    [InlineData("-comeca-mal")]
    [InlineData("tem espaco")]
    [InlineData("tem/barra")]
    [InlineData(null)]
    public async Task RegisterClient_RefusesInvalidClientIds(string? clientId)
    {
        var result = await new RegisterClient(new FakeClientStore(), false).HandleAsync(
            Request() with { ClientId = clientId }, TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.InvalidClientId, result.Status);
    }

    [Fact]
    public async Task RegisterClient_RefusesRepeatedClientIdsWithoutANewSecret()
    {
        var store = new FakeClientStore();
        var handler = new RegisterClient(store, false);
        await handler.HandleAsync(Request(), TestContext.Current.CancellationToken);

        var repeated = await handler.HandleAsync(Request(), TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.DuplicateClientId, repeated.Status);
        Assert.Null(repeated.Secret);
        Assert.Single(store.Created);
    }

    [Theory]
    [InlineData("http://app.example/cb")]
    [InlineData("https://app.example/cb#x")]
    [InlineData("javascript:alert(1)")]
    public async Task RegisterClient_RefusesInsecureRedirectAddresses(string redirect)
    {
        var result = await new RegisterClient(new FakeClientStore(), false).HandleAsync(
            Request() with { RedirectUris = [redirect] }, TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.InvalidRedirectUri, result.Status);
    }

    [Fact]
    public async Task RegisterClient_RefusesMissingRedirectsAndInsecureLogoutAddresses()
    {
        var handler = new RegisterClient(new FakeClientStore(), false);

        var none = await handler.HandleAsync(Request() with { RedirectUris = [] }, TestContext.Current.CancellationToken);
        var logout = await handler.HandleAsync(
            Request() with { PostLogoutRedirectUris = ["http://app.example/saiu"] },
            TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.InvalidRedirectUri, none.Status);
        Assert.Equal(ClientRegistrationStatus.InvalidRedirectUri, logout.Status);
    }

    [Fact]
    public async Task RegisterClient_AllowsLoopbackHttpOnlyWhenEnabled()
    {
        var request = Request() with { RedirectUris = ["http://127.0.0.1:5000/cb"] };

        var refused = await new RegisterClient(new FakeClientStore(), false).HandleAsync(
            request, TestContext.Current.CancellationToken);
        var allowed = await new RegisterClient(new FakeClientStore(), true).HandleAsync(
            request, TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.InvalidRedirectUri, refused.Status);
        Assert.Equal(ClientRegistrationStatus.Registered, allowed.Status);
    }

    private static ClientRegistrationRequest Request(bool confidential = true) => new(
        "cliente-teste",
        "Cliente de teste",
        confidential,
        AllowRefresh: true,
        ["https://app.example/callback"],
        ["https://app.example/saiu"]);

    private sealed class FakeClientStore : IClientStore
    {
        public List<NewClient> Created { get; } = [];

        public Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken) =>
            Task.FromResult(Created.Any(client => client.ClientId == clientId));

        public Task<bool> IsResourceAsync(string clientId, CancellationToken cancellationToken) =>
            Task.FromResult(Created.Any(client => client.ClientId == clientId && client.IsResource));

        public Task<bool> TryCreateAsync(NewClient client, CancellationToken cancellationToken)
        {
            Created.Add(client);
            return Task.FromResult(true);
        }
    }
}
