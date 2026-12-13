using System.Net;
using System.Text.Json;

namespace Identity.IntegrationTests;

public sealed class OidcFlowTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    [Fact]
    public async Task AuthorizationCodeFlow_WithPkce_IssuesTokensAndUserInfo()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);

        using var authorize = await oidc.AuthorizeAsync(oidc.AuthorizeQuery());
        var returned = OidcHarness.Parameters(authorize.Headers.Location!);
        var (status, body, raw) = await oidc.ExchangeCodeAsync(returned["code"]);

        Assert.Equal(HttpStatusCode.Redirect, authorize.StatusCode);
        Assert.StartsWith(OidcHarness.Redirect, authorize.Headers.Location!.ToString(), StringComparison.Ordinal);
        Assert.Equal("estado-1", returned["state"]);
        Assert.Equal(ApiFactory.Issuer, returned["iss"]);
        Assert.True(authorize.Headers.CacheControl?.NoStore);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.True(body.TryGetProperty("access_token", out var access));
        Assert.True(body.TryGetProperty("refresh_token", out var refresh));
        Assert.True(body.TryGetProperty("id_token", out var identity));
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.DoesNotContain(oidc.Email, raw, StringComparison.Ordinal);
        Assert.NotNull(refresh.GetString());

        var claims = OidcHarness.Payload(identity.GetString()!);
        Assert.Equal(ApiFactory.Issuer, claims.GetProperty("iss").GetString());
        Assert.Equal(oidc.ClientId, claims.GetProperty("aud").ToString().Trim('[', ']', '"', ' ', '\n', '\r'));
        Assert.Equal("nonce-1", claims.GetProperty("nonce").GetString());
        Assert.True(claims.TryGetProperty("auth_time", out _));
        Assert.Equal(oidc.Email, claims.GetProperty("email").GetString());

        var (infoStatus, info) = await oidc.UserInfoAsync(access.GetString()!);
        Assert.Equal(HttpStatusCode.OK, infoStatus);
        Assert.Equal(claims.GetProperty("sub").GetString(), info.GetProperty("sub").GetString());
        Assert.Equal(oidc.Email, info.GetProperty("email").GetString());

        var (reuseStatus, reuse, _) = await oidc.ExchangeCodeAsync(returned["code"]);
        Assert.Equal(HttpStatusCode.BadRequest, reuseStatus);
        Assert.Equal("invalid_grant", reuse.GetProperty("error").GetString());
    }
}
