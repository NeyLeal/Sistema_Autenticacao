using System.Net;
using Identity.Api.Oidc;
using Identity.Domain.Oidc;
using Identity.Infrastructure.Oidc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.EntityFrameworkCore.Models;

namespace Identity.IntegrationTests;

public sealed class OidcAlgorithmPolicyTests : IAsyncLifetime
{
    private const string Signature = SecurityAlgorithms.RsaSha256;
    private const string KeyWrap = SecurityAlgorithms.RsaOAEP;
    private const string Content = SecurityAlgorithms.Aes256CbcHmacSha512;

    private static readonly (string Signature, string KeyWrap, string Content)[] Refused =
    [
        (SecurityAlgorithms.RsaSha512, KeyWrap, Content),
        (SecurityAlgorithms.RsaSsaPssSha256, KeyWrap, Content),
        (Signature, SecurityAlgorithms.RsaPKCS1, Content),
        (Signature, KeyWrap, SecurityAlgorithms.Aes128CbcHmacSha256)
    ];

    private readonly DatabaseFixture _database = new();
    private readonly string _masterKey = OidcKeyHarness.NewMasterKey();

    public ValueTask InitializeAsync() => _database.InitializeAsync();

    public ValueTask DisposeAsync() => _database.DisposeAsync();

    [Fact]
    public async Task AccessToken_IsAcceptedOnlyWithTheAllowedAlgorithms()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var token = (await oidc.LoginAsAsync(client)).Text("access_token");
        var keys = await KeysAsync(oidc);

        foreach (var (signature, keyWrap, content) in Refused)
        {
            var forged = keys.Rewrite(token, signature, keyWrap, content);

            Assert.False(await oidc.IsActiveAsync(resource, forged), $"{signature} {keyWrap} {content}");
            Assert.Equal(HttpStatusCode.Unauthorized, (await oidc.UserInfoAsync(forged)).Status);
        }

        var control = keys.Rewrite(token, Signature, KeyWrap, Content);

        Assert.True(await oidc.IsActiveAsync(resource, control));
        Assert.Equal(HttpStatusCode.OK, (await oidc.UserInfoAsync(control)).Status);
    }

    [Fact]
    public async Task RefreshToken_IsAcceptedOnlyWithTheAllowedAlgorithms()
    {
        await using var oidc = await StartAsync();
        var token = (await oidc.LoginAsync()).Text("refresh_token");
        var keys = await KeysAsync(oidc);

        foreach (var (signature, keyWrap, content) in Refused)
        {
            var (status, _, _) = await oidc.RefreshAsync(keys.Rewrite(token, signature, keyWrap, content));

            Assert.True(status == HttpStatusCode.BadRequest, $"{signature} {keyWrap} {content}");
        }

        var (control, _, _) = await oidc.RefreshAsync(keys.Rewrite(token, Signature, KeyWrap, Content));

        Assert.Equal(HttpStatusCode.OK, control);
    }

    [Fact]
    public async Task AuthorizationCode_IsAcceptedOnlyWithTheAllowedAlgorithms()
    {
        await using var oidc = await StartAsync();
        var code = (await oidc.AuthorizeForCodeAsync())["code"];
        var keys = await KeysAsync(oidc);
        await using var context = _database.CreateAdministrativeContext();
        var entry = await context.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
            .SingleAsync(token => token.ReferenceId != null, TestContext.Current.CancellationToken);
        var payload = entry.Payload!;

        async Task<HttpStatusCode> ExchangeAsync(string signature, string keyWrap, string content)
        {
            entry.Payload = keys.Rewrite(payload, signature, keyWrap, content);
            await context.SaveChangesAsync(TestContext.Current.CancellationToken);

            return (await oidc.ExchangeCodeAsync(code)).Status;
        }

        foreach (var (signature, keyWrap, content) in Refused)
        {
            var status = await ExchangeAsync(signature, keyWrap, content);

            Assert.True(status == HttpStatusCode.BadRequest, $"{signature} {keyWrap} {content}");
        }

        Assert.Equal(HttpStatusCode.OK, await ExchangeAsync(Signature, KeyWrap, Content));
    }

    [Fact]
    public async Task IdTokenHint_IsAcceptedOnlyWithTheAllowedSignature()
    {
        await using var oidc = await StartAsync();
        var token = (await oidc.LoginAsync()).Text("id_token");
        var keys = await KeysAsync(oidc);

        foreach (var algorithm in new[] { SecurityAlgorithms.RsaSha512, SecurityAlgorithms.RsaSsaPssSha256 })
        {
            using var refused = await oidc.Browser.SendAsync(
                HttpMethod.Get, $"/connect/endsession?id_token_hint={keys.Sign(token, algorithm)}");

            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        }

        using var control = await oidc.Browser.SendAsync(
            HttpMethod.Get, $"/connect/endsession?id_token_hint={keys.Sign(token, Signature)}");

        Assert.NotEqual(HttpStatusCode.BadRequest, control.StatusCode);
    }

    private async Task<OidcHarness> StartAsync()
    {
        var oidc = await OidcHarness.StartAsync(
            _database.ApplicationConnectionString,
            OidcKeyHarness.Managed(_masterKey),
            signIn: false);
        Assert.Equal(HttpStatusCode.NoContent, await oidc.Browser.TrySignInAsync(oidc.Email));

        return oidc;
    }

    private async Task<TestKeys> KeysAsync(OidcHarness oidc)
    {
        var settings = oidc.Host.Services.GetRequiredService<OidcSettings>();
        var protector = new OidcKeyProtector(settings.MasterKey!, settings.Issuer);
        await using var context = _database.CreateAdministrativeContext();
        var stored = await context.OidcKeys.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);

        RsaSecurityKey Open(OidcKeyPurpose purpose)
        {
            var key = Assert.Single(stored, key => key.Purpose == purpose);

            return new RsaSecurityKey(protector.Open(key)) { KeyId = key.Id.ToString("N") };
        }

        return new TestKeys(Open(OidcKeyPurpose.Signing), Open(OidcKeyPurpose.Encryption));
    }

    private sealed record TestKeys(RsaSecurityKey Signing, RsaSecurityKey Encryption)
    {
        private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };

        public string Rewrite(string token, string signature, string keyWrap, string content)
        {
            var outer = new JsonWebToken(token);
            Assert.Equal((KeyWrap, Content), (outer.Alg, outer.Enc));
            var inner = _handler.DecryptToken(outer, new TokenValidationParameters { TokenDecryptionKey = Encryption });
            var rewritten = _handler.EncryptToken(
                Sign(inner, signature),
                new EncryptingCredentials(Encryption, keyWrap, content),
                new Dictionary<string, object> { ["typ"] = outer.Typ });
            var header = new JsonWebToken(rewritten);
            Assert.Equal((keyWrap, content, outer.Typ), (header.Alg, header.Enc, header.Typ));

            return rewritten;
        }

        public string Sign(string token, string algorithm)
        {
            var original = new JsonWebToken(token);
            var signed = _handler.CreateToken(
                Base64UrlEncoder.Decode(original.EncodedPayload),
                new SigningCredentials(Signing, algorithm),
                new Dictionary<string, object> { ["typ"] = original.Typ });
            var header = new JsonWebToken(signed);
            Assert.Equal((algorithm, original.Typ), (header.Alg, header.Typ));

            return signed;
        }
    }
}
