using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Identity.Api.Commands;
using Identity.Api.Oidc;
using Identity.Domain.Oidc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class OidcKeyRotationTests : IAsyncLifetime
{
    private readonly DatabaseFixture _database = new();
    private readonly string _masterKey = OidcKeyHarness.NewMasterKey();

    public ValueTask InitializeAsync() => _database.InitializeAsync();

    public ValueTask DisposeAsync() => _database.DisposeAsync();

    [Fact]
    public async Task Jwks_PublishesOnlyPublicSigningKeys()
    {
        await using var oidc = await StartAsync();

        var tokens = await oidc.LoginAsync();
        var (_, keys) = await oidc.PublishedKeysAsync();

        var key = Assert.Single(keys);
        Assert.Equal("sig", key.Text("use"));
        Assert.False(key.TryGetProperty("d", out _));
        Assert.False(key.TryGetProperty("p", out _));
        Assert.Equal(key.Text("kid"), OidcKeyHarness.KeyIdOf(tokens.Text("id_token")));
        Assert.NotEqual(key.Text("kid"), OidcKeyHarness.KeyIdOf(tokens.Text("access_token")));
        Assert.Equal(5, tokens.Text("access_token").Split('.').Length);
        Assert.Equal(HttpStatusCode.OK, (await oidc.UserInfoAsync(tokens.Text("access_token"))).Status);
    }

    [Fact]
    public async Task Rotation_PublishesInAdvanceSwitchesAfterwardsAndRetiresPreviousKey()
    {
        await using var oidc = await StartAsync();
        var first = Assert.Single(await oidc.KeyIdsAsync());

        oidc.Host.Clock.Advance(TimeSpan.FromDays(84));
        var published = await oidc.KeyIdsAsync();
        var second = Assert.Single(published, id => id != first);
        await SignInAsync(oidc);
        var before = await oidc.LoginAsync();

        oidc.Host.Clock.Advance(TimeSpan.FromDays(6));
        await SignInAsync(oidc);
        var stillBefore = await oidc.LoginAsync();

        oidc.Host.Clock.Advance(TimeSpan.FromDays(2));
        var (status, refreshed, _) = await oidc.RefreshAsync(stillBefore.Text("refresh_token"));

        Assert.Equal(2, published.Length);
        Assert.Equal(first, OidcKeyHarness.KeyIdOf(before.Text("id_token")));
        Assert.Equal(first, OidcKeyHarness.KeyIdOf(stillBefore.Text("id_token")));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(second, OidcKeyHarness.KeyIdOf(refreshed.Text("id_token")));
        Assert.Contains(first, await oidc.KeyIdsAsync());

        oidc.Host.Clock.Advance(TimeSpan.FromDays(8));

        Assert.Equal([second], await oidc.KeyIdsAsync());
        await using var context = _database.CreateAdministrativeContext();
        var retired = await context.OidcKeys.AsNoTracking()
            .Where(key => key.Generation == 1)
            .ToListAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, retired.Count);
        Assert.All(retired, key => Assert.False(key.HasMaterial));
    }

    [Fact]
    public async Task Rotation_WithTwoInstances_CreatesOneKeyPerPurpose()
    {
        await using var first = await StartAsync();
        await using var second = await StartAsync(register: false);
        await Task.WhenAll(first.KeyIdsAsync(), second.KeyIdsAsync());

        first.Host.Clock.Advance(TimeSpan.FromDays(84));
        second.Host.Clock.Advance(TimeSpan.FromDays(84));
        var published = await Task.WhenAll(first.KeyIdsAsync(), second.KeyIdsAsync());

        Assert.Equal(published[0], published[1]);
        Assert.Equal(2, published[0].Length);
        Assert.Equal(4, await CountKeysAsync());
    }

    [Fact]
    public async Task Restart_WithSameMasterKey_KeepsKeysAndAcceptsTokens()
    {
        string[] published;
        string token;

        await using (var oidc = await StartAsync())
        {
            token = (await oidc.LoginAsync()).Text("access_token");
            published = await oidc.KeyIdsAsync();
        }

        await using var restarted = await StartAsync(register: false);

        Assert.Equal(published, await restarted.KeyIdsAsync());
        Assert.Equal(HttpStatusCode.OK, (await restarted.UserInfoAsync(token)).Status);
    }

    [Fact]
    public async Task WrongMasterKey_BlocksConnectRoutesWithoutCreatingKeys()
    {
        await using (var oidc = await StartAsync())
        {
            await oidc.KeyIdsAsync();
        }

        await using var other = await StartAsync(register: false, masterKey: OidcKeyHarness.NewMasterKey());
        other.Host.Clock.Advance(TimeSpan.FromDays(84));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await other.PublishedKeysAsync()).Status);
        Assert.Equal(2, await CountKeysAsync());
    }

    [Fact]
    public async Task EmergencyRotation_WithNewMasterKey_RecoversFromCompromisedMasterKey()
    {
        string[] compromised;

        await using (var oidc = await StartAsync())
        {
            compromised = await oidc.KeyIdsAsync();
        }

        await using var replaced = await StartAsync(register: false, masterKey: OidcKeyHarness.NewMasterKey());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await replaced.PublishedKeysAsync()).Status);

        using var output = new StringWriter();
        var result = await EmergencyKeyRotationCommand.RotateAsync(
            replaced.Host.Services,
            replaced.Host.Services.GetRequiredService<OidcSettings>(),
            output,
            TestContext.Current.CancellationToken);

        Assert.Equal(EmergencyKeyRotationCommand.Success, result);
        Assert.Empty((await replaced.KeyIdsAsync()).Intersect(compromised));
    }

    [Theory]
    [InlineData("UPDATE auth.OidcKeys SET Ciphertext = 0x00 + SUBSTRING(Ciphertext, 2, DATALENGTH(Ciphertext))")]
    [InlineData("UPDATE auth.OidcKeys SET Generation = 7 WHERE Purpose = 1")]
    [InlineData("UPDATE auth.OidcKeys SET Purpose = CASE Purpose WHEN 1 THEN 2 ELSE 1 END, Generation = Generation + 10")]
    public async Task TamperedKeyRecord_BlocksConnectRoutes(string statement)
    {
        await using (var oidc = await StartAsync())
        {
            await oidc.KeyIdsAsync();
        }

        await using (var context = _database.CreateAdministrativeContext())
        {
            await context.Database.ExecuteSqlRawAsync(statement, TestContext.Current.CancellationToken);
        }

        await using var restarted = await StartAsync(register: false);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await restarted.PublishedKeysAsync()).Status);
    }

    [Fact]
    public async Task ManagedKeys_WithoutMasterKey_DoNotFallBackToCertificates()
    {
        await using (var oidc = await StartAsync())
        {
            await oidc.KeyIdsAsync();
        }

        await using var legacy = await OidcHarness.StartAsync(
            _database.ApplicationConnectionString, register: false, signIn: false, account: false);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await legacy.PublishedKeysAsync()).Status);
    }

    [Theory]
    [InlineData("curta")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAA==")]
    public void Startup_WithInvalidMasterKey_Fails(string masterKey) =>
        Assert.ThrowsAny<Exception>(() => new RegistrationHost(
            _database.ApplicationConnectionString, OidcKeyHarness.Managed(masterKey)));

    [Fact]
    public async Task MasterKeyAdoption_KeepsAcceptingCertificateTokensOnlyDuringRetention()
    {
        var directory = Directory.CreateTempSubdirectory("auth-adoption-");

        try
        {
            var certificates = new Dictionary<string, string>
            {
                ["Oidc:SigningCertificate:Path"] = WriteCertificate(directory, "assinatura"),
                ["Oidc:EncryptionCertificate:Path"] = WriteCertificate(directory, "cifra")
            };
            string token;
            string certificateKeyId;

            await using (var legacy = await OidcHarness.StartAsync(_database.ApplicationConnectionString, certificates))
            {
                token = (await legacy.LoginAsync()).Text("access_token");
                certificateKeyId = Assert.Single(await legacy.KeyIdsAsync());
            }

            await using var managed = await OidcHarness.StartAsync(
                _database.ApplicationConnectionString,
                new(certificates) { ["Oidc:MasterKey"] = _masterKey });
            var issued = await managed.LoginAsync();

            Assert.Equal(HttpStatusCode.OK, (await managed.UserInfoAsync(token)).Status);
            Assert.NotEqual(certificateKeyId, OidcKeyHarness.KeyIdOf(issued.Text("id_token")));
            Assert.Contains(certificateKeyId, await managed.KeyIdsAsync());

            managed.Host.Clock.Advance(TimeSpan.FromDays(9));

            Assert.DoesNotContain(certificateKeyId, await managed.KeyIdsAsync());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("DELETE FROM auth.OidcKeys WHERE Purpose = 1", 1)]
    [InlineData("DELETE FROM auth.OidcKeys WHERE Purpose = 2", 1)]
    [InlineData("DELETE FROM auth.OidcKeys", 0)]
    public async Task LostKeyRecords_AreNeverRecreatedAutomatically(string statement, int remaining)
    {
        await using var running = await StartAsync();
        await running.KeyIdsAsync();
        await ExecuteAsync(statement);
        await using var restarted = await StartAsync(register: false);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await running.PublishedKeysAsync()).Status);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await restarted.PublishedKeysAsync()).Status);
        Assert.Equal(remaining, await CountKeysAsync());

        Assert.Equal(EmergencyKeyRotationCommand.Success, await RotateAsync(restarted));
        Assert.Equal(await restarted.KeyIdsAsync(), await running.KeyIdsAsync());
    }

    [Fact]
    public async Task Rotation_FailingBetweenThePurposes_LeavesNoPartialSetAndIsRetried()
    {
        await using var oidc = await StartAsync();
        await oidc.KeyIdsAsync();
        await ExecuteAsync(
            """
            CREATE TRIGGER auth.FalhaNaCifra ON auth.OidcKeys AFTER INSERT AS
            IF EXISTS (SELECT 1 FROM inserted WHERE Purpose = 2) THROW 51001, N'falha', 1;
            """);
        oidc.Host.Clock.Advance(TimeSpan.FromDays(84));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await oidc.PublishedKeysAsync()).Status);
        Assert.Equal(2, await CountKeysAsync());

        await ExecuteAsync("DROP TRIGGER auth.FalhaNaCifra");

        Assert.Equal(2, (await oidc.KeyIdsAsync()).Length);
        await using var context = _database.CreateAdministrativeContext();
        var next = await context.OidcKeys.AsNoTracking()
            .Where(key => key.Generation == 2)
            .ToListAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, next.Count);
        Assert.Equal(next[0].ActivatesAt, next[1].ActivatesAt);
    }

    [Fact]
    public async Task EmergencyRotation_WaitsForRequestsInFlightAndInvalidatesTheirTokens()
    {
        await using var first = await StartAsync();
        await using var second = await StartAsync(register: false);
        var resource = await first.RegisterResourceAsync();
        var service = await first.RegisterServiceAsync(resource.Id);
        await second.KeyIdsAsync();
        await using var context = _database.CreateAdministrativeContext();
        await using var blocker = await context.Database.BeginTransactionAsync(TestContext.Current.CancellationToken);
        await context.Database.ExecuteSqlRawAsync(
            "SELECT COUNT(*) FROM auth.OpenIddictApplications WITH (TABLOCKX, HOLDLOCK)",
            TestContext.Current.CancellationToken);

        var request = first.ServiceTokenAsync(service);
        await Task.Delay(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        var rotation = RotateAsync(second);
        await Task.Delay(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);

        Assert.False(request.IsCompleted);
        Assert.False(rotation.IsCompleted);

        await blocker.CommitAsync(TestContext.Current.CancellationToken);
        var (status, body, _) = await request;

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(EmergencyKeyRotationCommand.Success, await rotation);
        Assert.False(await second.IsActiveAsync(resource, body.Text("access_token")));
    }

    [Fact]
    public async Task EmergencyRotation_ThatFails_IsAuditedAndKeepsTheCurrentKeys()
    {
        await using var oidc = await StartAsync();
        var current = await oidc.KeyIdsAsync();
        await ExecuteAsync("CREATE TRIGGER auth.FalhaNaRevogacaoDeChave ON auth.OidcKeys AFTER UPDATE AS THROW 51001, N'falha', 1;");

        Assert.Equal(EmergencyKeyRotationCommand.Failure, await RotateAsync(oidc));
        Assert.Equal(current, await oidc.KeyIdsAsync());
        Assert.Contains("Rotação de emergência das chaves OIDC falhou", Logs(oidc), StringComparison.Ordinal);
        Assert.DoesNotContain(_masterKey, Logs(oidc), StringComparison.Ordinal);
    }

    [Fact]
    public async Task EmergencyRotation_WithoutMasterKey_IsAudited()
    {
        await using var oidc = await OidcHarness.StartAsync(
            _database.ApplicationConnectionString, register: false, signIn: false, account: false);

        Assert.Equal(EmergencyKeyRotationCommand.Failure, await RotateAsync(oidc));
        Assert.Contains("chave_mestra_ausente", Logs(oidc), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AuthorizationCode_RemainsValidAfterRotationAndRestart()
    {
        var beforeSwitch = TimeSpan.FromDays(90) - TimeSpan.FromMinutes(1);
        Dictionary<string, string> form;
        string firstKey;

        await using (var oidc = await StartAsync())
        {
            firstKey = Assert.Single(await oidc.KeyIdsAsync());
            oidc.Host.Clock.Advance(TimeSpan.FromDays(83));
            await oidc.KeyIdsAsync();
            oidc.Host.Clock.Advance(beforeSwitch - TimeSpan.FromDays(83));
            await SignInAsync(oidc);
            var authorized = await oidc.AuthorizeForCodeAsync();
            form = new()
            {
                ["grant_type"] = "authorization_code",
                ["code"] = authorized["code"],
                ["redirect_uri"] = OidcHarness.Redirect,
                ["code_verifier"] = oidc.Verifier,
                ["client_id"] = oidc.ClientId,
                ["client_secret"] = oidc.Secret
            };
        }

        await using var restarted = await StartAsync(register: false);
        restarted.Host.Clock.Advance(beforeSwitch + TimeSpan.FromMinutes(2));
        var (status, body, _) = await restarted.ExchangeAsync(form, withClient: false);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.NotEqual(firstKey, OidcKeyHarness.KeyIdOf(body.Text("id_token")));
        await AssertSignedByPublishedKeyAsync(restarted, body.Text("id_token"));
    }

    [Fact]
    public async Task RefreshToken_NearItsExpiry_RemainsValidAfterRotationAndRestart()
    {
        var login = TimeSpan.FromDays(86);
        var nearExpiry = login + TimeSpan.FromDays(7) - TimeSpan.FromMinutes(1);
        string refreshToken;
        string clientId;
        string secret;
        string firstKey;

        await using (var oidc = await StartAsync())
        {
            firstKey = Assert.Single(await oidc.KeyIdsAsync());
            oidc.Host.Clock.Advance(TimeSpan.FromDays(83));
            await oidc.KeyIdsAsync();
            oidc.Host.Clock.Advance(login - TimeSpan.FromDays(83));
            await SignInAsync(oidc);
            refreshToken = (await oidc.LoginAsync()).Text("refresh_token");
            (clientId, secret) = (oidc.ClientId, oidc.Secret);
        }

        await using var restarted = await StartAsync(register: false);
        restarted.Host.Clock.Advance(nearExpiry);
        var (status, body, _) = await restarted.RefreshAsAsync((clientId, secret), refreshToken);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.NotEqual(firstKey, OidcKeyHarness.KeyIdOf(body.Text("id_token")));
        await AssertSignedByPublishedKeyAsync(restarted, body.Text("id_token"));
    }

    [Fact]
    public async Task EmergencyRotation_InvalidatesKeysAndTokensOnEveryInstance()
    {
        await using var first = await StartAsync();
        await using var second = await StartAsync(register: false);
        var resource = await first.RegisterResourceAsync();
        var service = await first.RegisterServiceAsync(resource.Id);
        var client = await first.RegisterApplicationAsync(resource.Id);
        await SignInAsync(first);
        var tokens = await first.LoginAsAsync(client);
        var (_, serviceTokens, _) = await first.ServiceTokenAsync(service);
        var compromised = await second.KeyIdsAsync();

        using var output = new StringWriter();
        var result = await EmergencyKeyRotationCommand.RotateAsync(
            first.Host.Services,
            first.Host.Services.GetRequiredService<OidcSettings>(),
            output,
            TestContext.Current.CancellationToken);

        Assert.Equal(EmergencyKeyRotationCommand.Success, result);
        var current = await second.KeyIdsAsync();
        Assert.Equal(current, await first.KeyIdsAsync());
        Assert.Empty(current.Intersect(compromised));

        foreach (var oidc in new[] { first, second })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await oidc.UserInfoAsync(tokens.Text("access_token"))).Status);
            Assert.False(await oidc.IsActiveAsync(resource, serviceTokens.Text("access_token")));
        }

        var (refreshStatus, _, _) = await second.RefreshAsAsync(client, tokens.Text("refresh_token"));
        Assert.Equal(HttpStatusCode.BadRequest, refreshStatus);
        var (_, renewed, _) = await second.ServiceTokenAsync(service);
        Assert.True(await first.IsActiveAsync(resource, renewed.Text("access_token")));

        var repeated = await EmergencyKeyRotationCommand.RotateAsync(
            second.Host.Services,
            second.Host.Services.GetRequiredService<OidcSettings>(),
            output,
            TestContext.Current.CancellationToken);
        Assert.Equal(EmergencyKeyRotationCommand.Success, repeated);
        Assert.Empty((await first.KeyIdsAsync()).Intersect(current));
        Assert.False(await first.IsActiveAsync(resource, renewed.Text("access_token")));

        await using var context = _database.CreateAdministrativeContext();
        var revoked = await context.OidcKeys.AsNoTracking()
            .Where(key => key.RevokedAt != null)
            .ToListAsync(TestContext.Current.CancellationToken);
        Assert.Equal(4, revoked.Count);
        Assert.All(revoked, key => Assert.False(key.HasMaterial));
        Assert.Equal(
            4,
            await context.OidcKeys.CountAsync(
                key => key.Emergency, TestContext.Current.CancellationToken));
    }

    private static string WriteCertificate(DirectoryInfo directory, string name)
    {
        var path = Path.Combine(directory.FullName, $"{name}.pfx");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, ApiFactory.CertificatePassphrase));

        return path;
    }

    private Task<OidcHarness> StartAsync(bool register = true, string? masterKey = null) =>
        OidcHarness.StartAsync(
            _database.ApplicationConnectionString,
            OidcKeyHarness.Managed(masterKey ?? _masterKey),
            register: register,
            signIn: register,
            account: register);

    private static async Task AssertSignedByPublishedKeyAsync(OidcHarness oidc, string jwt)
    {
        var parts = jwt.Split('.');
        using var header = JsonDocument.Parse(Base64UrlTextEncoder.Decode(parts[0]));
        var (_, keys) = await oidc.PublishedKeysAsync();
        var key = Assert.Single(keys, item => item.Text("kid") == header.RootElement.Text("kid"));
        using var rsa = RSA.Create(new RSAParameters
        {
            Modulus = Base64UrlTextEncoder.Decode(key.Text("n")),
            Exponent = Base64UrlTextEncoder.Decode(key.Text("e"))
        });

        Assert.Equal("RS256", header.RootElement.Text("alg"));
        Assert.True(rsa.VerifyData(
            Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"),
            Base64UrlTextEncoder.Decode(parts[2]),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1));
    }

    private static Task<int> RotateAsync(OidcHarness oidc) =>
        EmergencyKeyRotationCommand.RotateAsync(
            oidc.Host.Services,
            oidc.Host.Services.GetRequiredService<OidcSettings>(),
            TextWriter.Null,
            TestContext.Current.CancellationToken);

    private static string Logs(OidcHarness oidc) => string.Join('\n', oidc.Host.Logs);

    private async Task ExecuteAsync(string statement)
    {
        await using var context = _database.CreateAdministrativeContext();
        await context.Database.ExecuteSqlRawAsync(statement, TestContext.Current.CancellationToken);
    }

    private static async Task SignInAsync(OidcHarness oidc) =>
        Assert.Equal(HttpStatusCode.NoContent, await oidc.Browser.TrySignInAsync(oidc.Email));

    private async Task<int> CountKeysAsync()
    {
        await using var context = _database.CreateAdministrativeContext();

        return await context.Set<OidcKey>().CountAsync(TestContext.Current.CancellationToken);
    }
}
