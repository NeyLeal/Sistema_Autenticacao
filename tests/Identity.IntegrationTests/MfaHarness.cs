using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Identity.Api.Commands;
using Identity.Domain.Mfa;
using Microsoft.EntityFrameworkCore;

namespace Identity.IntegrationTests;

internal static class MfaHarness
{
    public const string Factors = "/api/v1/mfa";
    public const string Pending = "/api/v1/mfa/pendente";
    public const string Enrollment = "/api/v1/mfa/cadastro";
    public const string PendingCookie = "__Host-mfa";

    public static string EncryptionKey { get; } = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static Dictionary<string, string> Settings() => new()
    {
        ["Mfa:EncryptionKey"] = EncryptionKey,
        ["RateLimits:MfaRequestsPerMinutePerAddress"] = "1000",
        ["RateLimits:MfaRequestsPerMinutePerAccount"] = "1000"
    };

    public static string NewEmail() => $"mfa-{Guid.NewGuid():N}@example.com";

    public static async Task<HttpResponseMessage> PostAsync(this Browser browser, string path, object? body = null) =>
        await browser.SendAsync(HttpMethod.Post, path, body, await browser.AntiforgeryAsync());

    public static async Task<HttpStatusCode> PostStatusAsync(this Browser browser, string path, object? body = null)
    {
        using var response = await browser.PostAsync(path, body);

        return response.StatusCode;
    }

    public static async Task<HttpStatusCode> DeleteStatusAsync(this Browser browser, string path)
    {
        using var response = await browser.SendAsync(
            HttpMethod.Delete, path, antiforgery: await browser.AntiforgeryAsync());

        return response.StatusCode;
    }

    public static async Task<JsonElement> JsonAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {raw}");
        using var document = JsonDocument.Parse(raw);

        return document.RootElement.Clone();
    }

    public static async Task<JsonElement> PostJsonAsync(this Browser browser, string path, object? body = null)
    {
        using var response = await browser.PostAsync(path, body);

        return await JsonAsync(response);
    }

    public static async Task<string> StageAsync(this Browser browser, string email)
    {
        using var response = await browser.SignInAsync(email);

        return (await JsonAsync(response)).GetProperty("etapa").GetString()!;
    }

    public static Task<HttpStatusCode> ReauthenticateAsync(
        this Browser browser,
        string operation,
        string? secret = null,
        string? code = null) =>
        browser.PostStatusAsync(
            $"{Factors}/reautenticacao",
            new { operacao = operation, senha = secret, codigo = code });

    public static string CodeFor(RegistrationHost host, string secret) =>
        Totp.Compute(Decode(secret), Totp.Step(host.Clock.GetUtcNow()));

    public static string NextCode(RegistrationHost host, string secret)
    {
        host.Clock.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds * 2));

        return CodeFor(host, secret);
    }

    public static string WrongCode(RegistrationHost host, string secret)
    {
        var near = Enumerable.Range(-2, 5)
            .Select(drift => Totp.Compute(Decode(secret), Totp.Step(host.Clock.GetUtcNow()) + drift))
            .ToHashSet(StringComparer.Ordinal);

        return Enumerable.Range(0, 10)
            .Select(digit => new string((char)('0' + digit), Totp.Digits))
            .First(code => !near.Contains(code));
    }

    public static string Opening(this JsonElement ceremony) => ceremony.GetProperty("cerimonia").GetString()!;

    public static async Task<(string Secret, string Opening)> StartTotpAsync(this Browser browser)
    {
        var started = await browser.PostJsonAsync($"{Enrollment}/totp");

        return (started.GetProperty("segredo").GetString()!, started.Opening());
    }

    public static async Task<(string Secret, string[] RecoveryCodes)> ConfirmTotpAsync(
        this Browser browser,
        RegistrationHost host)
    {
        var (secret, opening) = await browser.StartTotpAsync();
        var confirmed = await browser.PostJsonAsync(
            $"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) });

        return (secret, Codes(confirmed));
    }

    public static async Task<(string Email, string Secret, string[] RecoveryCodes)> EnrolledAsync(
        RegistrationHost host,
        Browser browser,
        string? email = null)
    {
        if (email is null)
        {
            email = NewEmail();
            await host.CreateAccountAsync(email);
        }

        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret));
        var (secret, codes) = await browser.ConfirmTotpAsync(host);

        return (email, secret, codes);
    }

    public static string[] Codes(JsonElement body) =>
        [.. body.GetProperty("codigosRecuperacao").EnumerateArray().Select(code => code.GetString()!)];

    public static async Task PromoteAsync(DatabaseFixture database, string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var account = await context.Users.AsNoTracking()
            .SingleAsync(user => user.Email == email, TestContext.Current.CancellationToken);
        await context.Memberships.Where(membership => membership.AccountId == account.Id).ExecuteUpdateAsync(
            setters => setters.SetProperty(membership => membership.IsAdministrator, true),
            TestContext.Current.CancellationToken);
    }

    public static async Task<(int Exit, string Authorization)> RecoverAsync(DatabaseFixture database, string email)
    {
        await using var operatorHost = new RegistrationHost(database.AdministrativeConnectionString, Settings());
        var output = new StringWriter();
        var exit = await MfaRecoveryCommand.RecoverAsync(
            operatorHost.Services, email, output, TestContext.Current.CancellationToken);
        var lines = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return (exit, lines[^1]);
    }

    private static byte[] Decode(string secret)
    {
        var bytes = new List<byte>();
        var buffer = 0;
        var pending = 0;

        foreach (var character in secret)
        {
            buffer = ((buffer << 5) | Base32.Alphabet.IndexOf(character, StringComparison.Ordinal)) & 0xFFFF;
            pending += 5;

            if (pending >= 8)
            {
                pending -= 8;
                bytes.Add((byte)(buffer >> pending));
            }
        }

        return [.. bytes];
    }
}
