using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Identity.IntegrationTests;

internal sealed class Browser(HttpClient client) : IDisposable
{
    public const string SessionPath = "/api/v1/sessao";
    public const string AntiforgeryPath = "/api/v1/sessao/antiforgery";
    public const string SessionCookie = "__Host-sessao";
    public const string AntiforgeryCookie = "__Host-antiforgery";
    public const string AntiforgeryHeader = "X-CSRF-TOKEN";

    public Dictionary<string, string> Cookies { get; } = new(StringComparer.Ordinal);

    public async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        object? body = null,
        string? antiforgery = null)
    {
        using var request = new HttpRequestMessage(method, path);

        if (body is not null)
        {
            request.Content = body as HttpContent ?? JsonContent.Create(body);
        }

        if (antiforgery is not null)
        {
            request.Headers.Add(AntiforgeryHeader, antiforgery);
        }

        return await SendAsync(request);
    }

    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken? abort = null)
    {
        if (Cookies.Count > 0)
        {
            request.Headers.Add("Cookie", string.Join("; ", Cookies.Select(cookie => $"{cookie.Key}={cookie.Value}")));
        }

        var response = await client.SendAsync(request, abort ?? TestContext.Current.CancellationToken);
        Store(response);

        return response;
    }

    public async Task<string> AntiforgeryAsync()
    {
        using var response = await SendAsync(HttpMethod.Get, AntiforgeryPath);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        return body.RootElement.GetProperty("token").GetString()!;
    }

    public async Task<HttpResponseMessage> SignInAsync(string? email, string? secret = RegistrationHost.Secret) =>
        await SendAsync(HttpMethod.Post, SessionPath, new { email, senha = secret }, await AntiforgeryAsync());

    public async Task<HttpStatusCode> TrySignInAsync(string email, string secret = RegistrationHost.Secret)
    {
        using var response = await SignInAsync(email, secret);

        return response.StatusCode;
    }

    public async Task<HttpStatusCode> SignOutAsync()
    {
        using var response = await SendAsync(HttpMethod.Delete, SessionPath, antiforgery: await AntiforgeryAsync());

        return response.StatusCode;
    }

    public async Task<HttpStatusCode> SessionStatusAsync()
    {
        using var response = await SendAsync(HttpMethod.Get, SessionPath);

        return response.StatusCode;
    }

    public void Dispose() => client.Dispose();

    private void Store(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var headers))
        {
            return;
        }

        foreach (var header in headers)
        {
            var pair = header.Split(';')[0];
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            var name = pair[..separator];
            var value = pair[(separator + 1)..];

            if (value.Length == 0)
            {
                Cookies.Remove(name);
            }
            else
            {
                Cookies[name] = value;
            }
        }
    }
}
