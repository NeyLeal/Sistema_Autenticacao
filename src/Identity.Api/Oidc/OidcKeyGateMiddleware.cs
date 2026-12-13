using Identity.Application.Oidc;

namespace Identity.Api.Oidc;

internal sealed class OidcKeyGateMiddleware(
    RequestDelegate next,
    OidcKeyRing ring,
    OidcSettings settings,
    IOidcKeyGate gate,
    ILogger<OidcKeyGateMiddleware> logger) : IDisposable
{
    public const int ConcurrentMetadataRequests = 8;

    private readonly SemaphoreSlim _metadata = new(ConcurrentMetadataRequests, ConcurrentMetadataRequests);

    public Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path;

        if (OidcServer.IsProtocol(path))
        {
            return CoordinatedAsync(context);
        }

        return OidcServer.IsMetadata(path) ? MetadataAsync(context) : next(context);
    }

    public void Dispose() => _metadata.Dispose();

    private async Task CoordinatedAsync(HttpContext context)
    {
        IAsyncDisposable? lease = null;

        if (settings.MasterKey is not null)
        {
            try
            {
                lease = await gate.EnterAsync(context.RequestAborted);
            }
            catch (Exception exception) when (!context.RequestAborted.IsCancellationRequested)
            {
                OidcAudit.KeyGateUnavailable(logger, exception.GetType().Name);
                await UnavailableAsync(context);
                return;
            }
        }

        try
        {
            await ContinueAsync(context);
        }
        finally
        {
            if (lease is not null)
            {
                await lease.DisposeAsync();
            }
        }
    }

    private async Task MetadataAsync(HttpContext context)
    {
        if (!await _metadata.WaitAsync(TimeSpan.Zero, context.RequestAborted))
        {
            await UnavailableAsync(context);
            return;
        }

        try
        {
            await CoordinatedAsync(context);
        }
        finally
        {
            _metadata.Release();
        }
    }

    private async Task ContinueAsync(HttpContext context)
    {
        if (!await ring.RefreshAsync(context.RequestAborted))
        {
            await UnavailableAsync(context);
            return;
        }

        await next(context);
    }

    private static Task UnavailableAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        context.Response.Headers.CacheControl = "no-store";

        return context.Response.WriteAsJsonAsync(new { error = "temporarily_unavailable" }, context.RequestAborted);
    }
}
