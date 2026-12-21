using System.Globalization;
using Identity.Api.Accounts;
using Identity.Api.Mfa;
using Identity.Api.Oidc;
using Identity.Application.Limits;
using Identity.Contracts.Accounts;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Limits;

internal sealed class AnonymousRequestLimitMiddleware(
    RequestDelegate next,
    IOptions<AddressLimitOptions> options,
    TimeProvider clock,
    MfaThrottleAudit audit)
{
    private const string NoStore = "no-store";

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly BoundedWindowCounter _counter = new(
        options.Value.RequestsPerMinutePerAddress,
        Window,
        options.Value.TrackedAddresses,
        clock);

    private readonly BoundedWindowCounter[] _serviceCounters =
    [
        .. Enum.GetValues<ServiceRoute>().Select(_ => new BoundedWindowCounter(
            options.Value.ServiceRequestsPerMinutePerAddress,
            Window,
            options.Value.TrackedAddresses,
            clock))
    ];

    private readonly BoundedWindowCounter _mfaCounter = new(
        options.Value.MfaRequestsPerMinutePerAddress,
        Window,
        options.Value.TrackedAddresses,
        clock);

    private readonly BoundedWindowCounter _metadataCounter = new(
        options.Value.ServiceRequestsPerMinutePerAddress,
        Window,
        options.Value.TrackedAddresses,
        clock);

    public Task InvokeAsync(HttpContext context)
    {
        var metadata = context.GetEndpoint()?.Metadata;
        var service = metadata?.GetMetadata<ServiceRequestLimit>();
        var discovery = OidcServer.IsMetadata(context.Request.Path);
        var secondFactor = metadata?.GetMetadata<MfaRequestLimit>() is not null;
        var limited = discovery
            || secondFactor
            || service is not null
            || metadata?.GetMetadata<AnonymousRequestLimit>() is not null;

        if ((limited && !discovery) || metadata?.GetMetadata<NoStoreResponse>() is not null)
        {
            context.Response.Headers[HeaderNames.CacheControl] = NoStore;
        }

        if (!limited)
        {
            return next(context);
        }

        var counter = discovery
            ? _metadataCounter
            : secondFactor ? _mfaCounter
            : service is null ? _counter : _serviceCounters[(int)service.Route];

        if (counter.TryAcquire(ClientAddressPartition.From(context.Connection.RemoteIpAddress)))
        {
            return next(context);
        }

        return RejectAsync(context);
    }

    private async Task RejectAsync(HttpContext context)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<MfaAuditedRoute>() is { } route)
        {
            await audit.RecordAsync(context.RequestServices, route.Action);
        }

        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers[HeaderNames.RetryAfter] =
            ((int)Window.TotalSeconds).ToString(CultureInfo.InvariantCulture);

        await Problems.WithCodes(StatusCodes.Status429TooManyRequests, ProblemCodes.TooManyRequests)
            .ExecuteAsync(context);
    }
}
