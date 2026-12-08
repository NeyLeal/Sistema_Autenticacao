using System.Globalization;
using Identity.Api.Accounts;
using Identity.Application.Limits;
using Identity.Contracts.Accounts;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Limits;

internal sealed class AnonymousRequestLimitMiddleware(
    RequestDelegate next,
    IOptions<AddressLimitOptions> options,
    TimeProvider clock)
{
    private const string NoStore = "no-store";

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly BoundedWindowCounter _counter = new(
        options.Value.RequestsPerMinutePerAddress,
        Window,
        options.Value.TrackedAddresses,
        clock);

    public Task InvokeAsync(HttpContext context)
    {
        var metadata = context.GetEndpoint()?.Metadata;
        var limited = metadata?.GetMetadata<AnonymousRequestLimit>() is not null;

        if (limited || metadata?.GetMetadata<NoStoreResponse>() is not null)
        {
            context.Response.Headers[HeaderNames.CacheControl] = NoStore;
        }

        if (!limited)
        {
            return next(context);
        }

        if (_counter.TryAcquire(ClientAddressPartition.From(context.Connection.RemoteIpAddress)))
        {
            return next(context);
        }

        context.Response.Headers[HeaderNames.RetryAfter] =
            ((int)Window.TotalSeconds).ToString(CultureInfo.InvariantCulture);

        return Problems.WithCodes(StatusCodes.Status429TooManyRequests, ProblemCodes.TooManyRequests)
            .ExecuteAsync(context);
    }
}
