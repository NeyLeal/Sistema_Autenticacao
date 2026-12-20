using System.Globalization;
using Identity.Api.Accounts;
using Identity.Api.Limits;
using Identity.Application.Limits;
using Identity.Contracts.Accounts;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Mfa;

internal sealed class MfaAccountLimit(IOptions<AddressLimitOptions> options, TimeProvider clock)
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly BoundedWindowCounter _counter = new(
        options.Value.MfaRequestsPerMinutePerAccount,
        Window,
        options.Value.TrackedAddresses,
        clock);

    public IResult? Refusal(HttpContext context, Guid accountId)
    {
        if (_counter.TryAcquire(accountId.ToString()))
        {
            return null;
        }

        context.Response.Headers[HeaderNames.RetryAfter] =
            ((int)Window.TotalSeconds).ToString(CultureInfo.InvariantCulture);

        return Problems.WithCodes(StatusCodes.Status429TooManyRequests, ProblemCodes.TooManyRequests);
    }
}
