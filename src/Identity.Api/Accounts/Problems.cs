using Identity.Contracts.Accounts;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Accounts;

internal static class Problems
{
    private const string BusyRetryAfterSeconds = "5";

    public static IResult Busy(HttpContext context)
    {
        context.Response.Headers[HeaderNames.RetryAfter] = BusyRetryAfterSeconds;
        return WithCodes(StatusCodes.Status503ServiceUnavailable, ProblemCodes.Busy);
    }

    public static IResult WithCodes(int statusCode, params string[] codes) => Results.Problem(
        statusCode: statusCode,
        extensions: new Dictionary<string, object?> { [ProblemCodes.Extension] = codes });
}
