using Identity.Api.Accounts;
using Identity.Contracts.Accounts;
using Microsoft.AspNetCore.Antiforgery;

namespace Identity.Api.Mfa;

internal static class MfaRequests
{
    public const int PasskeyBodyLength = 32 * 1024;

    public static async Task<IResult?> AntiforgeryRefusalAsync(HttpContext context) =>
        await context.RequestServices.GetRequiredService<IAntiforgery>().IsRequestValidAsync(context)
            ? null
            : Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidAntiforgery);

    public static async Task<(T? Value, IResult? Refusal)> ReadAsync<T>(
        HttpContext context,
        int maximumLength = JsonBody.MaximumLength)
        where T : class =>
        await AntiforgeryRefusalAsync(context) is { } refusal
            ? (null, refusal)
            : await JsonBody.ReadAsync<T>(context, maximumLength);
}
