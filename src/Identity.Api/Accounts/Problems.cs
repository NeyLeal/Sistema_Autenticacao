using Identity.Contracts.Accounts;

namespace Identity.Api.Accounts;

internal static class Problems
{
    public static IResult WithCodes(int statusCode, params string[] codes) => Results.Problem(
        statusCode: statusCode,
        extensions: new Dictionary<string, object?> { [ProblemCodes.Extension] = codes });
}
