using Identity.Api.Limits;
using Identity.Application.Accounts;
using Identity.Application.Registrations;
using Identity.Contracts.Accounts;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Accounts;

internal static class AccountEndpoints
{
    public const string RegistrationPath = "/api/v1/contas/registro";
    public const string ConfirmationPath = "/api/v1/contas/confirmacao";

    private const string BusyRetryAfterSeconds = "5";
    private const string AcceptedMessage = "Se o e-mail puder ser usado, você receberá uma mensagem em instantes.";

    public static void MapAccountEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapPost(RegistrationPath, RegisterAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
        routes.MapPost(ConfirmationPath, ConfirmAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
    }

    private static async Task<IResult> RegisterAsync(HttpContext context, RequestRegistration registration)
    {
        var (request, refusal) = await JsonBody.ReadAsync<RegistrationRequest>(context);

        if (refusal is not null)
        {
            return refusal;
        }

        return registration.Accept(request!.Email)
            ? Results.Json(new RegistrationAccepted(AcceptedMessage), statusCode: StatusCodes.Status202Accepted)
            : Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidEmail);
    }

    private static async Task<IResult> ConfirmAsync(HttpContext context, ConfirmAccount confirmation)
    {
        var (request, refusal) = await JsonBody.ReadAsync<ConfirmationRequest>(context);

        if (refusal is not null)
        {
            return refusal;
        }

        var result = await confirmation.HandleAsync(request!.Token, request.Senha, context.RequestAborted);

        switch (result.Status)
        {
            case ConfirmationStatus.Confirmed:
                return Results.NoContent();
            case ConfirmationStatus.RefusedPassword:
                return Problems.WithCodes(StatusCodes.Status400BadRequest, [.. result.Errors.Select(ToCode)]);
            case ConfirmationStatus.Busy:
                context.Response.Headers[HeaderNames.RetryAfter] = BusyRetryAfterSeconds;
                return Problems.WithCodes(StatusCodes.Status503ServiceUnavailable, ProblemCodes.Busy);
            default:
                return Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidLink);
        }
    }

    private static string ToCode(AccountError error) => error switch
    {
        AccountError.PasswordRequired => ProblemCodes.PasswordRequired,
        AccountError.PasswordMalformed => ProblemCodes.PasswordMalformed,
        AccountError.PasswordTooShort => ProblemCodes.PasswordTooShort,
        AccountError.PasswordTooLong => ProblemCodes.PasswordTooLong,
        AccountError.PasswordMissingUppercase => ProblemCodes.PasswordMissingUppercase,
        AccountError.PasswordMissingLowercase => ProblemCodes.PasswordMissingLowercase,
        AccountError.PasswordMissingSpecialCharacter => ProblemCodes.PasswordMissingSpecialCharacter,
        AccountError.PasswordTooCommon => ProblemCodes.PasswordTooCommon,
        _ => ProblemCodes.PasswordRejected
    };
}
