using Identity.Api.Limits;
using Identity.Application.Accounts;
using Identity.Application.Recovery;
using Identity.Application.Registrations;
using Identity.Contracts.Accounts;

namespace Identity.Api.Accounts;

internal static class AccountEndpoints
{
    public const string RegistrationPath = "/api/v1/contas/registro";
    public const string ConfirmationPath = "/api/v1/contas/confirmacao";
    public const string RecoveryPath = "/api/v1/contas/recuperacao";
    public const string ResetPath = "/api/v1/contas/redefinicao";

    private const string AcceptedMessage = "Se o e-mail puder ser usado, você receberá uma mensagem em instantes.";
    private const string RecoveryMessage = "Se houver uma conta para este e-mail, você receberá uma mensagem em instantes.";

    public static void MapAccountEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapPost(RegistrationPath, RegisterAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
        routes.MapPost(ConfirmationPath, ConfirmAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
        routes.MapPost(RecoveryPath, RecoverAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
        routes.MapPost(ResetPath, ResetAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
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
                return Problems.Busy(context);
            default:
                return Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidLink);
        }
    }

    private static async Task<IResult> RecoverAsync(HttpContext context, RequestPasswordRecovery recovery)
    {
        var (request, refusal) = await JsonBody.ReadAsync<PasswordRecoveryRequest>(context);

        if (refusal is not null)
        {
            return refusal;
        }

        return recovery.Accept(request!.Email)
            ? Results.Json(new RegistrationAccepted(RecoveryMessage), statusCode: StatusCodes.Status202Accepted)
            : Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidEmail);
    }

    private static async Task<IResult> ResetAsync(HttpContext context, ResetPassword reset)
    {
        var (request, refusal) = await JsonBody.ReadAsync<PasswordResetRequest>(context);

        if (refusal is not null)
        {
            return refusal;
        }

        var result = await reset.HandleAsync(request!.Token, request.Senha, context.RequestAborted);

        switch (result.Status)
        {
            case ResetStatus.Reset:
                return Results.NoContent();
            case ResetStatus.RefusedPassword:
                return Problems.WithCodes(StatusCodes.Status400BadRequest, [.. result.Errors.Select(ToCode)]);
            case ResetStatus.Busy:
                return Problems.Busy(context);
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
