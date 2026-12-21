using System.Text.Json;
using Identity.Api.Accounts;
using Identity.Api.Sessions;
using Identity.Application.Mfa;
using Identity.Contracts.Accounts;
using Identity.Contracts.Mfa;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.Authentication;

namespace Identity.Api.Mfa;

internal static class MfaResponses
{
    public const string SecondFactorStage = "segundo_fator";
    public const string EnrollmentStage = "cadastro_obrigatorio";
    public const string RecoveryStage = "recuperacao";

    public static string Stage(MfaChallengePurpose purpose) => purpose switch
    {
        MfaChallengePurpose.SecondFactor => SecondFactorStage,
        MfaChallengePurpose.Enrollment => EnrollmentStage,
        _ => RecoveryStage
    };

    public static IResult Ceremony(string identifier, string options)
    {
        using var document = JsonDocument.Parse(options);

        return Results.Ok(new PasskeyCeremonyResponse(identifier, document.RootElement.Clone()));
    }

    public static IResult Refused() =>
        Problems.WithCodes(StatusCodes.Status401Unauthorized, ProblemCodes.InvalidCredentials);

    public static IResult Refused(MfaStatus status) => status switch
    {
        MfaStatus.ReauthenticationRequired =>
            Problems.WithCodes(StatusCodes.Status403Forbidden, ProblemCodes.ReauthenticationRequired),
        MfaStatus.AlreadyEnrolled =>
            Problems.WithCodes(StatusCodes.Status409Conflict, ProblemCodes.FactorAlreadyEnrolled),
        MfaStatus.LastFactor => Problems.WithCodes(StatusCodes.Status409Conflict, ProblemCodes.LastFactor),
        MfaStatus.Rejected => Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.PasskeyRejected),
        MfaStatus.NotFound => Results.Problem(statusCode: StatusCodes.Status404NotFound),
        MfaStatus.Unavailable => Problems.WithCodes(
            StatusCodes.Status503ServiceUnavailable,
            ProblemCodes.SecondFactorUnavailable),
        _ => Refused()
    };

    public static async Task<IResult> CompleteAsync(HttpContext context, MfaResult result)
    {
        if (result.Status != MfaStatus.Done)
        {
            return Refused(result.Status);
        }

        if (result.Token is { } token)
        {
            await context.SignInAsync(SessionAuthentication.Scheme, SessionAuthentication.PrincipalFor(token));
            await context.SignOutAsync(PendingAuthentication.Scheme);
        }

        return result.RecoveryCodes is { } codes
            ? Results.Ok(new RecoveryCodesResponse(codes))
            : Results.NoContent();
    }
}
