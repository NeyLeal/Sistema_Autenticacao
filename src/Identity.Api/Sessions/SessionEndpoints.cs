using Identity.Api.Accounts;
using Identity.Api.Limits;
using Identity.Api.Mfa;
using Identity.Application.Sessions;
using Identity.Contracts.Accounts;
using Identity.Contracts.Mfa;
using Identity.Contracts.Sessions;
using Identity.Domain.Security;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;

namespace Identity.Api.Sessions;

internal static class SessionEndpoints
{
    public const string SessionPath = "/api/v1/sessao";
    public const string AntiforgeryPath = "/api/v1/sessao/antiforgery";

    public static void MapSessionEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet(AntiforgeryPath, IssueAntiforgery).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
        routes.MapPost(SessionPath, SignInAsync).WithMetadata(new AnonymousRequestLimit()).AllowAnonymous();
        routes.MapGet(SessionPath, Current).WithMetadata(new NoStoreResponse());
        routes.MapDelete(SessionPath, SignOutAsync).WithMetadata(new NoStoreResponse());
    }

    private static IResult IssueAntiforgery(HttpContext context, IAntiforgery antiforgery) =>
        Results.Ok(new AntiforgeryResponse(antiforgery.GetAndStoreTokens(context).RequestToken!));

    private static async Task<IResult> SignInAsync(HttpContext context, IAntiforgery antiforgery, SignIn signIn)
    {
        if (!await antiforgery.IsRequestValidAsync(context))
        {
            return InvalidAntiforgery();
        }

        var (request, refusal) = await JsonBody.ReadAsync<SignInRequest>(context);

        if (refusal is not null)
        {
            return refusal;
        }

        var result = await signIn.HandleAsync(
            request!.Email,
            request.Senha,
            SessionAuthentication.SessionToken(context.User),
            context.RequestAborted);

        switch (result.Status)
        {
            case SignInStatus.SignedIn:
                await context.SignInAsync(
                    SessionAuthentication.Scheme,
                    SessionAuthentication.PrincipalFor(result.SessionToken!));
                return Results.NoContent();
            case SignInStatus.SecondFactorRequired:
                await context.SignOutAsync(SessionAuthentication.Scheme);
                await context.SignInPendingAsync(result.SessionToken!);
                return Results.Ok(new SignInPendingResponse(MfaResponses.Stage(result.Stage), result.Methods));
            case SignInStatus.Busy:
                return Problems.Busy(context);
            default:
                return Problems.WithCodes(StatusCodes.Status401Unauthorized, ProblemCodes.InvalidCredentials);
        }
    }

    private static IResult Current(HttpContext context)
    {
        var account = SessionAuthentication.Account(context)!;

        return Results.Ok(new SessionResponse(account.Email, account.IsAdministrator));
    }

    private static async Task<IResult> SignOutAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        ISessionStore sessions)
    {
        if (!await antiforgery.IsRequestValidAsync(context))
        {
            return InvalidAntiforgery();
        }

        if (OpaqueToken.TryHash(SessionAuthentication.SessionToken(context.User), out var hash))
        {
            await sessions.EndAsync(hash, context.RequestAborted);
        }

        await context.SignOutAsync(SessionAuthentication.Scheme);
        return Results.NoContent();
    }

    private static IResult InvalidAntiforgery() =>
        Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidAntiforgery);
}
