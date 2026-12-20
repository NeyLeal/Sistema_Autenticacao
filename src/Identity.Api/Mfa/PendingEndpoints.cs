using Identity.Api.Limits;
using Identity.Application.Mfa;
using Identity.Contracts.Mfa;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.Authentication;

namespace Identity.Api.Mfa;

internal static class PendingEndpoints
{
    public const string Path = "/api/v1/mfa/pendente";

    private static readonly MfaAuditedRoute RecoveryRoute =
        new(MfaAuditAction.RecoveryAuthorizationUsed, RequiresSession: false);

    public static void MapPendingEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet(Path, (Delegate)DescribeAsync).AsPendingRoute();
        routes.MapDelete(Path, CancelAsync).AsPendingRoute();
        routes.MapPost($"{Path}/totp", VerifyTotpAsync).AsPendingRoute();
        routes.MapPost($"{Path}/codigo-recuperacao", VerifyRecoveryCodeAsync).AsPendingRoute();
        routes.MapPost($"{Path}/passkey/opcoes", BeginPasskeyAsync).AsPendingRoute();
        routes.MapPost($"{Path}/passkey", VerifyPasskeyAsync).AsPendingRoute();
        routes.MapPost($"{Path}/recuperacao-operacional", AcceptRecoveryAsync).AsPendingRoute()
            .WithMetadata(RecoveryRoute);
    }

    private static RouteHandlerBuilder AsPendingRoute(this RouteHandlerBuilder route) =>
        route.WithMetadata(new MfaRequestLimit()).AllowAnonymous();

    private static async Task<(Pending? Pending, IResult? Refusal)> ResolveAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var pending = await services.GetRequiredService<PendingSignIn>()
            .FindAsync(await context.PendingTokenAsync(), context.RequestAborted);

        if (pending is null)
        {
            return (null, MfaResponses.Refused());
        }

        return services.GetRequiredService<MfaAccountLimit>().Refusal(context, pending.Account.AccountId) is { } limit
            ? (null, limit)
            : (pending, null);
    }

    private static async Task<IResult> DescribeAsync(HttpContext context)
    {
        var (pending, refusal) = await ResolveAsync(context);

        if (pending is null)
        {
            return refusal!;
        }

        var methods = new List<string>();

        if (pending.Challenge.Purpose == MfaChallengePurpose.SecondFactor)
        {
            if (pending.Account.HasTotp)
            {
                methods.Add("totp");
            }

            if (pending.Account.Passkeys > 0)
            {
                methods.Add("passkey");
            }

            methods.Add("codigo_recuperacao");
        }

        return Results.Ok(new SignInPendingResponse(MfaResponses.Stage(pending.Challenge.Purpose), methods));
    }

    private static async Task<IResult> CancelAsync(HttpContext context, PendingSignIn signIn)
    {
        if (await MfaRequests.AntiforgeryRefusalAsync(context) is { } forged)
        {
            return forged;
        }

        var (pending, _) = await ResolveAsync(context);

        if (pending is not null)
        {
            await signIn.CancelAsync(pending, context.RequestAborted);
        }

        await context.SignOutAsync(PendingAuthentication.Scheme);
        return Results.NoContent();
    }

    private static async Task<IResult> VerifyTotpAsync(HttpContext context, PendingSignIn signIn)
    {
        var (request, invalid) = await MfaRequests.ReadAsync<CodeRequest>(context);

        if (request is null)
        {
            return invalid!;
        }

        var (pending, refusal) = await ResolveAsync(context);

        return pending is null
            ? refusal!
            : await MfaResponses.CompleteAsync(
                context,
                await signIn.VerifyTotpAsync(
                    pending,
                    request.Codigo,
                    Sessions.SessionAuthentication.SessionToken(context.User),
                    context.RequestAborted));
    }

    private static async Task<IResult> VerifyRecoveryCodeAsync(HttpContext context, PendingSignIn signIn)
    {
        var (request, invalid) = await MfaRequests.ReadAsync<CodeRequest>(context);

        if (request is null)
        {
            return invalid!;
        }

        var (pending, refusal) = await ResolveAsync(context);

        return pending is null
            ? refusal!
            : await MfaResponses.CompleteAsync(
                context,
                await signIn.VerifyRecoveryCodeAsync(
                    pending,
                    request.Codigo,
                    Sessions.SessionAuthentication.SessionToken(context.User),
                    context.RequestAborted));
    }

    private static async Task<IResult> BeginPasskeyAsync(
        HttpContext context,
        FactorManagement factors,
        PasskeyCeremony passkeys)
    {
        if (await MfaRequests.AntiforgeryRefusalAsync(context) is { } forged)
        {
            return forged;
        }

        var (pending, refusal) = await ResolveAsync(context);

        if (pending is null)
        {
            return refusal!;
        }

        var accountId = pending.Account.AccountId;

        if (pending.Challenge.Purpose != MfaChallengePurpose.SecondFactor
            || await passkeys.BeginAssertionAsync(context, accountId) is not { AssertionState: { } state } options
            || await factors.SaveCeremonyAsync(
                accountId, pending.Challenge.TokenHash, MfaOperation.None, state, context.RequestAborted)
                is not { } identifier)
        {
            return MfaResponses.Refused();
        }

        return MfaResponses.Ceremony(identifier, options.RequestOptionsJson);
    }

    private static async Task<IResult> VerifyPasskeyAsync(
        HttpContext context,
        PendingSignIn signIn,
        FactorManagement factors,
        PasskeyCeremony passkeys)
    {
        var (request, invalid) = await MfaRequests.ReadAsync<PasskeyCredentialRequest>(
            context, MfaRequests.PasskeyBodyLength);

        if (request is null)
        {
            return invalid!;
        }

        var (pending, refusal) = await ResolveAsync(context);

        if (pending is null)
        {
            return refusal!;
        }

        var accountId = pending.Account.AccountId;
        var ceremony = await factors.TakeCeremonyAsync(
            accountId,
            pending.Challenge.TokenHash,
            MfaOperation.None,
            request.Cerimonia,
            context.RequestAborted);

        if (ceremony is null)
        {
            return MfaResponses.Refused();
        }

        var verified = await passkeys.CompleteAssertionAsync(
            context, accountId, request.Credencial, ceremony.State);

        return await MfaResponses.CompleteAsync(
            context,
            await signIn.VerifyPasskeyAsync(
                pending,
                verified,
                Sessions.SessionAuthentication.SessionToken(context.User),
                context.RequestAborted));
    }

    private static async Task<IResult> AcceptRecoveryAsync(HttpContext context, PendingSignIn signIn)
    {
        var (request, invalid) = await RecoveryRoute.GuardAsync(
            context, () => MfaRequests.ReadAsync<RecoveryAuthorizationRequest>(context));

        if (request is null)
        {
            await signIn.RefuseRecoveryAsync(await context.PendingTokenAsync());
            return invalid!;
        }

        var (pending, refusal) = await RecoveryRoute.GuardAsync(context, () => ResolveAsync(context));

        if (pending is null)
        {
            await signIn.RefuseRecoveryAsync(await context.PendingTokenAsync());
            return refusal!;
        }

        var result = await signIn.AcceptRecoveryAsync(pending, request.Autorizacao, context.RequestAborted);

        if (result.Status != MfaStatus.Done)
        {
            return MfaResponses.Refused(result.Status);
        }

        await context.SignInPendingAsync(result.Token!);
        return Results.Ok(new SignInPendingResponse(MfaResponses.EnrollmentStage, []));
    }
}
