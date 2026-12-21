using Identity.Api.Limits;
using Identity.Api.Sessions;
using Identity.Application.Mfa;
using Identity.Contracts.Mfa;
using Identity.Domain.Mfa;
using Identity.Domain.Security;

namespace Identity.Api.Mfa;

internal static class EnrollmentEndpoints
{
    public const string Path = "/api/v1/mfa/cadastro";

    private const string Issuer = "Identity";

    private static readonly MfaAuditedRoute TotpRoute = new(MfaAuditAction.TotpAdded, RequiresSession: false);
    private static readonly MfaAuditedRoute PasskeyRoute = new(MfaAuditAction.PasskeyAdded, RequiresSession: false);

    public static void MapEnrollmentEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapPost($"{Path}/totp", StartTotpAsync).AsEnrollmentRoute(TotpRoute);
        routes.MapPost($"{Path}/totp/confirmacao", ConfirmTotpAsync).AsEnrollmentRoute(TotpRoute);
        routes.MapPost($"{Path}/passkey/opcoes", BeginPasskeyAsync).AsEnrollmentRoute(PasskeyRoute);
        routes.MapPost($"{Path}/passkey", AddPasskeyAsync).AsEnrollmentRoute(PasskeyRoute);
    }

    private static void AsEnrollmentRoute(this RouteHandlerBuilder route, MfaAuditedRoute audited) =>
        route.WithMetadata(new MfaRequestLimit(), audited).AllowAnonymous();

    private static async Task<(MfaCaller? Caller, IResult? Refusal)> ResolveAsync(
        HttpContext context,
        MfaAuditedRoute route)
    {
        var services = context.RequestServices;
        var caller = await route.GuardAsync(context, () => IdentifyAsync(context));

        var refusal = caller is null
            ? MfaResponses.Refused()
            : services.GetRequiredService<MfaAccountLimit>().Refusal(context, caller.AccountId);

        if (refusal is null)
        {
            return (caller, null);
        }

        await services.GetRequiredService<FactorEnrollment>()
            .RefuseAsync(route.Action, caller?.RecoveryId);

        return (null, refusal);
    }

    private static async Task<MfaCaller?> IdentifyAsync(HttpContext context)
    {
        if (SessionAuthentication.Account(context) is { } account
            && OpaqueToken.TryHash(SessionAuthentication.SessionToken(context.User), out var hash))
        {
            return new MfaCaller(account.AccountId, hash, false, account.Methods);
        }

        if (await context.RequestServices.GetRequiredService<PendingSignIn>()
            .FindAsync(await context.PendingTokenAsync(), context.RequestAborted)
            is { Challenge.Purpose: MfaChallengePurpose.Enrollment } pending)
        {
            return new MfaCaller(
                pending.Account.AccountId,
                pending.Challenge.TokenHash,
                true,
                AuthenticationMethods.PasswordProof,
                pending.Challenge.RecoveryId);
        }

        return null;
    }

    private static async Task<IResult> StartTotpAsync(HttpContext context, FactorEnrollment enrollment)
    {
        if (await TotpRoute.GuardAsync(context, () => MfaRequests.AntiforgeryRefusalAsync(context)) is { } forged)
        {
            await enrollment.RefuseAsync(MfaAuditAction.TotpAdded, null);
            return forged;
        }

        var (caller, refusal) = await ResolveAsync(context, TotpRoute);

        if (caller is null)
        {
            return refusal!;
        }

        var started = await enrollment.StartTotpAsync(caller, context.RequestAborted);

        return started.Result.Status == MfaStatus.Done
            ? Results.Ok(new TotpEnrollmentResponse(
                started.Secret!, OtpauthUri(started.Email!, started.Secret!), started.Ceremony!))
            : MfaResponses.Refused(started.Result.Status);
    }

    private static async Task<IResult> ConfirmTotpAsync(HttpContext context, FactorEnrollment enrollment)
    {
        var (request, invalid) = await TotpRoute.GuardAsync(
            context, () => MfaRequests.ReadAsync<TotpConfirmationRequest>(context));

        if (request is null)
        {
            await enrollment.RefuseAsync(MfaAuditAction.TotpAdded, null);
            return invalid!;
        }

        var (caller, refusal) = await ResolveAsync(context, TotpRoute);

        return caller is null
            ? refusal!
            : await MfaResponses.CompleteAsync(
                context,
                await enrollment.ConfirmTotpAsync(
                    caller, request.Cerimonia, request.Codigo, context.RequestAborted));
    }

    private static async Task<IResult> BeginPasskeyAsync(
        HttpContext context,
        FactorEnrollment enrollment,
        PasskeyCeremony passkeys)
    {
        if (await PasskeyRoute.GuardAsync(context, () => MfaRequests.AntiforgeryRefusalAsync(context)) is { } forged)
        {
            await enrollment.RefuseAsync(MfaAuditAction.PasskeyAdded, null);
            return forged;
        }

        var (caller, refusal) = await ResolveAsync(context, PasskeyRoute);

        if (caller is null)
        {
            return refusal!;
        }

        var authorization = await enrollment.AuthorizePasskeyAsync(caller, context.RequestAborted);

        if (authorization.Account is not { } account)
        {
            return MfaResponses.Refused(authorization.Result.Status);
        }

        try
        {
            var options = await passkeys.BeginRegistrationAsync(context, account);
            var identifier = await enrollment.SaveCeremonyAsync(
                caller,
                account,
                options.AttestationState!,
                authorization.Correlation,
                authorization.RecoveryId,
                context.RequestAborted);

            return identifier is null
                ? MfaResponses.Refused()
                : MfaResponses.Ceremony(identifier, options.CreationOptionsJson);
        }
        catch (Exception)
        {
            await enrollment.RefuseOperationAsync(
                MfaAuditAction.PasskeyAdded,
                authorization.Correlation,
                authorization.RecoveryId);
            throw;
        }
    }

    private static async Task<IResult> AddPasskeyAsync(
        HttpContext context,
        FactorEnrollment enrollment,
        PasskeyCeremony passkeys)
    {
        var (request, invalid) = await PasskeyRoute.GuardAsync(
            context,
            () => MfaRequests.ReadAsync<PasskeyCredentialRequest>(context, MfaRequests.PasskeyBodyLength));

        if (request is null)
        {
            await enrollment.RefuseAsync(MfaAuditAction.PasskeyAdded, null);
            return invalid!;
        }

        var (caller, refusal) = await ResolveAsync(context, PasskeyRoute);

        if (caller is null)
        {
            return refusal!;
        }

        if (await enrollment.OpenCeremonyAsync(caller, request.Cerimonia, context.RequestAborted) is not { } ceremony)
        {
            return MfaResponses.Refused(MfaStatus.Rejected);
        }

        PasskeyData? verified;

        try
        {
            verified = await passkeys.CompleteRegistrationAsync(
                context, caller.AccountId, request.Credencial, request.Nome, ceremony.State);
        }
        catch (Exception)
        {
            await enrollment.CloseCeremonyAsync(caller.AccountId, ceremony.Key!);
            throw;
        }

        return await MfaResponses.CompleteAsync(
            context,
            await enrollment.AddPasskeyAsync(caller, verified, ceremony, context.RequestAborted));
    }

    private static string OtpauthUri(string email, string secret) =>
        $"otpauth://totp/{Issuer}:{Uri.EscapeDataString(email)}?secret={secret}&issuer={Issuer}"
        + $"&algorithm=SHA1&digits={Totp.Digits}&period={Totp.PeriodSeconds}";
}
