using System.Buffers.Text;
using System.Text.Json;
using Identity.Api.Limits;
using Identity.Api.Sessions;
using Identity.Application.Mfa;
using Identity.Application.Sessions;
using Identity.Contracts.Accounts;
using Identity.Contracts.Mfa;
using Identity.Domain.Mfa;
using Identity.Domain.Security;

namespace Identity.Api.Mfa;

internal static class FactorEndpoints
{
    public const string Path = "/api/v1/mfa";

    private const int MaximumCredentialIdLength = 1364;

    public static void MapFactorEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet(Path, DescribeAsync).AsFactorRoute();
        routes.MapPost($"{Path}/reautenticacao", ReauthenticateAsync).AsFactorRoute();
        routes.MapPost($"{Path}/reautenticacao/passkey/opcoes", BeginPasskeyAsync).AsFactorRoute();
        routes.MapDelete($"{Path}/totp", RemoveTotpAsync).AsFactorRoute()
            .WithMetadata(new MfaAuditedRoute(MfaAuditAction.TotpRemoved));
        routes.MapDelete($"{Path}/passkeys/{{id}}", RemovePasskeyAsync).AsFactorRoute()
            .WithMetadata(new MfaAuditedRoute(MfaAuditAction.PasskeyRemoved));
        routes.MapPost($"{Path}/codigos-recuperacao", RegenerateAsync).AsFactorRoute()
            .WithMetadata(new MfaAuditedRoute(MfaAuditAction.RecoveryCodesRegenerated));
    }

    private static RouteHandlerBuilder AsFactorRoute(this RouteHandlerBuilder route) =>
        route.WithMetadata(new MfaRequestLimit());

    private static (SignedInAccount Account, byte[] SessionHash, IResult? Refusal) Caller(HttpContext context)
    {
        var account = SessionAuthentication.Account(context)!;
        OpaqueToken.TryHash(SessionAuthentication.SessionToken(context.User), out var hash);

        return (
            account,
            hash!,
            context.RequestServices.GetRequiredService<MfaAccountLimit>().Refusal(context, account.AccountId));
    }

    private static async Task<IResult> DescribeAsync(HttpContext context, FactorManagement factors)
    {
        var (account, _, limit) = Caller(context);

        if (limit is not null)
        {
            return limit;
        }

        return await factors.DescribeAsync(account.AccountId, context.RequestAborted) is { } overview
            ? Results.Ok(new MfaStatusResponse(
                overview.Required,
                overview.Totp,
                [
                    .. overview.Passkeys.Select(passkey => new PasskeyResponse(
                        Base64Url.EncodeToString(passkey.CredentialId),
                        passkey.Name,
                        passkey.CreatedAt))
                ],
                overview.RecoveryCodesLeft))
            : Results.Problem(statusCode: StatusCodes.Status404NotFound);
    }

    private static async Task<IResult> ReauthenticateAsync(
        HttpContext context,
        FactorManagement factors,
        PasskeyCeremony passkeys)
    {
        var (request, invalid) = await MfaRequests.ReadAsync<ReauthenticationRequest>(
            context, MfaRequests.PasskeyBodyLength);

        if (request is null)
        {
            return invalid!;
        }

        var (account, sessionHash, limit) = Caller(context);

        if (limit is not null)
        {
            return limit;
        }

        if (Operation(request.Operacao) is not { } operation)
        {
            return Accounts.Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidBody);
        }

        PasskeyData? verified = null;
        string? ceremonyStamp = null;

        if (request.Credencial is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } credential)
        {
            var ceremony = await factors.TakeCeremonyAsync(
                account.AccountId, sessionHash, operation, request.Cerimonia, context.RequestAborted);

            if (ceremony is null || !await factors.TryReserveAsync(account.AccountId, context.RequestAborted))
            {
                return MfaResponses.Refused();
            }

            ceremonyStamp = ceremony.SecurityStamp;
            verified = await passkeys.CompleteAssertionAsync(context, account.AccountId, credential, ceremony.State);

            if (verified is null)
            {
                return MfaResponses.Refused();
            }
        }

        return await MfaResponses.CompleteAsync(
            context,
            await factors.ReauthenticateAsync(
                account.AccountId,
                sessionHash,
                operation,
                new ReauthenticationProof(request.Senha, request.Codigo, request.CodigoRecuperacao, verified, ceremonyStamp),
                context.RequestAborted));
    }

    private static async Task<IResult> BeginPasskeyAsync(
        HttpContext context,
        FactorManagement factors,
        PasskeyCeremony passkeys)
    {
        var (request, invalid) = await MfaRequests.ReadAsync<PasskeyAssertionRequest>(context);

        if (request is null)
        {
            return invalid!;
        }

        var (account, sessionHash, limit) = Caller(context);

        if (limit is not null)
        {
            return limit;
        }

        if (Operation(request.Operacao) is not { } operation)
        {
            return Accounts.Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidBody);
        }

        if (await passkeys.BeginAssertionAsync(context, account.AccountId) is not { AssertionState: { } state } options
            || await factors.SaveCeremonyAsync(
                account.AccountId, sessionHash, operation, state, context.RequestAborted) is not { } identifier)
        {
            return MfaResponses.Refused();
        }

        return MfaResponses.Ceremony(identifier, options.RequestOptionsJson);
    }

    private static async Task<IResult> RemoveTotpAsync(HttpContext context, FactorManagement factors)
    {
        var (account, sessionHash, refusal) = await ChangeCallerAsync(context, factors, MfaAuditAction.TotpRemoved);

        return refusal ?? await MfaResponses.CompleteAsync(
            context,
            await factors.RemoveTotpAsync(account.AccountId, sessionHash, context.RequestAborted));
    }

    private static async Task<IResult> RemovePasskeyAsync(HttpContext context, string id, FactorManagement factors)
    {
        var (account, sessionHash, limit) = await ChangeCallerAsync(context, factors, MfaAuditAction.PasskeyRemoved);

        if (limit is not null)
        {
            return limit;
        }

        if (id.Length > MaximumCredentialIdLength || !Base64Url.IsValid(id))
        {
            await factors.RefuseAsync(MfaAuditAction.PasskeyRemoved);
            return Results.Problem(statusCode: StatusCodes.Status404NotFound);
        }

        return await MfaResponses.CompleteAsync(
            context,
            await factors.RemovePasskeyAsync(
                account.AccountId, sessionHash, Base64Url.DecodeFromChars(id), context.RequestAborted));
    }

    private static async Task<IResult> RegenerateAsync(HttpContext context, FactorManagement factors)
    {
        var (account, sessionHash, refusal) = await ChangeCallerAsync(
            context, factors, MfaAuditAction.RecoveryCodesRegenerated);

        return refusal ?? await MfaResponses.CompleteAsync(
            context,
            await factors.RegenerateRecoveryCodesAsync(account.AccountId, sessionHash, context.RequestAborted));
    }

    private static async Task<(SignedInAccount Account, byte[] SessionHash, IResult? Refusal)> ChangeCallerAsync(
        HttpContext context,
        FactorManagement factors,
        MfaAuditAction action)
    {
        var account = SessionAuthentication.Account(context)!;

        if (await MfaRequests.AntiforgeryRefusalAsync(context) is { } forged)
        {
            await factors.RefuseAsync(action);
            return (account, [], forged);
        }

        var (_, sessionHash, limit) = Caller(context);

        if (limit is not null)
        {
            await factors.RefuseAsync(action);
        }

        return (account, sessionHash, limit);
    }

    private static MfaOperation? Operation(string? name) => name switch
    {
        "adicionar_totp" => MfaOperation.AddTotp,
        "remover_totp" => MfaOperation.RemoveTotp,
        "adicionar_passkey" => MfaOperation.AddPasskey,
        "remover_passkey" => MfaOperation.RemovePasskey,
        "regenerar_codigos" => MfaOperation.RegenerateRecoveryCodes,
        _ => null
    };
}
