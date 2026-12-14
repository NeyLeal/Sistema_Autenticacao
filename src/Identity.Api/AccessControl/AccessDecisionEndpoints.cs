using Identity.Api.Accounts;
using Identity.Api.Limits;
using Identity.Application.AccessControl;
using Identity.Contracts.AccessControl;
using Identity.Contracts.Accounts;
using Microsoft.Net.Http.Headers;
using OpenIddict.Abstractions;

namespace Identity.Api.AccessControl;

internal static partial class AccessDecisionEndpoints
{
    public const string DecisionPath = "/api/v1/autorizacao/decisao";

    private const string Challenge = "Basic realm=\"autorizacao\", charset=\"UTF-8\"";

    public static void MapAccessDecisionEndpoints(this IEndpointRouteBuilder routes) =>
        routes.MapPost(DecisionPath, DecideAsync).WithMetadata(new ServiceRequestLimit(ServiceRoute.Decision)).AllowAnonymous();

    private static async Task<IResult> DecideAsync(
        HttpContext context,
        AccessDecisionGate gate,
        IOpenIddictApplicationManager applications,
        IAccessStore store,
        DecideAccess decisions,
        ILoggerFactory loggers)
    {
        if (!gate.TryEnter())
        {
            return Problems.Busy(context);
        }

        try
        {
            if (await AuthenticateAsync(context, applications, store) is not { } applicationId)
            {
                context.Response.Headers[HeaderNames.WWWAuthenticate] = Challenge;
                return Problems.WithCodes(StatusCodes.Status401Unauthorized, ProblemCodes.InvalidCredentials);
            }

            var (request, refusal) = await JsonBody.ReadAsync<AccessDecisionRequest>(context);

            if (refusal is not null)
            {
                return refusal;
            }

            var answer = await decisions.HandleAsync(
                applicationId,
                new AccessQuestion(request!.Sub, request.Permissao, request.Organizacao),
                context.RequestAborted);

            return answer == AccessAnswer.Invalid
                ? Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidBody)
                : Results.Json(new AccessDecisionResponse(answer == AccessAnswer.Permitted));
        }
        catch (Exception exception) when (!context.RequestAborted.IsCancellationRequested)
        {
            DecisionUnavailable(loggers.CreateLogger(typeof(AccessDecisionEndpoints)), exception.GetType().Name);
            return Problems.Busy(context);
        }
        finally
        {
            gate.Exit();
        }
    }

    private static async Task<Guid?> AuthenticateAsync(
        HttpContext context,
        IOpenIddictApplicationManager applications,
        IAccessStore store)
    {
        var credential = ResourceCredential.Read(context.Request.Headers.Authorization);

        if (credential is null
            || await store.FindResourceAsync(credential.ClientId, context.RequestAborted) is not { } applicationId)
        {
            return null;
        }

        var application = await applications.FindByClientIdAsync(credential.ClientId, context.RequestAborted);

        return application is not null
            && await applications.ValidateClientSecretAsync(application, credential.Secret, context.RequestAborted)
                ? applicationId
                : null;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Decisão de autorização indisponível: {Reason}")]
    private static partial void DecisionUnavailable(ILogger logger, string reason);
}
