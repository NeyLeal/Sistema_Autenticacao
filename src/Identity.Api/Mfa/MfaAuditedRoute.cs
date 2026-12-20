using Identity.Api.Sessions;
using Identity.Application.Mfa;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.Authentication;

namespace Identity.Api.Mfa;

internal sealed record MfaAuditedRoute(MfaAuditAction Action, bool RequiresSession = true)
{
    public static async Task AuthenticateAsync(HttpContext context, RequestDelegate next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<MfaAuditedRoute>() is { } route)
        {
            await route.GuardAsync(context, () => context.AuthenticateAsync(SessionAuthentication.Scheme));
        }

        await next(context);
    }

    public async Task<T> GuardAsync<T>(HttpContext context, Func<Task<T>> phase)
    {
        try
        {
            return await phase();
        }
        catch (Exception)
        {
            await TryRefuseAsync(context);
            throw;
        }
    }

    private async Task TryRefuseAsync(HttpContext context)
    {
        try
        {
            await RefuseAsync(context);
        }
        catch (Exception exception)
        {
            context.RequestServices.GetRequiredService<IMfaAuditDiagnostics>()
                .RefusalUnrecorded(Action, exception.GetType().Name);
        }
    }

    private async Task RefuseAsync(HttpContext context)
    {
        if (Action == MfaAuditAction.RecoveryAuthorizationUsed)
        {
            await context.RequestServices.GetRequiredService<PendingSignIn>()
                .RefuseRecoveryAsync(await context.PendingTokenAsync());
        }
        else
        {
            await context.RequestServices.GetRequiredService<FactorManagement>().RefuseAsync(Action);
        }
    }

    public static async Task RecordUnauthenticatedAsync(HttpContext context, RequestDelegate next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<MfaAuditedRoute>() is { RequiresSession: true } route
            && context.User.Identity?.IsAuthenticated != true)
        {
            await context.RequestServices.GetRequiredService<FactorManagement>().RefuseAsync(route.Action);
        }

        await next(context);
    }
}
