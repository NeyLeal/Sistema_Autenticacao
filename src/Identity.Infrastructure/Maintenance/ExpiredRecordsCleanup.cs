using Identity.Application.AccessControl;
using Identity.Application.Mfa;
using Identity.Application.Recovery;
using Identity.Application.Registrations;
using Identity.Application.Sessions;
using Identity.Domain.AccessControl;
using Identity.Infrastructure.Registrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;

namespace Identity.Infrastructure.Maintenance;

internal sealed partial class ExpiredRecordsCleanup(
    IServiceScopeFactory scopes,
    IOptions<RegistrationOptions> options,
    TimeProvider clock,
    ILogger<ExpiredRecordsCleanup> logger) : BackgroundService
{
    private static readonly TimeSpan TokenRetention = TimeSpan.FromDays(8);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(options.Value.CleanupIntervalMilliseconds));

        do
        {
            await CleanAsync(stoppingToken);
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task CleanAsync(CancellationToken stoppingToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var services = scope.ServiceProvider;
            var now = clock.GetUtcNow();
            await services.GetRequiredService<IPendingRegistrationStore>().DeleteExpiredAsync(now, stoppingToken);
            await services.GetRequiredService<ISessionStore>().DeleteExpiredAsync(now, stoppingToken);
            await services.GetRequiredService<IPasswordResetStore>().DeleteExpiredAsync(now, stoppingToken);
            var pruneBefore = now - TokenRetention;
            await services.GetRequiredService<IOpenIddictTokenManager>().PruneAsync(pruneBefore, stoppingToken);
            await services.GetRequiredService<IOpenIddictAuthorizationManager>().PruneAsync(pruneBefore, stoppingToken);
            await services.GetRequiredService<IAccessStore>()
                .DeleteExpiredAuditAsync(stoppingToken);
            await services.GetRequiredService<IMfaStore>().DeleteExpiredAsync(now, stoppingToken);
        }
        catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
        {
            LogCleanupFailure(logger, exception.GetType().Name);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Falha na limpeza de registros vencidos: {Failure}")]
    private static partial void LogCleanupFailure(ILogger logger, string failure);
}
