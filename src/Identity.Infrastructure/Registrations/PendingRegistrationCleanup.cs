using Identity.Application.Registrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Registrations;

internal sealed partial class PendingRegistrationCleanup(
    IServiceScopeFactory scopes,
    IOptions<RegistrationOptions> options,
    TimeProvider clock,
    ILogger<PendingRegistrationCleanup> logger) : BackgroundService
{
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
            var store = scope.ServiceProvider.GetRequiredService<IPendingRegistrationStore>();
            await store.DeleteExpiredAsync(clock.GetUtcNow(), stoppingToken);
        }
        catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
        {
            LogCleanupFailure(logger, exception.GetType().Name);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Falha na limpeza de pedidos vencidos: {Failure}")]
    private static partial void LogCleanupFailure(ILogger logger, string failure);
}
