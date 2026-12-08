using Identity.Application.Email;
using Identity.Application.Recovery;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Recovery;

internal sealed partial class RecoveryDispatcher(
    RecoveryInbox inbox,
    IServiceScopeFactory scopes,
    ILogger<RecoveryDispatcher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var mail in inbox.ReadAllAsync(stoppingToken))
        {
            await DispatchAsync(mail, stoppingToken);
        }
    }

    private async Task DispatchAsync(RecoveryMail mail, CancellationToken stoppingToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<ProcessRecoveryMail>().HandleAsync(mail, stoppingToken);
        }
        catch (EmailDeliveryException exception)
        {
            LogDeliveryFailure(logger, exception.Failure, exception.StatusCode);
        }
        catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
        {
            LogProcessingFailure(logger, exception.GetType().Name);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Falha no envio de e-mail: {Failure} (SMTP {StatusCode})")]
    private static partial void LogDeliveryFailure(ILogger logger, string failure, int? statusCode);

    [LoggerMessage(Level = LogLevel.Error, Message = "Falha ao processar recuperação de senha: {Failure}")]
    private static partial void LogProcessingFailure(ILogger logger, string failure);
}
