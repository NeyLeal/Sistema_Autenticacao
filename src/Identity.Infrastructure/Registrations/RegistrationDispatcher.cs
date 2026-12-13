using Identity.Application.Email;
using Identity.Application.Registrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Registrations;

internal sealed partial class RegistrationDispatcher(
    RegistrationInbox inbox,
    IServiceScopeFactory scopes,
    ILogger<RegistrationDispatcher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var email in inbox.ReadAllAsync(stoppingToken))
        {
            await DispatchAsync(email, stoppingToken);
        }
    }

    private async Task DispatchAsync(string email, CancellationToken stoppingToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<ProcessRegistration>().HandleAsync(email, stoppingToken);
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

    [LoggerMessage(Level = LogLevel.Error, Message = "Falha ao processar pedido de cadastro: {Failure}")]
    private static partial void LogProcessingFailure(ILogger logger, string failure);
}
