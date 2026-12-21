using Identity.Api.Limits;
using Identity.Application.Limits;
using Identity.Application.Mfa;
using Identity.Domain.Mfa;
using Microsoft.Extensions.Options;

namespace Identity.Api.Mfa;

internal sealed partial class MfaThrottleAudit(
    IOptions<AddressLimitOptions> options,
    TimeProvider clock,
    ILogger<MfaThrottleAudit> logger)
{
    private const string Budget = "address";

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly BoundedWindowCounter _attempts = new(
        options.Value.MfaThrottleAuditsPerMinute,
        Window,
        1,
        clock);

    public async Task RecordAsync(IServiceProvider services, MfaAuditAction action)
    {
        if (!_attempts.TryAcquire(Budget))
        {
            return;
        }

        try
        {
            await services.GetRequiredService<FactorManagement>().RefuseThrottledAsync(action);
        }
        catch (Exception exception)
        {
            LogUnrecorded(logger, action, exception.GetType().Name);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Throttled {Action} was not audited: {ErrorType}")]
    private static partial void LogUnrecorded(ILogger logger, MfaAuditAction action, string errorType);
}
