using Identity.Application.Mfa;
using Identity.Domain.Mfa;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Mfa;

internal sealed partial class MfaAuditDiagnostics(ILogger<MfaAuditDiagnostics> logger) : IMfaAuditDiagnostics
{
    public void RecoveryLinkUnavailable(string errorType) => LogLinkUnavailable(logger, errorType);

    public void RefusalUnrecorded(MfaAuditAction action, string errorType) =>
        LogUnrecorded(logger, action, errorType);

    [LoggerMessage(Level = LogLevel.Error, Message = "Recovery link was not resolved for the trail: {ErrorType}")]
    private static partial void LogLinkUnavailable(ILogger logger, string errorType);

    [LoggerMessage(Level = LogLevel.Error, Message = "Early refusal of {Action} was not audited: {ErrorType}")]
    private static partial void LogUnrecorded(ILogger logger, MfaAuditAction action, string errorType);
}
