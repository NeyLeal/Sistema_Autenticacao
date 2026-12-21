using Identity.Domain.Mfa;

namespace Identity.Application.Mfa;

public interface IMfaAuditDiagnostics
{
    void RecoveryLinkUnavailable(string errorType);

    void RefusalUnrecorded(MfaAuditAction action, string errorType);
}
