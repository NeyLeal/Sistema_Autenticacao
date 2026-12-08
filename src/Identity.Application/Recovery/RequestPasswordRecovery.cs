using Identity.Domain.Accounts;

namespace Identity.Application.Recovery;

public sealed class RequestPasswordRecovery(IRecoveryInbox inbox)
{
    public bool Accept(string? email)
    {
        if (!EmailAddress.TryNormalizeDeliverable(email, out var address))
        {
            return false;
        }

        inbox.TryEnqueue(new RecoveryMail(RecoveryMailKind.ResetLink, address));
        return true;
    }
}
