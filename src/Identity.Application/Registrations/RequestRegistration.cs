using Identity.Domain.Accounts;

namespace Identity.Application.Registrations;

public sealed class RequestRegistration(IRegistrationInbox inbox)
{
    public bool Accept(string? email)
    {
        if (!EmailAddress.TryNormalizeDeliverable(email, out var address))
        {
            return false;
        }

        inbox.TryEnqueue(address);
        return true;
    }
}
