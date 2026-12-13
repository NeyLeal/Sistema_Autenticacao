using Identity.Application.Accounts;
using Identity.Application.Email;
using Identity.Domain.Registrations;
using Identity.Domain.Security;

namespace Identity.Application.Registrations;

public sealed class ProcessRegistration(
    IAccountDirectory accounts,
    IPendingRegistrationStore pendingRegistrations,
    IEmailSender sender,
    AccountMessages messages,
    RecipientLimit recipients,
    TimeProvider clock)
{
    public async Task HandleAsync(string email, CancellationToken cancellationToken)
    {
        if (await accounts.ExistsAsync(email, cancellationToken))
        {
            if (recipients.TryAcquire(email))
            {
                await sender.SendAsync(AccountMessages.ExistingAccount(email), cancellationToken);
            }

            return;
        }

        var now = clock.GetUtcNow();

        if (await pendingRegistrations.HasValidInvitationAsync(email, now, cancellationToken)
            || !recipients.TryAcquire(email))
        {
            return;
        }

        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);
        var pending = PendingRegistration.Issue(email, PendingRegistrationKind.Registration, hash!, now);

        if (await pendingRegistrations.TryReplaceAsync(pending, cancellationToken))
        {
            await sender.SendAsync(messages.Confirmation(email, token), cancellationToken);
        }
    }
}
