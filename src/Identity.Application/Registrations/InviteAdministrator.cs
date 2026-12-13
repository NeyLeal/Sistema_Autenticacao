using Identity.Application.Accounts;
using Identity.Application.Email;
using Identity.Domain.Accounts;
using Identity.Domain.Registrations;
using Identity.Domain.Security;

namespace Identity.Application.Registrations;

public enum InvitationStatus
{
    Sent,
    InvalidEmail,
    ExistingAccount,
    NotStored,
    NotDelivered
}

public sealed class InviteAdministrator(
    IAccountDirectory accounts,
    IPendingRegistrationStore pendingRegistrations,
    IEmailSender sender,
    AccountMessages messages,
    TimeProvider clock)
{
    public async Task<InvitationStatus> HandleAsync(string? email, CancellationToken cancellationToken)
    {
        if (!EmailAddress.TryNormalizeDeliverable(email, out var address))
        {
            return InvitationStatus.InvalidEmail;
        }

        if (await accounts.ExistsAsync(address, cancellationToken))
        {
            return InvitationStatus.ExistingAccount;
        }

        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);
        var pending = PendingRegistration.Issue(address, PendingRegistrationKind.Invitation, hash!, clock.GetUtcNow());

        if (!await pendingRegistrations.TryReplaceAsync(pending, cancellationToken))
        {
            return InvitationStatus.NotStored;
        }

        try
        {
            await sender.SendAsync(messages.Invitation(address, token), cancellationToken);
        }
        catch (EmailDeliveryException)
        {
            return InvitationStatus.NotDelivered;
        }

        return InvitationStatus.Sent;
    }
}
