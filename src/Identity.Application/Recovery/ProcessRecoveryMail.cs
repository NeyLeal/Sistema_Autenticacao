using Identity.Application.Email;
using Identity.Application.Registrations;
using Identity.Domain.Recovery;
using Identity.Domain.Security;

namespace Identity.Application.Recovery;

public sealed class ProcessRecoveryMail(
    IPasswordResetStore resets,
    IEmailSender sender,
    AccountMessages messages,
    RecipientLimit recipients,
    TimeProvider clock)
{
    public Task HandleAsync(RecoveryMail mail, CancellationToken cancellationToken) =>
        mail.Kind == RecoveryMailKind.PasswordChanged
            ? sender.SendAsync(AccountMessages.PasswordChanged(mail.Email), cancellationToken)
            : SendResetLinkAsync(mail.Email, cancellationToken);

    private async Task SendResetLinkAsync(string email, CancellationToken cancellationToken)
    {
        var account = await resets.FindActiveAccountAsync(email, cancellationToken);

        if (account is null || !recipients.TryAcquire(account.Email))
        {
            return;
        }

        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);
        var reset = PasswordResetToken.Issue(account.AccountId, hash!, clock.GetUtcNow());

        if (await resets.TryReplaceAsync(reset, cancellationToken))
        {
            await sender.SendAsync(messages.PasswordReset(account.Email, token), cancellationToken);
        }
    }
}
