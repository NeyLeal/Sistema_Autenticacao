using Identity.Domain.Recovery;

namespace Identity.Application.Recovery;

public sealed record RecoverableAccount(Guid AccountId, string Email)
{
    public override string ToString() => nameof(RecoverableAccount);
}

public interface IPasswordResetStore
{
    Task<RecoverableAccount?> FindActiveAccountAsync(string email, CancellationToken cancellationToken);

    Task<bool> TryReplaceAsync(PasswordResetToken token, CancellationToken cancellationToken);

    Task<RecoverableAccount?> FindByTokenAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task<bool> TryResetAsync(
        Guid accountId,
        byte[] tokenHash,
        string passwordHash,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken);
}
