using Identity.Domain.Mfa;

namespace Identity.Application.Sessions;

public sealed record SignedInAccount(
    Guid AccountId,
    string Email,
    bool IsAdministrator,
    AuthenticationMethods Methods)
{
    public override string ToString() => nameof(SignedInAccount);
}

public interface ISessionStore
{
    Task<SignedInAccount?> UseAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task EndAsync(byte[] tokenHash, CancellationToken cancellationToken);

    Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken);
}
