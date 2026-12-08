namespace Identity.Application.Sessions;

public sealed record SignedInAccount(string Email, bool IsAdministrator)
{
    public override string ToString() => nameof(SignedInAccount);
}

public interface ISessionStore
{
    Task<SignedInAccount?> UseAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task EndAsync(byte[] tokenHash, CancellationToken cancellationToken);

    Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken);
}
