using Identity.Domain.Sessions;

namespace Identity.Application.Sessions;

public sealed record SignInCandidate(Guid AccountId, string? PasswordHash)
{
    public override string ToString() => nameof(SignInCandidate);
}

public sealed record SessionOpening(
    AccountSession Session,
    string VerifiedPasswordHash,
    string? UpgradedPasswordHash,
    byte[]? ReplacedTokenHash)
{
    public override string ToString() => nameof(SessionOpening);
}

public interface ISignInStore
{
    Task<SignInCandidate?> FindAsync(string email, CancellationToken cancellationToken);

    Task<bool> TryReserveAttemptAsync(Guid accountId, DateTimeOffset now, CancellationToken cancellationToken);

    Task<bool> TryOpenSessionAsync(SessionOpening opening, CancellationToken cancellationToken);
}
