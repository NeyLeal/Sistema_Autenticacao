using Identity.Domain.Registrations;

namespace Identity.Application.Registrations;

public interface IPendingRegistrationStore
{
    Task<PendingRegistration?> FindValidAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task<bool> HasValidInvitationAsync(string email, DateTimeOffset now, CancellationToken cancellationToken);

    Task<bool> TryReplaceAsync(PendingRegistration pending, CancellationToken cancellationToken);

    Task<bool> TryConsumeAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken);
}
