using Identity.Application.Registrations;
using Identity.Domain.Registrations;
using Identity.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Registrations;

internal sealed class PendingRegistrationStore(AuthDbContext database) : IPendingRegistrationStore
{
    private const int DuplicateKeyInUniqueIndex = 2601;
    private const int DuplicateKeyInConstraint = 2627;

    public Task<PendingRegistration?> FindValidAsync(
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.PendingRegistrations.AsNoTracking().SingleOrDefaultAsync(
            pending => pending.TokenHash == tokenHash && pending.ExpiresAt > now,
            cancellationToken);

    public Task<bool> HasValidInvitationAsync(string email, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var normalized = PendingRegistration.Normalize(email);

        return database.PendingRegistrations.AnyAsync(
            pending => pending.NormalizedEmail == normalized
                && pending.Kind == PendingRegistrationKind.Invitation
                && pending.ExpiresAt > now,
            cancellationToken);
    }

    public async Task<bool> TryReplaceAsync(PendingRegistration pending, CancellationToken cancellationToken)
    {
        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            var replacesInvitations = pending.Kind == PendingRegistrationKind.Invitation;
            var now = pending.CreatedAt;

            await database.PendingRegistrations
                .Where(current => current.NormalizedEmail == pending.NormalizedEmail
                    && (replacesInvitations
                        || current.Kind == PendingRegistrationKind.Registration
                        || current.ExpiresAt <= now))
                .ExecuteDeleteAsync(cancellationToken);

            database.PendingRegistrations.Add(pending);
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return true;
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqlException
        {
            Number: DuplicateKeyInUniqueIndex or DuplicateKeyInConstraint
        })
        {
            return false;
        }
        finally
        {
            database.ChangeTracker.Clear();
        }
    }

    public async Task<bool> TryConsumeAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken) =>
        await database.PendingRegistrations
            .Where(pending => pending.TokenHash == tokenHash && pending.ExpiresAt > now)
            .ExecuteDeleteAsync(cancellationToken) == 1;

    public Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken) =>
        database.PendingRegistrations
            .Where(pending => pending.ExpiresAt <= now)
            .ExecuteDeleteAsync(cancellationToken);
}
