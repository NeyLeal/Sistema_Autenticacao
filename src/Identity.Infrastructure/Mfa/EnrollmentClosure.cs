using Identity.Domain.Mfa;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Mfa;

internal static class EnrollmentClosure
{
    public static async Task InTransactionAsync(
        this AuthDbContext database,
        Func<Task> work,
        CancellationToken cancellationToken)
    {
        if (database.Database.CurrentTransaction is not null)
        {
            await work();

            return;
        }

        await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
        await work();
        await transaction.CommitAsync(cancellationToken);
    }

    public static Task EndSessionAsync(
        this AuthDbContext database,
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                var session = database.Sessions.Where(existing => existing.TokenHash == tokenHash);
                await session.LockAsync(cancellationToken);
                await database.CloseEnrollmentsBoundToAsync(tokenHash, now, cancellationToken);
                await session.ExecuteDeleteAsync(cancellationToken);
            },
            cancellationToken);

    public static Task<int> LockAsync(
        this IQueryable<AccountSession> sessions,
        CancellationToken cancellationToken) =>
        sessions.ExecuteUpdateAsync(
            setters => setters.SetProperty(session => session.LastUsedAt, session => session.LastUsedAt),
            cancellationToken);

    public static Task CloseEnrollmentsBoundToAsync(
        this AuthDbContext database,
        IQueryable<byte[]> bindings,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                await database.RefuseAndDeleteChallengesAsync(
                    database.MfaChallenges.Where(challenge => bindings.Any(binding => binding == challenge.Binding)),
                    now,
                    cancellationToken);
                await database.RefuseAndDeletePendingTotpAsync(
                    database.TotpFactors.Where(factor => bindings.Any(binding => binding == factor.Binding)),
                    now,
                    cancellationToken);
            },
            cancellationToken);

    public static Task CloseEnrollmentsBoundToAsync(
        this AuthDbContext database,
        byte[] binding,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                await database.RefuseAndDeleteChallengesAsync(
                    database.MfaChallenges.Where(challenge => challenge.Binding == binding),
                    now,
                    cancellationToken);
                await database.RefuseAndDeletePendingTotpAsync(
                    database.TotpFactors.Where(factor => factor.Binding == binding),
                    now,
                    cancellationToken);
            },
            cancellationToken);

    public static Task RefuseAndDeleteChallengesAsync(
        this AuthDbContext database,
        IQueryable<MfaChallenge> challenges,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                var open = await challenges
                    .AsNoTracking()
                    .Where(challenge => challenge.Purpose == MfaChallengePurpose.PasskeyRegistration
                        && challenge.CorrelationId != null)
                    .Select(challenge => new { challenge.TokenHash, challenge.CorrelationId, challenge.RecoveryId })
                    .ToListAsync(cancellationToken);

                foreach (var item in open)
                {
                    var tokenHash = item.TokenHash;

                    if (await database.MfaChallenges
                        .Where(challenge => challenge.TokenHash == tokenHash)
                        .ExecuteDeleteAsync(cancellationToken) == 1)
                    {
                        database.MfaAuditEvents.AddRange(
                            Refusals(MfaAuditAction.PasskeyAdded, item.CorrelationId!.Value, item.RecoveryId, now));
                    }
                }

                await database.SaveChangesAsync(cancellationToken);
                database.ChangeTracker.Clear();
                await challenges
                    .Where(challenge => challenge.Purpose != MfaChallengePurpose.PasskeyRegistration
                        || challenge.CorrelationId == null)
                    .ExecuteDeleteAsync(cancellationToken);
            },
            cancellationToken);

    public static Task RefuseAndDeletePendingTotpAsync(
        this AuthDbContext database,
        IQueryable<TotpFactor> factors,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                var open = await factors
                    .AsNoTracking()
                    .Where(factor => factor.ConfirmedAt == null)
                    .Select(factor => new { factor.AccountId, factor.CorrelationId, factor.RecoveryId })
                    .ToListAsync(cancellationToken);

                foreach (var item in open)
                {
                    var accountId = item.AccountId;
                    var correlation = item.CorrelationId;

                    if (await database.TotpFactors
                        .Where(factor => factor.AccountId == accountId
                            && factor.CorrelationId == correlation
                            && factor.ConfirmedAt == null)
                        .ExecuteDeleteAsync(cancellationToken) == 1)
                    {
                        database.MfaAuditEvents.AddRange(
                            Refusals(MfaAuditAction.TotpAdded, correlation, item.RecoveryId, now));
                    }
                }

                await database.SaveChangesAsync(cancellationToken);
                database.ChangeTracker.Clear();
            },
            cancellationToken);

    private static IEnumerable<MfaAuditEvent> Refusals(
        MfaAuditAction action,
        Guid correlation,
        Guid? recoveryId,
        DateTimeOffset now)
    {
        yield return new MfaAuditEvent(
            Guid.CreateVersion7(now), now, action, MfaAuditResult.Refused, correlation, recoveryId);

        if (recoveryId is not null)
        {
            yield return new MfaAuditEvent(
                Guid.CreateVersion7(now),
                now,
                MfaAuditAction.RecoveryCompleted,
                MfaAuditResult.Refused,
                correlation,
                recoveryId);
        }
    }
}
