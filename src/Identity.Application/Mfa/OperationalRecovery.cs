using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
using Identity.Domain.Security;

namespace Identity.Application.Mfa;

public sealed class OperationalRecovery(IMfaStore store, TimeProvider clock)
{
    public Task RefuseAsync() => Audit().RefuseUnstartedAsync();

    public async Task<MfaResult> StartAsync(string? email, CancellationToken cancellationToken)
    {
        var audit = Audit();

        MfaAccount? account = null;

        try
        {
            if (EmailAddress.TryNormalize(email, out var address))
            {
                account = await store.FindAccountByEmailAsync(address, cancellationToken);
            }
        }
        catch (Exception)
        {
            await audit.RefuseUnstartedAsync();
            throw;
        }

        if (account is not { Active: true })
        {
            await audit.RefuseUnstartedAsync();

            return MfaStatus.NotFound;
        }

        await audit.StartAsync(account.AccountId);
        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);

        var result = await audit.GuardAsync(
            () => store.InAccountTransactionAsync(
                account.AccountId,
                async () =>
                {
                    var now = clock.GetUtcNow();
                    await store.DeleteTotpAsync(account.AccountId, cancellationToken);

                    foreach (var passkey in await store.ListPasskeysAsync(account.AccountId, cancellationToken))
                    {
                        await store.TryDeletePasskeyAsync(account.AccountId, passkey.CredentialId, cancellationToken);
                    }

                    await store.ReplaceRecoveryCodesAsync(account.AccountId, [], cancellationToken);
                    await store.DeleteChallengesAsync(account.AccountId, cancellationToken);
                    await store.RotateSecurityStampAsync(account.AccountId, cancellationToken);
                    await store.DeleteSessionsAsync(account.AccountId, cancellationToken);
                    await store.RevokeGrantsAsync(account.PersonId, cancellationToken);
                    await store.SaveRecoveryAsync(
                        new MfaRecovery(account.AccountId, hash!, now, audit.Correlation),
                        cancellationToken);
                    await audit.AppliedAsync();

                    return (true, new MfaResult(MfaStatus.Done) { Token = token });
                },
                cancellationToken));

        return result;
    }

    private MfaOperationAudit Audit() => new(store, clock, MfaAuditAction.RecoveryStarted);
}
