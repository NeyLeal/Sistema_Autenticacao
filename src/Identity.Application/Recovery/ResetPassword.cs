using Identity.Application.Accounts;
using Identity.Domain.Security;

namespace Identity.Application.Recovery;

public enum ResetStatus
{
    Reset,
    InvalidLink,
    RefusedPassword,
    Busy
}

public sealed record ResetResult(ResetStatus Status, IReadOnlyList<AccountError> Errors)
{
    public static ResetResult Reset { get; } = new(ResetStatus.Reset, []);

    public static ResetResult InvalidLink { get; } = new(ResetStatus.InvalidLink, []);

    public static ResetResult Busy { get; } = new(ResetStatus.Busy, []);

    public static ResetResult Refused(IReadOnlyList<AccountError> errors) => new(ResetStatus.RefusedPassword, errors);
}

public sealed class ResetPassword(
    IPasswordResetStore resets,
    IAccountPasswordPolicy policy,
    IPasswordVerifier passwords,
    IPasswordHashingGate hashing,
    IRecoveryInbox inbox,
    TimeProvider clock)
{
    public async Task<ResetResult> HandleAsync(string? token, string? password, CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(token, out var hash))
        {
            return ResetResult.InvalidLink;
        }

        var account = await resets.FindByTokenAsync(hash, clock.GetUtcNow(), cancellationToken);

        if (account is null)
        {
            return ResetResult.InvalidLink;
        }

        var violations = policy.Check(password);

        if (violations.Count > 0)
        {
            return ResetResult.Refused(violations);
        }

        var passwordHash = await HashAsync(password!, cancellationToken);

        if (passwordHash is null)
        {
            return ResetResult.Busy;
        }

        if (!await resets.TryResetAsync(account.AccountId, hash, passwordHash, clock.GetUtcNow(), cancellationToken))
        {
            return ResetResult.InvalidLink;
        }

        inbox.TryEnqueue(new RecoveryMail(RecoveryMailKind.PasswordChanged, account.Email));
        return ResetResult.Reset;
    }

    private async Task<string?> HashAsync(string password, CancellationToken cancellationToken)
    {
        using var lease = await hashing.TryEnterAsync(cancellationToken);

        return lease is null ? null : passwords.Hash(password);
    }
}
