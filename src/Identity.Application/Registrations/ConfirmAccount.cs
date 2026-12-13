using Identity.Application.Accounts;
using Identity.Domain.Registrations;
using Identity.Domain.Security;

namespace Identity.Application.Registrations;

public enum ConfirmationStatus
{
    Confirmed,
    InvalidLink,
    RefusedPassword,
    Busy
}

public sealed record ConfirmationResult(ConfirmationStatus Status, IReadOnlyList<AccountError> Errors)
{
    public static ConfirmationResult Confirmed { get; } = new(ConfirmationStatus.Confirmed, []);

    public static ConfirmationResult InvalidLink { get; } = new(ConfirmationStatus.InvalidLink, []);

    public static ConfirmationResult Busy { get; } = new(ConfirmationStatus.Busy, []);

    public static ConfirmationResult Refused(IReadOnlyList<AccountError> errors) =>
        new(ConfirmationStatus.RefusedPassword, errors);
}

public sealed class ConfirmAccount(
    IPendingRegistrationStore pendingRegistrations,
    IAccountDirectory accounts,
    IAccountPasswordPolicy passwords,
    IPasswordHashingGate hashing,
    IAccountCreator creator,
    TimeProvider clock)
{
    public async Task<ConfirmationResult> HandleAsync(
        string? token,
        string? password,
        CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(token, out var hash))
        {
            return ConfirmationResult.InvalidLink;
        }

        var pending = await pendingRegistrations.FindValidAsync(hash, clock.GetUtcNow(), cancellationToken);

        if (pending is null)
        {
            return ConfirmationResult.InvalidLink;
        }

        if (await accounts.ExistsAsync(pending.Email, cancellationToken))
        {
            await pendingRegistrations.TryConsumeAsync(hash, clock.GetUtcNow(), cancellationToken);
            return ConfirmationResult.InvalidLink;
        }

        var violations = passwords.Check(password);

        if (violations.Count > 0)
        {
            return ConfirmationResult.Refused(violations);
        }

        using var lease = await hashing.TryEnterAsync(cancellationToken);

        if (lease is null)
        {
            return ConfirmationResult.Busy;
        }

        var outcome = await creator.CreateConfirmedAsync(
            new ConfirmedAccount(pending.Email, password!, pending.GrantsAdministration),
            cancellation => pendingRegistrations.TryConsumeAsync(hash, clock.GetUtcNow(), cancellation),
            cancellationToken);

        return outcome.Succeeded ? ConfirmationResult.Confirmed : ConfirmationResult.InvalidLink;
    }
}
