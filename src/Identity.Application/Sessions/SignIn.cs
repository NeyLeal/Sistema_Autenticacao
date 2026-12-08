using Identity.Application.Accounts;
using Identity.Domain.Accounts;
using Identity.Domain.Passwords;
using Identity.Domain.Security;
using Identity.Domain.Sessions;

namespace Identity.Application.Sessions;

public enum SignInStatus
{
    SignedIn,
    InvalidCredentials,
    Busy
}

public sealed record SignInResult(SignInStatus Status, string? SessionToken)
{
    public static SignInResult InvalidCredentials { get; } = new(SignInStatus.InvalidCredentials, null);

    public static SignInResult Busy { get; } = new(SignInStatus.Busy, null);

    public static SignInResult SignedIn(string sessionToken) => new(SignInStatus.SignedIn, sessionToken);

    public override string ToString() => Status.ToString();
}

public sealed class SignIn(
    ISignInStore accounts,
    IPasswordVerifier passwords,
    IPasswordHashingGate hashing,
    TimeProvider clock)
{
    private sealed record Verification(PasswordCheck Check, string? VerifiedHash, string? UpgradedHash);

    public async Task<SignInResult> HandleAsync(
        string? email,
        string? password,
        string? replacedSessionToken,
        CancellationToken cancellationToken)
    {
        if (!PasswordRules.TryNormalize(password, out _))
        {
            return SignInResult.InvalidCredentials;
        }

        var candidate = EmailAddress.TryNormalize(email, out var address)
            ? await accounts.FindAsync(address, cancellationToken)
            : null;
        var verification = await VerifyAsync(candidate, password!, cancellationToken);

        if (verification is null)
        {
            return SignInResult.Busy;
        }

        if (verification.Check == PasswordCheck.Failed || candidate is null || verification.VerifiedHash is null)
        {
            return SignInResult.InvalidCredentials;
        }

        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);
        OpaqueToken.TryHash(replacedSessionToken, out var replaced);
        var opening = new SessionOpening(
            AccountSession.Open(hash!, candidate.AccountId, clock.GetUtcNow()),
            verification.VerifiedHash,
            verification.UpgradedHash,
            replaced);

        return await accounts.TryOpenSessionAsync(opening, cancellationToken)
            ? SignInResult.SignedIn(token)
            : SignInResult.InvalidCredentials;
    }

    private async Task<Verification?> VerifyAsync(
        SignInCandidate? candidate,
        string password,
        CancellationToken cancellationToken)
    {
        using var lease = await hashing.TryEnterAsync(cancellationToken);

        if (lease is null)
        {
            return null;
        }

        var reserved = await accounts.TryReserveAttemptAsync(
            candidate?.AccountId ?? Guid.Empty,
            clock.GetUtcNow(),
            cancellationToken);
        var storedHash = reserved ? candidate?.PasswordHash : null;
        var check = passwords.Verify(storedHash, password);
        var upgradedHash = check == PasswordCheck.SucceededWithOutdatedHash ? passwords.Hash(password) : null;

        return new Verification(check, storedHash, upgradedHash);
    }
}
