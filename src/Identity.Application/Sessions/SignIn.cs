using Identity.Application.Accounts;
using Identity.Application.Mfa;
using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
using Identity.Domain.Passwords;
using Identity.Domain.Security;
using Identity.Domain.Sessions;

namespace Identity.Application.Sessions;

public enum SignInStatus
{
    SignedIn,
    SecondFactorRequired,
    InvalidCredentials,
    Busy
}

public sealed record SignInResult(SignInStatus Status, string? SessionToken)
{
    public MfaChallengePurpose Stage { get; init; }

    public IReadOnlyList<string> Methods { get; init; } = [];

    public static SignInResult InvalidCredentials { get; } = new(SignInStatus.InvalidCredentials, null);

    public static SignInResult Busy { get; } = new(SignInStatus.Busy, null);

    public static SignInResult SignedIn(string sessionToken) => new(SignInStatus.SignedIn, sessionToken);

    public override string ToString() => Status.ToString();
}

public sealed class SignIn(
    ISignInStore accounts,
    IMfaStore factors,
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

        if (await factors.FindAccountAsync(candidate.AccountId, cancellationToken)
            is { RequiresSecondFactor: true } account)
        {
            return await RequireSecondFactorAsync(
                account, verification, token, hash!, replaced, cancellationToken);
        }

        var opening = new SessionOpening(
            AccountSession.Open(hash!, candidate.AccountId, clock.GetUtcNow()),
            verification.VerifiedHash,
            verification.UpgradedHash,
            replaced);

        return await accounts.TryOpenSessionAsync(opening, cancellationToken) switch
        {
            SessionOpeningResult.Opened => SignInResult.SignedIn(token),
            SessionOpeningResult.SecondFactorRequired
                when await factors.FindAccountAsync(candidate.AccountId, cancellationToken)
                    is { RequiresSecondFactor: true } current =>
                await RequireSecondFactorAsync(current, verification, token, hash!, replaced, cancellationToken),
            _ => SignInResult.InvalidCredentials
        };
    }

    private async Task<SignInResult> RequireSecondFactorAsync(
        MfaAccount account,
        Verification verification,
        string token,
        byte[] hash,
        byte[]? replaced,
        CancellationToken cancellationToken)
    {
        var stage = account.RecoveryPending
            ? MfaChallengePurpose.Recovery
            : account.HasFactor ? MfaChallengePurpose.SecondFactor : MfaChallengePurpose.Enrollment;
        var opening = new PendingOpening(
            MfaChallenge.Pending(hash, account.AccountId, stage, account.SecurityStamp, clock.GetUtcNow()),
            verification.VerifiedHash!,
            verification.UpgradedHash,
            replaced);

        if (!await accounts.TryOpenPendingAsync(opening, cancellationToken))
        {
            return SignInResult.InvalidCredentials;
        }

        var methods = new List<string>();

        if (stage == MfaChallengePurpose.SecondFactor)
        {
            if (account.HasTotp)
            {
                methods.Add("totp");
            }

            if (account.Passkeys > 0)
            {
                methods.Add("passkey");
            }

            methods.Add("codigo_recuperacao");
        }

        return new SignInResult(SignInStatus.SecondFactorRequired, token) { Stage = stage, Methods = methods };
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
