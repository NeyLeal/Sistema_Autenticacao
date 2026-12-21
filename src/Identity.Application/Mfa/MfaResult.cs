namespace Identity.Application.Mfa;

public enum MfaStatus
{
    Done,
    InvalidCredentials,
    ReauthenticationRequired,
    AlreadyEnrolled,
    LastFactor,
    Rejected,
    NotFound,
    Unavailable
}

public sealed record MfaResult(MfaStatus Status)
{
    public string? Token { get; init; }

    public IReadOnlyList<string>? RecoveryCodes { get; init; }

    public static MfaResult Done { get; } = new(MfaStatus.Done);

    public static MfaResult InvalidCredentials { get; } = new(MfaStatus.InvalidCredentials);

    public static implicit operator MfaResult(MfaStatus status) => new(status);

    public override string ToString() => Status.ToString();
}
