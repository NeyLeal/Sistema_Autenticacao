using Identity.Domain.Mfa;

namespace Identity.Application.Oidc;

public sealed record OidcAccount(Guid PersonId, string Email, bool EmailVerified, string SecurityStamp)
{
    public override string ToString() => nameof(OidcAccount);
}

public sealed record OidcSession(OidcAccount Account, DateTimeOffset AuthenticatedAt, AuthenticationMethods Methods)
{
    public override string ToString() => nameof(OidcSession);
}

public interface IOidcAccounts
{
    Task<OidcSession?> FindBySessionAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task<Guid?> FindSessionPersonAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken);

    Task<OidcAccount?> FindEligibleAsync(Guid personId, DateTimeOffset now, CancellationToken cancellationToken);

    Task<bool> SatisfiesSecondFactorAsync(
        Guid personId,
        AuthenticationMethods methods,
        CancellationToken cancellationToken);
}
