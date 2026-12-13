using Identity.Domain.Oidc;

namespace Identity.Application.Oidc;

public sealed record OidcKeySet(int? ProvisionedGeneration, IReadOnlyList<OidcKey> Keys);

public interface IOidcKeyStore
{
    Task<bool> AnyAsync(CancellationToken cancellationToken);

    Task<OidcKeySet> LoadAsync(CancellationToken cancellationToken);

    Task<bool> TryAddGenerationAsync(
        int? previousGeneration,
        IReadOnlyList<OidcKey> keys,
        CancellationToken cancellationToken);

    Task DiscardMaterialAsync(IReadOnlyCollection<Guid> ids, CancellationToken cancellationToken);

    Task ReplaceAllAsync(
        Func<OidcKeySet, IReadOnlyList<OidcKey>> createReplacements,
        DateTimeOffset now,
        CancellationToken cancellationToken);
}
