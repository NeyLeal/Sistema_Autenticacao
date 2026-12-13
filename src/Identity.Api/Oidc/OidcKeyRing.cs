using System.Security.Cryptography;
using Identity.Application.Oidc;
using Identity.Domain.Oidc;
using Identity.Infrastructure.Oidc;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace Identity.Api.Oidc;

internal sealed record OidcKeySnapshot(
    string Signature,
    IReadOnlyList<SecurityKey> Signing,
    IReadOnlyList<SecurityKey> Encryption,
    bool IncludeCertificates);

internal sealed partial class OidcKeyRing(
    OidcSettings settings,
    IServiceScopeFactory scopes,
    TimeProvider clock,
    ILogger<OidcKeyRing> logger) : IOptionsChangeTokenSource<OpenIddictServerOptions>, IDisposable
{
    private const int Attempts = 6;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, RsaSecurityKey> _opened = new(StringComparer.Ordinal);
    private CancellationTokenSource _changed = new();
    private OidcKeySnapshot? _snapshot;

    public OidcKeySnapshot? Snapshot => Volatile.Read(ref _snapshot);

    public string Name => Options.DefaultName;

    public IChangeToken GetChangeToken() => new CancellationChangeToken(Volatile.Read(ref _changed).Token);

    public async Task<bool> RefreshAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);

        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var store = scope.ServiceProvider.GetRequiredService<IOidcKeyStore>();

            if (settings.MasterKey is null)
            {
                var managed = await store.AnyAsync(cancellationToken);

                if (managed)
                {
                    LogUnavailable(logger, "chave_mestra_ausente");
                }

                return !managed;
            }

            return await SynchronizeAsync(
                store,
                new OidcKeyProtector(settings.MasterKey, settings.Issuer),
                cancellationToken);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            LogUnavailable(logger, exception.GetType().Name);
            return false;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _gate.Dispose();
        _changed.Dispose();
    }

    private async Task<bool> SynchronizeAsync(
        IOidcKeyStore store,
        OidcKeyProtector protector,
        CancellationToken cancellationToken)
    {
        var coherent = true;

        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var now = clock.GetUtcNow();
            var set = await store.LoadAsync(cancellationToken);
            var keys = set.Keys;
            coherent = KeyRotationPolicy.IsCoherent(set.ProvisionedGeneration, keys);

            if (!coherent)
            {
                continue;
            }

            var signingPlan = KeyRotationPolicy.Evaluate(keys, OidcKeyPurpose.Signing, now);
            var encryptionPlan = KeyRotationPolicy.Evaluate(keys, OidcKeyPurpose.Encryption, now);
            coherent = signingPlan.Consistent && encryptionPlan.Consistent;

            if (!coherent)
            {
                continue;
            }

            var signing = Open(protector, signingPlan.Usable);
            var encryption = Open(protector, encryptionPlan.Usable);

            if (signingPlan.NextActivation is { } activation)
            {
                var generation = KeyRotationPolicy.NextGeneration(set.ProvisionedGeneration, keys);
                OidcKey[] next =
                [
                    .. Enum.GetValues<OidcKeyPurpose>().Select(purpose =>
                        protector.Create(purpose, generation, now, activation, emergency: false))
                ];

                if (await store.TryAddGenerationAsync(set.ProvisionedGeneration, next, cancellationToken))
                {
                    foreach (var key in next)
                    {
                        LogRotation(logger, key.Purpose, key.Generation, key.Id);
                    }
                }

                continue;
            }

            var retired = signingPlan.Retired.Concat(encryptionPlan.Retired)
                .Where(key => key.HasMaterial)
                .Select(key => key.Id)
                .ToArray();

            if (retired.Length > 0)
            {
                await store.DiscardMaterialAsync(retired, cancellationToken);
            }

            Publish(signing, encryption, IncludesCertificates(keys, now));
            return true;
        }

        LogUnavailable(logger, coherent ? "conjunto_instavel" : "conjunto_inconsistente");
        return false;
    }

    private bool IncludesCertificates(IReadOnlyList<OidcKey> keys, DateTimeOffset now) =>
        settings.Signing is not null
        && settings.Encryption is not null
        && !keys.Any(key => key.Emergency)
        && now < keys.Min(key => key.ActivatesAt) + KeyRotationPolicy.Retention;

    private List<SecurityKey> Open(OidcKeyProtector protector, IReadOnlyList<OidcKey> keys)
    {
        var opened = new List<SecurityKey>();

        foreach (var key in keys)
        {
            var version = string.Join(
                '|',
                key.Id,
                key.Purpose,
                key.Generation,
                key.ActivatesAt.UtcTicks,
                key.Emergency,
                Convert.ToHexString(SHA256.HashData([.. key.Nonce!, .. key.Ciphertext!, .. key.Tag!])));

            if (!_opened.TryGetValue(version, out var security))
            {
                security = new RsaSecurityKey(protector.Open(key)) { KeyId = key.Id.ToString("N") };
                _opened[version] = security;
            }

            opened.Add(security);
        }

        return opened;
    }

    private void Publish(List<SecurityKey> signing, List<SecurityKey> encryption, bool includeCertificates)
    {
        var signature = string.Join(
            ',',
            signing.Concat(encryption).Select(key => key.KeyId).Append(includeCertificates ? "certificados" : string.Empty));

        if (_snapshot?.Signature == signature)
        {
            return;
        }

        Volatile.Write(ref _snapshot, new OidcKeySnapshot(signature, signing, encryption, includeCertificates));

        foreach (var stale in _opened.Where(entry => !signing.Contains(entry.Value) && !encryption.Contains(entry.Value)).ToArray())
        {
            _opened.Remove(stale.Key);
        }

        var previous = Interlocked.Exchange(ref _changed, new CancellationTokenSource());
        previous.Cancel();
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Rotação de chaves OIDC: finalidade {Purpose}, geração {Generation}, chave {KeyId}")]
    private static partial void LogRotation(ILogger logger, OidcKeyPurpose purpose, int generation, Guid keyId);

    [LoggerMessage(Level = LogLevel.Error, Message = "Chaves OIDC indisponíveis: {Reason}")]
    private static partial void LogUnavailable(ILogger logger, string reason);
}
