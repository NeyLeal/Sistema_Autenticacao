using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace Identity.Api.Oidc;

internal sealed class OidcKeyOptions(OidcSettings settings, OidcKeyRing ring)
    : IConfigureOptions<OpenIddictServerOptions>, IPostConfigureOptions<OpenIddictServerOptions>
{
    private static readonly Lazy<RsaSecurityKey> Placeholder = new(
        () => new RsaSecurityKey(RSA.Create(2048)) { KeyId = Guid.NewGuid().ToString("N") });

    public void Configure(OpenIddictServerOptions options)
    {
        var snapshot = ring.Snapshot;

        if (snapshot is null)
        {
            options.SigningCredentials.Add(Signing(Placeholder.Value));
            options.EncryptionCredentials.Add(Encryption(Placeholder.Value));
            return;
        }

        foreach (var key in snapshot.Signing)
        {
            options.SigningCredentials.Add(Signing(key));
        }

        foreach (var key in snapshot.Encryption)
        {
            options.EncryptionCredentials.Add(Encryption(key));
        }

        if (snapshot.IncludeCertificates)
        {
            options.SigningCredentials.Add(Signing(new X509SecurityKey(settings.Signing!)));
            options.EncryptionCredentials.Add(Encryption(new X509SecurityKey(settings.Encryption!)));
        }
    }

    public void PostConfigure(string? name, OpenIddictServerOptions options)
    {
        if (ring.Snapshot is not { } snapshot)
        {
            return;
        }

        MoveFirst(options.SigningCredentials, credentials => credentials.Key == snapshot.Signing[0]);
        MoveFirst(options.EncryptionCredentials, credentials => credentials.Key == snapshot.Encryption[0]);
    }

    private static void MoveFirst<T>(List<T> items, Predicate<T> match)
    {
        var index = items.FindIndex(match);

        if (index > 0)
        {
            var item = items[index];
            items.RemoveAt(index);
            items.Insert(0, item);
        }
    }

    private static SigningCredentials Signing(SecurityKey key) => new(key, OidcAlgorithms.Signature);

    private static EncryptingCredentials Encryption(SecurityKey key) =>
        new(key, OidcAlgorithms.KeyWrap, OidcAlgorithms.Content);
}
