using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Identity.Domain.Oidc;

namespace Identity.Infrastructure.Oidc;

public sealed class OidcKeyProtector(byte[] masterKey, Uri issuer)
{
    public const int MasterKeyBytes = 32;
    public const int RsaKeyBits = 3072;

    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    public OidcKey Create(
        OidcKeyPurpose purpose,
        int generation,
        DateTimeOffset now,
        DateTimeOffset activatesAt,
        bool emergency)
    {
        var key = new OidcKey(Guid.CreateVersion7(), purpose, generation, now, activatesAt, emergency);
        using var rsa = RSA.Create(RsaKeyBits);
        var plain = rsa.ExportPkcs8PrivateKey();

        try
        {
            var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
            var ciphertext = new byte[plain.Length];
            var tag = new byte[TagBytes];
            using var cipher = new AesGcm(masterKey, TagBytes);
            cipher.Encrypt(nonce, plain, ciphertext, tag, Binding(key));
            key.Protect(new ProtectedKeyMaterial(nonce, ciphertext, tag));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        return key;
    }

    public RSA Open(OidcKey key)
    {
        if (!key.HasMaterial)
        {
            throw new CryptographicException("Material de chave ausente.");
        }

        var plain = new byte[key.Ciphertext!.Length];

        try
        {
            using var cipher = new AesGcm(masterKey, TagBytes);
            cipher.Decrypt(key.Nonce!, key.Ciphertext, key.Tag!, plain, Binding(key));
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(plain, out _);

            return rsa;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private byte[] Binding(OidcKey key) => Encoding.UTF8.GetBytes(string.Join(
        '|',
        issuer.AbsoluteUri,
        key.Id.ToString("N"),
        ((int)key.Purpose).ToString(CultureInfo.InvariantCulture),
        key.Generation.ToString(CultureInfo.InvariantCulture),
        key.ActivatesAt.UtcTicks.ToString(CultureInfo.InvariantCulture),
        key.Emergency ? "1" : "0"));
}
