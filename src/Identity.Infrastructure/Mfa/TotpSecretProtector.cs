using System.Security.Cryptography;
using Identity.Application.Mfa;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Mfa;

internal sealed class TotpSecretProtector(IOptions<MfaOptions> options) : ITotpSecretProtector
{
    private const int NonceLength = 12;
    private const int TagLength = 16;

    private readonly byte[]? key = options.Value.DecodeKey();

    public bool IsAvailable => key is not null;

    public ProtectedSecret Protect(Guid accountId, byte[] secret)
    {
        using var cipher = new AesGcm(RequireKey(), TagLength);
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var ciphertext = new byte[secret.Length];
        var tag = new byte[TagLength];
        cipher.Encrypt(nonce, secret, ciphertext, tag, accountId.ToByteArray());

        return new ProtectedSecret(nonce, ciphertext, tag);
    }

    public byte[]? Unprotect(Guid accountId, ProtectedSecret secret)
    {
        if (key is null || secret.Nonce.Length != NonceLength || secret.Tag.Length != TagLength)
        {
            return null;
        }

        using var cipher = new AesGcm(key, TagLength);
        var plain = new byte[secret.Ciphertext.Length];

        try
        {
            cipher.Decrypt(secret.Nonce, secret.Ciphertext, secret.Tag, plain, accountId.ToByteArray());
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }

        return plain;
    }

    private byte[] RequireKey() =>
        key ?? throw new InvalidOperationException("A chave de proteção do segundo fator não está configurada.");
}
