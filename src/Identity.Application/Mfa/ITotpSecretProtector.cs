namespace Identity.Application.Mfa;

public sealed record ProtectedSecret(byte[] Nonce, byte[] Ciphertext, byte[] Tag)
{
    public override string ToString() => nameof(ProtectedSecret);
}

public interface ITotpSecretProtector
{
    bool IsAvailable { get; }

    ProtectedSecret Protect(Guid accountId, byte[] secret);

    byte[]? Unprotect(Guid accountId, ProtectedSecret secret);
}
