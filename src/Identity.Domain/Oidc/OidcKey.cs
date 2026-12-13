namespace Identity.Domain.Oidc;

public enum OidcKeyPurpose
{
    Signing = 1,
    Encryption = 2
}

public sealed record ProtectedKeyMaterial(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

public sealed class OidcKey
{
    private OidcKey()
    {
    }

    public OidcKey(
        Guid id,
        OidcKeyPurpose purpose,
        int generation,
        DateTimeOffset createdAt,
        DateTimeOffset activatesAt,
        bool emergency)
    {
        Id = id;
        Purpose = purpose;
        Generation = generation;
        CreatedAt = createdAt;
        ActivatesAt = activatesAt;
        Emergency = emergency;
    }

    public Guid Id { get; private set; }

    public OidcKeyPurpose Purpose { get; private set; }

    public int Generation { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ActivatesAt { get; private set; }

    public bool Emergency { get; private set; }

    public DateTimeOffset? RevokedAt { get; private set; }

    public byte[]? Nonce { get; private set; }

    public byte[]? Ciphertext { get; private set; }

    public byte[]? Tag { get; private set; }

    public bool HasMaterial => Nonce is not null && Ciphertext is not null && Tag is not null;

    public void Protect(ProtectedKeyMaterial material)
    {
        Nonce = material.Nonce;
        Ciphertext = material.Ciphertext;
        Tag = material.Tag;
    }
}
