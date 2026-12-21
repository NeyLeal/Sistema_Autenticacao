using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Mfa;

public sealed class MfaOptions
{
    public const string Section = "Mfa";
    public const int KeyLength = 32;

    public string? EncryptionKey { get; set; }

    public byte[]? DecodeKey()
    {
        if (string.IsNullOrWhiteSpace(EncryptionKey))
        {
            return null;
        }

        var buffer = new byte[EncryptionKey.Length];

        return Convert.TryFromBase64String(EncryptionKey, buffer, out var written) && written == KeyLength
            ? buffer[..written]
            : null;
    }
}

public sealed class MfaOptionsValidator : IValidateOptions<MfaOptions>
{
    public ValidateOptionsResult Validate(string? name, MfaOptions options) =>
        string.IsNullOrWhiteSpace(options.EncryptionKey) || options.DecodeKey() is not null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                "Configuração inválida: Mfa:EncryptionKey precisa ter 32 bytes codificados em base64.");
}
