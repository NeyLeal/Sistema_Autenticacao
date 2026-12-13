using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Api.Oidc;

internal static class OidcAlgorithms
{
    public const string Signature = SecurityAlgorithms.RsaSha256;
    public const string KeyWrap = SecurityAlgorithms.RsaOAEP;
    public const string Content = SecurityAlgorithms.Aes256CbcHmacSha512;

    public static bool IsAllowed(
        string algorithm,
        SecurityKey key,
        SecurityToken token,
        TokenValidationParameters parameters) =>
        token is JsonWebToken jwt
        && (string.IsNullOrEmpty(jwt.Enc)
            ? algorithm == Signature
            : algorithm == Content && jwt.Alg == KeyWrap);
}
