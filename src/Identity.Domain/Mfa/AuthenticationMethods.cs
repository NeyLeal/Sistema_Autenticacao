namespace Identity.Domain.Mfa;

[Flags]
public enum AuthenticationMethods
{
    None = 0,
    PasswordProof = 1,
    Totp = 2,
    Passkey = 4,
    RecoveryCode = 8
}

public static class SecondFactorPolicy
{
    private const AuthenticationMethods SecondFactors =
        AuthenticationMethods.Totp | AuthenticationMethods.Passkey | AuthenticationMethods.RecoveryCode;

    public static bool IsRequired(bool administrator, bool hasFactor, bool recoveryPending) =>
        administrator || hasFactor || recoveryPending;

    public static bool IsSatisfied(AuthenticationMethods methods, bool required) =>
        !required || (methods & SecondFactors) != 0;

    public static string[] References(AuthenticationMethods methods)
    {
        var references = new List<string>();

        if (methods.HasFlag(AuthenticationMethods.PasswordProof))
        {
            references.Add("pwd");
        }

        if (methods.HasFlag(AuthenticationMethods.Totp))
        {
            references.Add("otp");
        }

        if (methods.HasFlag(AuthenticationMethods.Passkey))
        {
            references.Add("swk");
            references.Add("user");
        }

        if (methods.HasFlag(AuthenticationMethods.RecoveryCode))
        {
            references.Add("recovery_code");
        }

        if ((methods & SecondFactors) != 0)
        {
            references.Add("mfa");
        }

        return [.. references];
    }
}
