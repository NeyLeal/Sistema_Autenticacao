namespace Identity.Application.Accounts;

public enum PasswordCheck
{
    Failed,
    Succeeded,
    SucceededWithOutdatedHash
}

public interface IPasswordVerifier
{
    PasswordCheck Verify(string? storedHash, string password);

    string Hash(string password);
}
