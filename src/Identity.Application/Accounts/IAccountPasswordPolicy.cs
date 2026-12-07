namespace Identity.Application.Accounts;

public interface IAccountPasswordPolicy
{
    IReadOnlyList<AccountError> Check(string? password);
}
