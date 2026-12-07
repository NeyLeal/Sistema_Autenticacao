namespace Identity.Application.Accounts;

public interface IAccountDirectory
{
    Task<bool> ExistsAsync(string email, CancellationToken cancellationToken);
}
