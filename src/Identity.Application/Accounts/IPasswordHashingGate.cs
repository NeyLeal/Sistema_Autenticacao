namespace Identity.Application.Accounts;

public interface IPasswordHashingGate
{
    Task<IDisposable?> TryEnterAsync(CancellationToken cancellationToken);
}
