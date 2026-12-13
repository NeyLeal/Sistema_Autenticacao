namespace Identity.Application.Oidc;

public interface IOidcKeyGate
{
    Task<IAsyncDisposable> EnterAsync(CancellationToken cancellationToken);
}
