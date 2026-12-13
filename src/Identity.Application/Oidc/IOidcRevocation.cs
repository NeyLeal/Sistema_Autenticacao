namespace Identity.Application.Oidc;

public interface IOidcRevocation
{
    Task RevokeAuthorizationAsync(Guid authorizationId, CancellationToken cancellationToken);
}
