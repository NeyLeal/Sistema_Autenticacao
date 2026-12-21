using Identity.Application.Sessions;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

internal sealed class PausingSessionStore(ISessionStore inner, MfaFaults faults) : ISessionStore
{
    public static Action<IServiceCollection> Install(MfaFaults faults) => services =>
    {
        var original = services.Last(descriptor => descriptor.ServiceType == typeof(ISessionStore));
        services.Remove(original);
        services.AddScoped<ISessionStore>(provider => new PausingSessionStore(
            (ISessionStore)ActivatorUtilities.CreateInstance(provider, original.ImplementationType!),
            faults));
    };

    public Task<SignedInAccount?> UseAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken) =>
        faults.PausedMethod == nameof(UseAsync)
            ? faults.PauseAsync(() => inner.UseAsync(tokenHash, now, cancellationToken))
            : inner.UseAsync(tokenHash, now, cancellationToken);

    public Task EndAsync(byte[] tokenHash, CancellationToken cancellationToken) =>
        inner.EndAsync(tokenHash, cancellationToken);

    public Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken) =>
        inner.DeleteExpiredAsync(now, cancellationToken);
}
