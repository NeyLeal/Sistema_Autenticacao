using Identity.Application.Accounts;
using Identity.Application.Registrations;
using Identity.Domain.Registrations;

namespace Identity.UnitTests;

public sealed class ConfirmAccountTests
{
    [Theory]
    [InlineData("short", 0)]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1)]
    public async Task InvalidToken_NeverReachesHashing(string token, int lookups)
    {
        var fakes = new Fakes();
        var handler = new ConfirmAccount(fakes, fakes, fakes, fakes, fakes, TimeProvider.System);

        var result = await handler.HandleAsync(token, "Cavalo-Bateria-Grampo", TestContext.Current.CancellationToken);

        Assert.Equal(ConfirmationStatus.InvalidLink, result.Status);
        Assert.Equal(lookups, fakes.Lookups);
        Assert.Equal(0, fakes.GateEntries);
        Assert.Equal(0, fakes.Creations);
    }

    private sealed class Fakes
        : IPendingRegistrationStore, IAccountDirectory, IAccountPasswordPolicy, IPasswordHashingGate, IAccountCreator
    {
        public int Lookups { get; private set; }

        public int GateEntries { get; private set; }

        public int Creations { get; private set; }

        public Task<PendingRegistration?> FindValidAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken)
        {
            Lookups++;
            return Task.FromResult<PendingRegistration?>(null);
        }

        public Task<bool> HasValidInvitationAsync(string email, DateTimeOffset now, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task<bool> TryReplaceAsync(PendingRegistration pending, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task<bool> TryConsumeAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken) =>
            Task.FromResult(0);

        public Task<bool> ExistsAsync(string email, CancellationToken cancellationToken) => Task.FromResult(false);

        public IReadOnlyList<AccountError> Check(string? password) => [];

        public Task<IDisposable?> TryEnterAsync(CancellationToken cancellationToken)
        {
            GateEntries++;
            return Task.FromResult<IDisposable?>(null);
        }

        public Task<AccountCreationResult> CreateAsync(string? email, string? password, CancellationToken cancellationToken)
        {
            Creations++;
            return Task.FromResult(AccountCreationResult.Failure(AccountError.Rejected));
        }

        public Task<AccountCreationResult> CreateConfirmedAsync(
            ConfirmedAccount account,
            Func<CancellationToken, Task<bool>> claim,
            CancellationToken cancellationToken)
        {
            Creations++;
            return Task.FromResult(AccountCreationResult.Failure(AccountError.Rejected));
        }
    }
}
