using Identity.Application.Accounts;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Passwords;

public sealed class PasswordHashingGate : IPasswordHashingGate, IDisposable
{
    private readonly PasswordHashingOptions _options;
    private readonly SemaphoreSlim _slots;
    private int _admitted;

    public PasswordHashingGate(IOptions<PasswordHashingOptions> options)
    {
        _options = options.Value;
        _slots = new SemaphoreSlim(_options.MaximumConcurrency, _options.MaximumConcurrency);
    }

    public async Task<IDisposable?> TryEnterAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _admitted) > _options.MaximumConcurrency + _options.QueueLimit)
        {
            Interlocked.Decrement(ref _admitted);
            return null;
        }

        var entered = false;

        try
        {
            entered = await _slots.WaitAsync(_options.MaximumWaitMilliseconds, cancellationToken);
        }
        finally
        {
            if (!entered)
            {
                Interlocked.Decrement(ref _admitted);
            }
        }

        return entered ? new Lease(this) : null;
    }

    public void Dispose() => _slots.Dispose();

    private void Leave()
    {
        _slots.Release();
        Interlocked.Decrement(ref _admitted);
    }

    private sealed class Lease(PasswordHashingGate gate) : IDisposable
    {
        private PasswordHashingGate? _gate = gate;

        public void Dispose() => Interlocked.Exchange(ref _gate, null)?.Leave();
    }
}
