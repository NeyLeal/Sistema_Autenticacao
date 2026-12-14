namespace Identity.Api.AccessControl;

internal sealed class AccessDecisionGate : IDisposable
{
    public const int ConcurrentDecisions = 32;

    private readonly SemaphoreSlim _slots = new(ConcurrentDecisions, ConcurrentDecisions);

    public bool TryEnter() => _slots.Wait(TimeSpan.Zero);

    public void Exit() => _slots.Release();

    public void Dispose() => _slots.Dispose();
}
