using Identity.Domain.Mfa;

namespace Identity.Application.Mfa;

internal sealed class MfaOperationAudit(
    IMfaStore store,
    TimeProvider clock,
    MfaAuditAction action,
    Guid? correlation = null,
    Guid? recoveryId = null)
{
    public static readonly TimeSpan WriteDeadline = TimeSpan.FromSeconds(5);

    public Guid Correlation { get; } = correlation ?? Guid.CreateVersion7(clock.GetUtcNow());

    public Guid? RecoveryId { get; private set; } = recoveryId;

    public Task StartAsync(Guid? accountId = null)
    {
        if (action == MfaAuditAction.RecoveryStarted && accountId is not null)
        {
            RecoveryId = Correlation;
        }

        return WriteAsync(MfaAuditResult.Started);
    }

    public Task AppliedAsync() => WriteAsync(MfaAuditResult.Applied);

    public Task RefusedAsync() => WriteAsync(MfaAuditResult.Refused);

    public Task AttemptRefusedAsync() => WriteAsync(MfaAuditResult.AttemptRefused);

    public async Task RefuseUnstartedOnceAsync()
    {
        using var deadline = new CancellationTokenSource(WriteDeadline);
        await store.RecordAsync(UnstartedRefusal(), deadline.Token);
    }

    public async Task RefuseUnstartedAsync()
    {
        var batch = UnstartedRefusal();
        using var deadline = new CancellationTokenSource(WriteDeadline);

        try
        {
            await store.RecordAsync(batch, deadline.Token);
        }
        catch (Exception) when (!deadline.IsCancellationRequested)
        {
            await store.RecordAsync(batch, deadline.Token);
        }
    }

    public async Task<T> GuardAsync<T>(Func<Task<T>> operation)
    {
        try
        {
            return await operation();
        }
        catch (Exception)
        {
            await RefusedAsync();
            throw;
        }
    }

    private MfaAuditEvent[] UnstartedRefusal() =>
        [.. Events(MfaAuditResult.Started), .. Events(MfaAuditResult.Refused)];

    private async Task WriteAsync(MfaAuditResult result)
    {
        using var deadline = new CancellationTokenSource(WriteDeadline);
        await store.RecordAsync([.. Events(result)], deadline.Token);
    }

    private IEnumerable<MfaAuditEvent> Events(MfaAuditResult result)
    {
        yield return Event(action, result);

        if (RecoveryId is not null && action is MfaAuditAction.TotpAdded or MfaAuditAction.PasskeyAdded)
        {
            yield return Event(MfaAuditAction.RecoveryCompleted, result);
        }
    }

    private MfaAuditEvent Event(MfaAuditAction eventAction, MfaAuditResult result)
    {
        var now = clock.GetUtcNow();

        return new MfaAuditEvent(Guid.CreateVersion7(now), now, eventAction, result, Correlation, RecoveryId);
    }
}
