using System.Reflection;
using System.Runtime.ExceptionServices;
using Identity.Application.Mfa;
using Identity.Domain.Mfa;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class MfaFaults
{
    public bool FailTotpReplacement { get; set; }

    public bool FailPasskeyAddition { get; set; }

    public int HiddenTotpReads { get; set; }

    public int LostAuditConfirmations { get; set; }

    private int _auditWrites;

    public int AuditWrites => Volatile.Read(ref _auditWrites);

    public void CountAuditWrite() => Interlocked.Increment(ref _auditWrites);

    public bool FailRecoveryCorrelationReads { get; set; }

    public Action? BeforeAccountTransaction { get; set; }

    public string? PausedMethod { get; set; }

    public TaskCompletionSource Paused { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public async Task<T> PauseAsync<T>(Func<Task<T>> next)
    {
        await HoldAsync();

        return await next();
    }

    public async Task PauseAsync(Func<Task> next)
    {
        await HoldAsync();
        await next();
    }

    private async Task HoldAsync()
    {
        PausedMethod = null;
        Paused.TrySetResult();
        await Resume.Task.WaitAsync(TimeSpan.FromSeconds(30));
    }
}

public class FaultyMfaStore : DispatchProxy
{
    public IMfaStore Inner { get; set; } = null!;

    public MfaFaults Faults { get; set; } = null!;

    public static Action<IServiceCollection> Install(MfaFaults faults) => services =>
    {
        var original = services.Last(descriptor => descriptor.ServiceType == typeof(IMfaStore));
        services.Remove(original);
        services.AddScoped<IMfaStore>(provider =>
        {
            var inner = (IMfaStore)ActivatorUtilities.CreateInstance(provider, original.ImplementationType!);
            var proxy = Create<IMfaStore, FaultyMfaStore>();
            var faulty = (FaultyMfaStore)(object)proxy;
            faulty.Inner = inner;
            faulty.Faults = faults;

            return proxy;
        });
    };

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var method = targetMethod!;

        if (method.Name == nameof(IMfaStore.ReplaceTotpAsync) && Faults.FailTotpReplacement)
        {
            throw new InvalidOperationException("Falha injetada no teste.");
        }

        if (method.Name == nameof(IMfaStore.AddPasskeyAsync) && Faults.FailPasskeyAddition)
        {
            throw new InvalidOperationException("Falha injetada no teste.");
        }

        if (method.Name == nameof(IMfaStore.FindTotpAsync) && Faults.HiddenTotpReads > 0)
        {
            Faults.HiddenTotpReads--;

            return Task.FromResult<TotpFactor?>(null);
        }

        if (method.Name == nameof(IMfaStore.RecordAsync))
        {
            Faults.CountAuditWrite();
        }

        if (method.Name == nameof(IMfaStore.FindRedeemableRecoveryCorrelationAsync)
            && Faults.FailRecoveryCorrelationReads)
        {
            Faults.FailRecoveryCorrelationReads = false;

            throw new InvalidOperationException("Falha injetada no teste.");
        }

        if (method.Name == nameof(IMfaStore.RecordAsync) && Faults.LostAuditConfirmations > 0)
        {
            Faults.LostAuditConfirmations--;

            return LoseConfirmationAsync((Task)method.Invoke(Inner, args)!);
        }

        if (method.Name == nameof(IMfaStore.InAccountTransactionAsync))
        {
            Faults.BeforeAccountTransaction?.Invoke();
        }

        if (method.Name == Faults.PausedMethod)
        {
            if (!method.ReturnType.IsGenericType)
            {
                return Faults.PauseAsync(() => (Task)method.Invoke(Inner, args)!);
            }

            return typeof(FaultyMfaStore)
                .GetMethod(nameof(PauseResult), BindingFlags.Instance | BindingFlags.NonPublic)!
                .MakeGenericMethod(method.ReturnType.GetGenericArguments())
                .Invoke(this, [method, args]);
        }

        try
        {
            return method.Invoke(Inner, args);
        }
        catch (TargetInvocationException exception)
        {
            ExceptionDispatchInfo.Capture(exception.InnerException!).Throw();

            throw;
        }
    }
    private static async Task LoseConfirmationAsync(Task write)
    {
        await write;

        throw new TimeoutException("Falha injetada no teste.");
    }

    private Task<T> PauseResult<T>(MethodInfo method, object?[]? args) =>
        Faults.PauseAsync(() => (Task<T>)method.Invoke(Inner, args)!);
}
