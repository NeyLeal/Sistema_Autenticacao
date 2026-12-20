using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace Identity.IntegrationTests;

internal sealed class AbortObserver : IStartupFilter
{
    public string? Path { get; set; }

    public TaskCompletionSource Aborted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TaskCompletionSource<int> Completed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, following) =>
        {
            if (Path is null || context.Request.Path != Path)
            {
                await following(context);

                return;
            }

            Path = null;
            await using var registration = context.RequestAborted.Register(() => Aborted.TrySetResult());

            try
            {
                await following(context);
            }
            finally
            {
                Completed.TrySetResult(context.Response.StatusCode);
            }
        });
        next(app);
    };
}
