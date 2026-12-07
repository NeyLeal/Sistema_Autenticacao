using Identity.Api.Accounts;
using Identity.Api.Commands;
using Identity.Api.Limits;
using Identity.Api.Security;
using Identity.Infrastructure;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;

if (args is [InvitationCommand.Name, ..])
{
    return await InvitationCommand.RunAsync(args, Console.Out);
}

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);
builder.Services.AddSecurityHeaders();
builder.Services.AddProblemDetails();
builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddOptions<AddressLimitOptions>()
    .Bind(builder.Configuration.GetSection(AddressLimitOptions.Section))
    .ValidateDataAnnotations()
    .ValidateOnStart();

var app = builder.Build();

app.UseExceptionHandler();
app.UseHttpsRedirection();
app.UseStatusCodePages();
app.UseMiddleware<AnonymousRequestLimitMiddleware>();

app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
app.MapHealthChecks("/health/ready", new HealthCheckOptions
{
    Predicate = check => check.Tags.Contains(DependencyInjection.ReadinessTag)
});
app.MapAccountEndpoints();

await app.RunAsync();

return 0;
