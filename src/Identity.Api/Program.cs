using Identity.Api.AccessControl;
using Identity.Api.Accounts;
using Identity.Api.Commands;
using Identity.Api.Limits;
using Identity.Api.Mfa;
using Identity.Api.Oidc;
using Identity.Api.Security;
using Identity.Api.Sessions;
using Identity.Infrastructure;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;

if (args is [InvitationCommand.Name, ..])
{
    return await InvitationCommand.RunAsync(args, Console.Out);
}

if (args is [ClientRegistrationCommand.Name, ..])
{
    return await ClientRegistrationCommand.RunAsync(args, Console.Out);
}

if (args is [EmergencyKeyRotationCommand.Name, ..])
{
    return await EmergencyKeyRotationCommand.RunAsync(args, Console.Out);
}

if (args is [AccessControlCommand.Name, ..])
{
    return await AccessControlCommand.RunAsync(args, Console.Out);
}

if (args is [MfaRecoveryCommand.Name, ..])
{
    return await MfaRecoveryCommand.RunAsync(args, Console.Out, Console.IsOutputRedirected);
}

var builder = WebApplication.CreateBuilder(args);

builder.Logging.AddFilter("OpenIddict", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);
builder.Services.AddSecurityHeaders();
builder.Services.AddProblemDetails();
builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddSessionKeys(builder.Configuration, builder.Environment);
builder.Services.AddSessionAuthentication();
builder.Services.AddOidcServer(builder.Configuration, builder.Environment);
builder.Services.AddSingleton<AccessDecisionGate>();
builder.Services.AddSingleton<MfaAccountLimit>();
builder.Services.AddSingleton<MfaThrottleAudit>();
PasskeyCeremony.AddPasskeys(builder.Services);
builder.Services.AddScoped<AccessClaims>();
builder.Services.AddOptions<AddressLimitOptions>()
    .Bind(builder.Configuration.GetSection(AddressLimitOptions.Section))
    .ValidateDataAnnotations()
    .ValidateOnStart();

var app = builder.Build();

app.UseExceptionHandler();
app.UseHttpsRedirection();
app.UseStatusCodePages();
app.UseMiddleware<AnonymousRequestLimitMiddleware>();
app.UseMiddleware<ConnectRequestMiddleware>();
app.UseMiddleware<OidcKeyGateMiddleware>();
app.Use(MfaAuditedRoute.AuthenticateAsync);
app.UseAuthentication();
app.Use(MfaAuditedRoute.RecordUnauthenticatedAsync);
app.UseAuthorization();

app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
app.MapHealthChecks("/health/ready", new HealthCheckOptions
{
    Predicate = check => check.Tags.Contains(DependencyInjection.ReadinessTag)
}).AllowAnonymous();
app.MapAccountEndpoints();
app.MapSessionEndpoints();
app.MapPendingEndpoints();
app.MapEnrollmentEndpoints();
app.MapFactorEndpoints();
app.MapOidcEndpoints();
app.MapAccessDecisionEndpoints();

await app.RunAsync();

return 0;
