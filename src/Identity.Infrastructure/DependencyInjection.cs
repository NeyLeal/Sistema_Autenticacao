using Identity.Application.Accounts;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Passwords;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Identity.Infrastructure;

public static class DependencyInjection
{
    public const string ReadinessTag = "ready";

    private const string ConnectionStringName = "Identity";
    private const string DatabaseCheckName = "database";
    private static readonly TimeSpan DatabaseCheckTimeout = TimeSpan.FromSeconds(5);

    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString(ConnectionStringName);

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException($"Configuração obrigatória ausente: ConnectionStrings:{ConnectionStringName}");
        }

        services.AddDbContext<AuthDbContext>(options => options.UseAuthDatabase(connectionString));
        services.AddAccounts();
        services.AddHealthChecks().AddDbContextCheck<AuthDbContext>(DatabaseCheckName, tags: [ReadinessTag]);
        services.Configure<HealthCheckServiceOptions>(options =>
        {
            foreach (var registration in options.Registrations.Where(check => check.Name == DatabaseCheckName))
            {
                registration.Timeout = DatabaseCheckTimeout;
            }
        });

        return services;
    }

    public static IServiceCollection AddAccounts(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<CommonPasswords>();
        services.AddScoped<IPasswordHasher<Account>, Argon2idPasswordHasher>();
        services.AddScoped<IPasswordValidator<Account>, AccountPasswordValidator>();
        services
            .AddIdentityCore<Account>(options =>
            {
                options.User.RequireUniqueEmail = true;
                options.User.AllowedUserNameCharacters = string.Empty;
                options.Lockout.AllowedForNewUsers = true;
            })
            .AddEntityFrameworkStores<AuthDbContext>();
        services.AddScoped<IAccountCreator, AccountCreator>();

        return services;
    }
}
