using Identity.Application.Accounts;
using Identity.Application.Email;
using Identity.Application.Limits;
using Identity.Application.Registrations;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Email;
using Identity.Infrastructure.Passwords;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.Registrations;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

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
        services.AddRegistrations(configuration);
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
        services.AddScoped<IAccountDirectory, AccountDirectory>();
        services.AddSingleton<IAccountPasswordPolicy, AccountPasswordPolicy>();

        return services;
    }

    private static void AddRegistrations(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<IValidateOptions<RegistrationOptions>, RegistrationOptionsValidator>();
        services.AddOptions<RegistrationOptions>()
            .Bind(configuration.GetSection(RegistrationOptions.Section))
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<SmtpOptions>, SmtpOptionsValidator>();
        services.AddOptions<SmtpOptions>()
            .Bind(configuration.GetSection(SmtpOptions.Section))
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.AddOptions<PasswordHashingOptions>()
            .Bind(configuration.GetSection(PasswordHashingOptions.Section))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddSingleton<IPasswordHashingGate, PasswordHashingGate>();
        services.AddSingleton<IEmailSender, SmtpEmailSender>();
        services.AddSingleton<RegistrationInbox>();
        services.AddSingleton<IRegistrationInbox>(provider => provider.GetRequiredService<RegistrationInbox>());
        services.AddSingleton(provider => new AccountMessages(
            new Uri(provider.GetRequiredService<IOptions<RegistrationOptions>>().Value.PublicOrigin!)));
        services.AddSingleton(provider =>
        {
            var options = provider.GetRequiredService<IOptions<RegistrationOptions>>().Value;

            return new RecipientLimit(new BoundedWindowCounter(
                options.EmailsPerHourPerRecipient,
                TimeSpan.FromHours(1),
                options.TrackedRecipients,
                provider.GetRequiredService<TimeProvider>()));
        });
        services.AddScoped<IPendingRegistrationStore, PendingRegistrationStore>();
        services.AddScoped<RequestRegistration>();
        services.AddScoped<ProcessRegistration>();
        services.AddScoped<ConfirmAccount>();
        services.AddScoped<InviteAdministrator>();
        services.AddHostedService<RegistrationDispatcher>();
        services.AddHostedService<PendingRegistrationCleanup>();
    }
}
