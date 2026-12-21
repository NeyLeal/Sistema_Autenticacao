using Identity.Application.AccessControl;
using Identity.Application.Accounts;
using Identity.Application.Email;
using Identity.Application.Limits;
using Identity.Application.Mfa;
using Identity.Application.Oidc;
using Identity.Application.Recovery;
using Identity.Application.Registrations;
using Identity.Application.Sessions;
using Identity.Infrastructure.AccessControl;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Email;
using Identity.Infrastructure.Maintenance;
using Identity.Infrastructure.Mfa;
using Identity.Infrastructure.Oidc;
using Identity.Infrastructure.Passwords;
using Identity.Infrastructure.Persistence;
using Identity.Infrastructure.Recovery;
using Identity.Infrastructure.Registrations;
using Identity.Infrastructure.Sessions;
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
        services.AddSessions();
        services.AddSecondFactors(configuration);
        services.AddPasswordRecovery();
        services.AddOidcStorage();
        services.AddAccessControl();
        services.AddSingleton<IOidcKeyGate>(new OidcKeyGate(connectionString));
        services.AddHostedService<ExpiredRecordsCleanup>();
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

    public static IServiceCollection AddOidcStorage(this IServiceCollection services)
    {
        services.AddOpenIddict()
            .AddCore(core => core
                .UseEntityFrameworkCore()
                .UseDbContext<AuthDbContext>()
                .ReplaceDefaultEntities<Guid>())
            .AddCore(core => core.DisableEntityCaching());
        services.AddScoped<IOidcAccounts, OidcAccounts>();
        services.AddScoped<IClientStore, ClientStore>();
        services.AddScoped<IOidcKeyStore, OidcKeyStore>();
        services.AddScoped<IOidcRevocation, OidcRevocation>();

        return services;
    }

    private static void AddAccessControl(this IServiceCollection services)
    {
        services.AddScoped<IAccessStore, AccessStore>();
        services.AddScoped<ManageAccess>();
        services.AddScoped<DecideAccess>();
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
        services.AddSingleton(CreateRecipientLimit);
        services.AddScoped<IPendingRegistrationStore, PendingRegistrationStore>();
        services.AddScoped<RequestRegistration>();
        services.AddScoped<ProcessRegistration>();
        services.AddScoped<ConfirmAccount>();
        services.AddScoped<InviteAdministrator>();
        services.AddHostedService<RegistrationDispatcher>();
    }

    private static void AddSessions(this IServiceCollection services)
    {
        services.AddSingleton(DecoyPasswordHash.Create());
        services.AddScoped<IPasswordVerifier, PasswordVerifier>();
        services.AddScoped<ISignInStore, SignInStore>();
        services.AddScoped<ISessionStore, SessionStore>();
        services.AddScoped<SignIn>();
    }

    private static void AddSecondFactors(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<IValidateOptions<MfaOptions>, MfaOptionsValidator>();
        services.AddOptions<MfaOptions>()
            .Bind(configuration.GetSection(MfaOptions.Section))
            .ValidateOnStart();
        services.AddSingleton<ITotpSecretProtector, TotpSecretProtector>();
        services.AddScoped<IMfaStore, MfaStore>();
        services.AddSingleton<IMfaAuditDiagnostics, MfaAuditDiagnostics>();
        services.AddScoped<PendingSignIn>();
        services.AddScoped<FactorEnrollment>();
        services.AddScoped<FactorManagement>();
        services.AddScoped<OperationalRecovery>();
    }

    private static void AddPasswordRecovery(this IServiceCollection services)
    {
        services.AddSingleton<RecoveryInbox>();
        services.AddSingleton<IRecoveryInbox>(provider => provider.GetRequiredService<RecoveryInbox>());
        services.AddScoped<IPasswordResetStore, PasswordResetStore>();
        services.AddScoped<RequestPasswordRecovery>();
        services.AddScoped<ResetPassword>();
        services.AddSingleton(provider => new RecoveryRecipientLimit(CreateRecipientLimit(provider)));
        services.AddScoped(provider => ActivatorUtilities.CreateInstance<ProcessRecoveryMail>(
            provider,
            provider.GetRequiredService<RecoveryRecipientLimit>().Limit));
        services.AddHostedService<RecoveryDispatcher>();
    }

    private static RecipientLimit CreateRecipientLimit(IServiceProvider provider)
    {
        var options = provider.GetRequiredService<IOptions<RegistrationOptions>>().Value;

        return new RecipientLimit(new BoundedWindowCounter(
            options.EmailsPerHourPerRecipient,
            TimeSpan.FromHours(1),
            options.TrackedRecipients,
            provider.GetRequiredService<TimeProvider>()));
    }

    private sealed record RecoveryRecipientLimit(RecipientLimit Limit);
}
