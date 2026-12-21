using System.Text.Json;
using Identity.Application.Mfa;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Registrations;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace Identity.Api.Mfa;

internal sealed class PasskeyCeremony(
    IPasskeyHandler<Account> handler,
    UserManager<Account> users,
    TimeProvider clock)
{
    private const string Required = "required";

    public static void AddPasskeys(IServiceCollection services)
    {
        services.AddScoped<IPasskeyHandler<Account>, PasskeyHandler<Account>>();
        services.AddScoped<PasskeyCeremony>();
        services.AddOptions<IdentityPasskeyOptions>()
            .Configure<IOptions<RegistrationOptions>>((passkeys, registration) =>
            {
                var origin = new Uri(registration.Value.PublicOrigin!);
                var authority = origin.GetLeftPart(UriPartial.Authority);
                passkeys.ServerDomain = origin.Host;
                passkeys.UserVerificationRequirement = Required;
                passkeys.ValidateOrigin = context => ValueTask.FromResult(
                    !context.CrossOrigin && string.Equals(context.Origin, authority, StringComparison.Ordinal));
            });
    }

    public Task<PasskeyCreationOptionsResult> BeginRegistrationAsync(HttpContext context, MfaAccount account) =>
        handler.MakeCreationOptionsAsync(
            new PasskeyUserEntity
            {
                Id = account.AccountId.ToString(),
                Name = account.Email,
                DisplayName = account.Email
            },
            context);

    public async Task<PasskeyData?> CompleteRegistrationAsync(
        HttpContext context,
        Guid accountId,
        JsonElement credential,
        string? name,
        string state)
    {
        if (credential.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var result = await handler.PerformAttestationAsync(new PasskeyAttestationContext
        {
            HttpContext = context,
            CredentialJson = credential.GetRawText(),
            AttestationState = state
        });

        return result.Succeeded && result.UserEntity.Id == accountId.ToString()
            ? ToData(result.Passkey, clock.GetUtcNow(), name)
            : null;
    }

    public async Task<PasskeyRequestOptionsResult?> BeginAssertionAsync(HttpContext context, Guid accountId) =>
        await users.FindByIdAsync(accountId.ToString()) is { } user
            ? await handler.MakeRequestOptionsAsync(user, context)
            : null;

    public async Task<PasskeyData?> CompleteAssertionAsync(
        HttpContext context,
        Guid accountId,
        JsonElement credential,
        string state)
    {
        if (credential.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var result = await handler.PerformAssertionAsync(new PasskeyAssertionContext
        {
            HttpContext = context,
            CredentialJson = credential.GetRawText(),
            AssertionState = state
        });

        return result.Succeeded && result.User.Id == accountId
            ? ToData(result.Passkey, result.Passkey.CreatedAt, result.Passkey.Name)
            : null;
    }

    private static PasskeyData ToData(UserPasskeyInfo passkey, DateTimeOffset createdAt, string? name) =>
        new(
            passkey.CredentialId,
            passkey.PublicKey,
            createdAt,
            passkey.SignCount,
            passkey.Transports ?? [],
            passkey.IsUserVerified,
            passkey.IsBackupEligible,
            passkey.IsBackedUp,
            passkey.AttestationObject,
            passkey.ClientDataJson,
            name);
}
