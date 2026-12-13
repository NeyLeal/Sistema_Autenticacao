using Identity.Application.Accounts;
using Identity.Domain.Accounts;
using Identity.Domain.Organizations;
using Identity.Domain.Passwords;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Accounts;

internal sealed class AccountCreator(
    AuthDbContext database,
    UserManager<Account> users,
    IPasswordHasher<Account> hasher,
    IAccountPasswordPolicy passwords,
    TimeProvider clock)
    : IAccountCreator
{
    private const int DuplicateKeyInUniqueIndex = 2601;
    private const int DuplicateKeyInConstraint = 2627;

    private static readonly Dictionary<string, AccountError> Errors = new(StringComparer.Ordinal)
    {
        [nameof(IdentityErrorDescriber.DuplicateEmail)] = AccountError.EmailUnavailable,
        [nameof(IdentityErrorDescriber.DuplicateUserName)] = AccountError.EmailUnavailable,
        [nameof(IdentityErrorDescriber.InvalidEmail)] = AccountError.InvalidEmail,
        [nameof(IdentityErrorDescriber.InvalidUserName)] = AccountError.InvalidEmail,
        [nameof(PasswordViolation.Required)] = AccountError.PasswordRequired,
        [nameof(PasswordViolation.Malformed)] = AccountError.PasswordMalformed,
        [nameof(PasswordViolation.TooShort)] = AccountError.PasswordTooShort,
        [nameof(PasswordViolation.TooLong)] = AccountError.PasswordTooLong,
        [nameof(PasswordViolation.MissingUppercase)] = AccountError.PasswordMissingUppercase,
        [nameof(PasswordViolation.MissingLowercase)] = AccountError.PasswordMissingLowercase,
        [nameof(PasswordViolation.MissingSpecialCharacter)] = AccountError.PasswordMissingSpecialCharacter,
        [nameof(PasswordViolation.TooCommon)] = AccountError.PasswordTooCommon
    };

    public async Task<AccountCreationResult> CreateAsync(
        string? email,
        string? password,
        CancellationToken cancellationToken)
    {
        if (!EmailAddress.TryNormalize(email, out var address))
        {
            return AccountCreationResult.Failure(AccountError.InvalidEmail);
        }

        var account = Account.CreatePending(address, clock.GetUtcNow());

        return await PersistAsync(
            account,
            () => users.CreateAsync(account, password ?? string.Empty),
            isAdministrator: false,
            claim: null,
            cancellationToken);
    }

    public async Task<AccountCreationResult> CreateConfirmedAsync(
        ConfirmedAccount account,
        Func<CancellationToken, Task<bool>> claim,
        CancellationToken cancellationToken)
    {
        var violations = passwords.Check(account.Password);

        if (violations.Count > 0)
        {
            return AccountCreationResult.Failure([.. violations]);
        }

        var confirmed = Account.CreatePending(account.Email, clock.GetUtcNow());
        confirmed.ConfirmEmail();
        confirmed.PasswordHash = hasher.HashPassword(confirmed, account.Password);

        return await PersistAsync(
            confirmed,
            () => users.CreateAsync(confirmed),
            account.IsAdministrator,
            claim,
            cancellationToken);
    }

    private async Task<AccountCreationResult> PersistAsync(
        Account account,
        Func<Task<IdentityResult>> store,
        bool isAdministrator,
        Func<CancellationToken, Task<bool>>? claim,
        CancellationToken cancellationToken)
    {
        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);

            if (claim is not null && !await claim(cancellationToken))
            {
                return AccountCreationResult.Failure(AccountError.ConfirmationUnavailable);
            }

            var outcome = await store();

            if (!outcome.Succeeded)
            {
                return AccountCreationResult.Failure([.. outcome.Errors.Select(Translate).Distinct()]);
            }

            database.Memberships.Add(new OrganizationMembership(
                account.Id,
                Organization.DefaultId,
                account.CreatedAt,
                isAdministrator));
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return AccountCreationResult.Success(new CreatedAccount(account.Id, account.PersonId));
        }
        catch (DbUpdateException exception) when (IsDuplicateKey(exception))
        {
            database.ChangeTracker.Clear();
            return AccountCreationResult.Failure(AccountError.EmailUnavailable);
        }
        catch
        {
            database.ChangeTracker.Clear();
            throw;
        }
    }

    private static AccountError Translate(IdentityError error) =>
        Errors.GetValueOrDefault(error.Code, AccountError.Rejected);

    private static bool IsDuplicateKey(DbUpdateException exception) =>
        exception.InnerException is SqlException
        {
            Number: DuplicateKeyInUniqueIndex or DuplicateKeyInConstraint
        };
}
