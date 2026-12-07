using Identity.Application.Accounts;
using Identity.Domain.Accounts;
using Identity.Domain.Organizations;
using Identity.Domain.Passwords;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Accounts;

internal sealed class AccountCreator(AuthDbContext database, UserManager<Account> users, TimeProvider clock)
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

        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            var outcome = await users.CreateAsync(account, password ?? string.Empty);

            if (!outcome.Succeeded)
            {
                return AccountCreationResult.Failure([.. outcome.Errors.Select(Translate).Distinct()]);
            }

            database.Memberships.Add(new OrganizationMembership(account.Id, Organization.DefaultId, account.CreatedAt));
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
