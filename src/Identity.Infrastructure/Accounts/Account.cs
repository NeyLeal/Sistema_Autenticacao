using Identity.Domain.Accounts;
using Microsoft.AspNetCore.Identity;

namespace Identity.Infrastructure.Accounts;

public sealed class Account : IdentityUser<Guid>
{
    private Account()
    {
    }

    public Guid PersonId { get; private set; }

    public AccountStatus Status { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public void ConfirmEmail()
    {
        EmailConfirmed = true;
        Status = AccountStatus.Active;
    }

    public static Account CreatePending(string email, DateTimeOffset createdAt) => new()
    {
        Id = Guid.CreateVersion7(createdAt),
        PersonId = Guid.CreateVersion7(createdAt),
        UserName = email,
        Email = email,
        EmailConfirmed = false,
        LockoutEnabled = true,
        Status = AccountStatus.Pending,
        CreatedAt = createdAt
    };
}
