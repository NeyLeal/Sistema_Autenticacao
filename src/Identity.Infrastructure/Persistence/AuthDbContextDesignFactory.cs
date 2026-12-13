using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Identity.Infrastructure.Persistence;

public sealed class AuthDbContextDesignFactory : IDesignTimeDbContextFactory<AuthDbContext>
{
    public const string AdministrativeConnectionVariable = "ConnectionStrings__IdentityAdmin";

    public AuthDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable(AdministrativeConnectionVariable);
        var options = new DbContextOptionsBuilder<AuthDbContext>();

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            options.UseSqlServer(AuthDbContextOptions.ConfigureHistory);
        }
        else
        {
            options.UseAuthDatabase(connectionString);
        }

        return new AuthDbContext(options.Options);
    }
}
