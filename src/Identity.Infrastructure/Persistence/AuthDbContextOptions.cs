using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace Identity.Infrastructure.Persistence;

public static class AuthDbContextOptions
{
    public static DbContextOptionsBuilder UseAuthDatabase(
        this DbContextOptionsBuilder options,
        string connectionString) =>
        options
            .UseSqlServer(connectionString, ConfigureHistory)
            .ConfigureWarnings(warnings => warnings.Ignore(CoreEventId.SaveChangesFailed));

    internal static void ConfigureHistory(SqlServerDbContextOptionsBuilder sqlServer) =>
        sqlServer.MigrationsHistoryTable(AuthDbContext.HistoryTable, AuthDbContext.HistorySchema);
}
