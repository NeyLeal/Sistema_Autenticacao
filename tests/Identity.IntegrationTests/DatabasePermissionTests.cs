using Microsoft.Data.SqlClient;

namespace Identity.IntegrationTests;

public sealed class DatabasePermissionTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private const string OrganizationRow =
        "(NEWID(), N'Temporária', SYSUTCDATETIME())";

    [Fact]
    public async Task ApplicationLogin_ReadsAndWritesTheApplicationTables()
    {
        var affected = await ScalarAsync(
            database.ApplicationConnectionString,
            $"""
            INSERT INTO auth.Organizations (Id, Name, CreatedAt) VALUES {OrganizationRow};
            UPDATE auth.Organizations SET Name = N'Renomeada' WHERE Name = N'Temporária';
            DELETE FROM auth.Organizations WHERE Name = N'Renomeada';
            SELECT COUNT(*) FROM auth.Organizations;
            """);

        Assert.Equal(1, affected);
    }

    [Theory]
    [InlineData("CREATE TABLE auth.Intruder (Id int)")]
    [InlineData("INSERT INTO auth.MfaRecoveries (AccountId, TokenHash, IssuedAt, ExpiresAt, CorrelationId) VALUES (NEWID(), 0x00, SYSUTCDATETIME(), SYSUTCDATETIME(), NEWID())")]
    [InlineData("UPDATE auth.MfaRecoveries SET TokenHash = 0x00")]
    [InlineData("UPDATE auth.MfaRecoveries SET ExpiresAt = SYSUTCDATETIME()")]
    [InlineData("CREATE TABLE dbo.Intruder (Id int)")]
    [InlineData("ALTER TABLE auth.Accounts ADD Intruder int")]
    [InlineData("DROP TABLE auth.AccountClaims")]
    [InlineData("TRUNCATE TABLE auth.AccountClaims")]
    [InlineData("SELECT COUNT(*) FROM dbo.__EFMigrationsHistory")]
    [InlineData("INSERT INTO dbo.__EFMigrationsHistory VALUES (N'x', N'x')")]
    [InlineData("CREATE DATABASE Intruder")]
    [InlineData("UPDATE audit.AccessAuditEvents SET Result = 0")]
    [InlineData("DELETE FROM audit.AccessAuditEvents")]
    [InlineData("TRUNCATE TABLE audit.AccessAuditEvents")]
    [InlineData("DROP PROCEDURE audit.DeleteExpiredMfaAuditEvents")]
    [InlineData("DELETE FROM audit.MfaAuditEvents")]
    [InlineData("DROP PROCEDURE audit.DeleteExpiredAccessAuditEvents")]
    [InlineData("ALTER PROCEDURE audit.DeleteExpiredAccessAuditEvents AS DELETE FROM audit.AccessAuditEvents")]
    [InlineData("CREATE PROCEDURE audit.Intruder AS DELETE FROM audit.AccessAuditEvents")]
    [InlineData("CREATE TABLE audit.Intruder (Id int)")]
    [InlineData("USE msdb")]
    [InlineData("USE master; CREATE TABLE dbo.Intruder (Id int)")]
    public async Task ApplicationLogin_IsDeniedOutsideItsTables(string statement) =>
        await Assert.ThrowsAsync<SqlException>(() => ScalarAsync(database.ApplicationConnectionString, statement));

    [Fact]
    public async Task Provisioning_RunAgain_RemovesTheAuditDeletionGrantedBefore()
    {
        await ScalarAsync(
            database.AdministrativeConnectionString,
            $"GRANT DELETE ON SCHEMA::[audit] TO [{database.LoginName}]");

        await database.RunSetupScriptAsync();

        await Assert.ThrowsAsync<SqlException>(
            () => ScalarAsync(database.ApplicationConnectionString, "DELETE FROM audit.AccessAuditEvents"));
    }

    [Fact]
    public async Task ApplicationLogin_HasNoPrivilegedRoleAndKeepsThePasswordPolicy()
    {
        var privileges = await ScalarAsync(
            database.ApplicationConnectionString,
            """
            SELECT IS_SRVROLEMEMBER('sysadmin') + IS_ROLEMEMBER('db_owner') + IS_ROLEMEMBER('db_ddladmin')
                + HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER')
                + HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'CONTROL')
            """);
        var policy = await ScalarAsync(
            database.AdministrativeConnectionString,
            $"SELECT CAST(is_policy_checked AS int) FROM sys.sql_logins WHERE name = N'{database.LoginName}'");

        Assert.Equal(0, privileges);
        Assert.Equal(1, policy);
    }

    private static async Task<object?> ScalarAsync(string connectionString, string statement)
    {
        await using var connection = new SqlConnection(
            new SqlConnectionStringBuilder(connectionString) { Pooling = false }.ConnectionString);
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = statement;

        return await command.ExecuteScalarAsync(TestContext.Current.CancellationToken);
    }
}
