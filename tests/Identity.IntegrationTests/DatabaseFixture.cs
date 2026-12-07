using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Identity.Infrastructure.Persistence;
using Identity.UnitTests;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Identity.IntegrationTests;

public sealed class DatabaseFixture : IAsyncLifetime
{
    private const string ComposeServer = "127.0.0.1,14333";

    private readonly string _databaseName = $"AuthTests_{Guid.NewGuid():N}";
    private readonly string _loginName = $"auth_tests_{Guid.NewGuid():N}";
    private readonly string _loginSecret = $"Test-{Convert.ToHexString(RandomNumberGenerator.GetBytes(24))}-a1";

    private string _serverConnectionString = string.Empty;

    public string LoginName => _loginName;

    public string AdministrativeConnectionString => new SqlConnectionStringBuilder(_serverConnectionString)
    {
        InitialCatalog = _databaseName
    }.ConnectionString;

    public string ApplicationConnectionString
    {
        get
        {
            var builder = new SqlConnectionStringBuilder(AdministrativeConnectionString)
            {
                IntegratedSecurity = false,
                UserID = _loginName
            };
            builder["Password"] = _loginSecret;

            return builder.ConnectionString;
        }
    }

    public async ValueTask InitializeAsync()
    {
        _serverConnectionString = ResolveServerConnectionString();
        await RunSetupScriptAsync();

        await using var context = CreateAdministrativeContext();
        await context.Database.MigrateAsync();
    }

    public async ValueTask DisposeAsync()
    {
        SqlConnection.ClearAllPools();

        await ExecuteOnServerAsync(
            $"""
            IF DB_ID(N'{_databaseName}') IS NOT NULL
            BEGIN
                ALTER DATABASE [{_databaseName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
                DROP DATABASE [{_databaseName}];
            END
            """,
            $"USE [msdb]; DROP USER IF EXISTS [{_loginName}];",
            $"IF SUSER_ID(N'{_loginName}') IS NOT NULL DROP LOGIN [{_loginName}];");
    }

    public AuthDbContext CreateAdministrativeContext()
    {
        var options = new DbContextOptionsBuilder<AuthDbContext>();
        options.UseAuthDatabase(AdministrativeConnectionString);

        return new AuthDbContext(options.Options);
    }

    private Task RunSetupScriptAsync()
    {
        var script = File.ReadAllText(Path.Combine(Repository.Root, "deploy", "sql", "criar-banco.sql"))
            .Replace("$(AUTH_DB)", _databaseName, StringComparison.Ordinal)
            .Replace("$(AUTH_APP_LOGIN)", _loginName, StringComparison.Ordinal)
            .Replace("$(AUTH_APP_PASSWORD)", _loginSecret, StringComparison.Ordinal);
        var batches = Regex.Split(script, @"^GO\r?$", RegexOptions.Multiline)
            .Select(batch => Regex.Replace(batch, @"^:.*$", string.Empty, RegexOptions.Multiline))
            .Where(batch => !string.IsNullOrWhiteSpace(batch));

        return ExecuteOnServerAsync([.. batches]);
    }

    private async Task ExecuteOnServerAsync(params string[] batches)
    {
        await using var connection = new SqlConnection(
            new SqlConnectionStringBuilder(_serverConnectionString) { Pooling = false }.ConnectionString);
        await connection.OpenAsync();

        foreach (var batch in batches)
        {
            await using var command = connection.CreateCommand();
            command.CommandText = batch;
            await command.ExecuteNonQueryAsync();
        }
    }

    private static string ResolveServerConnectionString()
    {
        var configured = Environment.GetEnvironmentVariable(AuthDbContextDesignFactory.AdministrativeConnectionVariable);
        var builder = string.IsNullOrWhiteSpace(configured)
            ? ComposeConnection()
            : new SqlConnectionStringBuilder(configured);
        builder.InitialCatalog = "master";

        return builder.ConnectionString;
    }

    private static SqlConnectionStringBuilder ComposeConnection()
    {
        const string Key = "MSSQL_SA_PASSWORD";
        var file = Path.Combine(Repository.Root, "deploy", ".env");
        var line = File.Exists(file)
            ? File.ReadLines(file).FirstOrDefault(entry => entry.StartsWith($"{Key}=", StringComparison.Ordinal))
            : null;

        if (line is null)
        {
            throw new InvalidOperationException(
                $"Defina {AuthDbContextDesignFactory.AdministrativeConnectionVariable} ou suba o Compose com deploy/.env.");
        }

        var builder = new SqlConnectionStringBuilder
        {
            DataSource = ComposeServer,
            UserID = "sa",
            TrustServerCertificate = true
        };
        builder["Password"] = line[(Key.Length + 1)..];

        return builder;
    }
}
