using System.Data;
using Identity.Application.Oidc;
using Microsoft.Data.SqlClient;

namespace Identity.Infrastructure.Oidc;

internal sealed class OidcKeyGate : IOidcKeyGate
{
    public const string Acquire =
        """
        DECLARE @result int;
        EXEC @result = sp_getapplock
            @Resource = N'auth.oidc-keys',
            @LockMode = @mode,
            @LockOwner = N'Transaction',
            @LockTimeout = @timeout;
        IF @result < 0 THROW 51000, N'oidc_key_lock_timeout', 1;
        """;

    private const string PoolSuffix = " (chaves OIDC)";

    private static readonly TimeSpan SharedWait = TimeSpan.FromSeconds(15);

    private readonly string _connectionString;

    public OidcKeyGate(string connectionString)
    {
        var builder = new SqlConnectionStringBuilder(connectionString);
        builder.ApplicationName += PoolSuffix;
        _connectionString = builder.ConnectionString;
    }

    public static SqlParameter[] Parameters(string mode, TimeSpan timeout) =>
    [
        new("@mode", SqlDbType.NVarChar, 32) { Value = mode },
        new("@timeout", SqlDbType.Int) { Value = (int)timeout.TotalMilliseconds }
    ];

    public async Task<IAsyncDisposable> EnterAsync(CancellationToken cancellationToken)
    {
        var connection = new SqlConnection(_connectionString);

        try
        {
            await connection.OpenAsync(cancellationToken);
            var transaction = (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);
            await using var command = new SqlCommand(Acquire, connection, transaction);
            command.Parameters.AddRange(Parameters("Shared", SharedWait));
            await command.ExecuteNonQueryAsync(cancellationToken);

            return new Lease(connection, transaction);
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private sealed class Lease(SqlConnection connection, SqlTransaction transaction) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            await transaction.DisposeAsync();
            await connection.DisposeAsync();
        }
    }
}
