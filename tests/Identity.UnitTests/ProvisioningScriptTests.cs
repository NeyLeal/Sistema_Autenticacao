using System.Diagnostics;

namespace Identity.UnitTests;

public sealed class ProvisioningScriptTests
{
    private const int Refused = 64;
    private const string Valid = "Valida-0123456789-0123456789";
    private const string ClientCall = "SQL_CLIENT_CALLED";
    private const string FakeClient = $$"""() { printf '{{ClientCall}} %s\n' "$*"; exit 0; }""";

    [Theory]
    [InlineData('\'')]
    [InlineData('\n')]
    public void Script_RefusesPasswordWithForbiddenCharacterBeforeCallingTheSqlClient(char forbidden)
    {
        AssertRefused("AUTH_APP_PASSWORD", string.Join(forbidden, Valid, Valid));
    }

    [Theory]
    [InlineData("AUTH_APP_PASSWORD", "")]
    [InlineData("AUTH_DB", "banco]; DROP DATABASE master --")]
    [InlineData("AUTH_DB", "banco'")]
    [InlineData("AUTH_APP_LOGIN", "login com espaco")]
    [InlineData("AUTH_APP_LOGIN", "x'")]
    public void Script_RefusesUnsafeValuesBeforeCallingTheSqlClient(string variable, string value)
    {
        AssertRefused(variable, value);
    }

    [Fact]
    public void Script_WithSafeValues_ReachesTheSqlClient()
    {
        var (code, output, _) = Run("AUTH_APP_PASSWORD", Valid);

        Assert.Equal(0, code);
        Assert.StartsWith($"{ClientCall} /opt/mssql-tools18/bin/sqlcmd ", output, StringComparison.Ordinal);
    }

    private static void AssertRefused(string variable, string value)
    {
        var (code, output, error) = Run(variable, value);

        Assert.Equal(Refused, code);
        Assert.DoesNotContain(ClientCall, output, StringComparison.Ordinal);
        Assert.Contains(variable, error, StringComparison.Ordinal);
    }

    private static (int Code, string Output, string Error) Run(string variable, string value)
    {
        var shell = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Git", "bin", "bash.exe")
            : "bash";
        var start = new ProcessStartInfo(shell, ["deploy/sql/criar-banco.sh"])
        {
            WorkingDirectory = Repository.Root,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        start.Environment["MSSQL_SA_PASSWORD"] = Valid;
        start.Environment["AUTH_APP_PASSWORD"] = Valid;
        start.Environment.Remove("AUTH_DB");
        start.Environment.Remove("AUTH_APP_LOGIN");
        start.Environment[variable] = value;
        start.Environment["BASH_FUNC_exec%%"] = FakeClient;

        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();

        return (process.ExitCode, output.GetAwaiter().GetResult(), error);
    }
}
