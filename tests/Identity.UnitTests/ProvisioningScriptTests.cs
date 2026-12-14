using System.Diagnostics;

namespace Identity.UnitTests;

public sealed class ProvisioningScriptTests
{
    private const int Refused = 64;
    private const string Valid = "Valida-0123456789-0123456789";

    [Theory]
    [InlineData("AUTH_APP_PASSWORD", "Valida-0123456789'-0123456789")]
    [InlineData("AUTH_APP_PASSWORD", "Valida-0123456789\n-0123456789")]
    [InlineData("AUTH_APP_PASSWORD", "")]
    [InlineData("AUTH_DB", "banco]; DROP DATABASE master --")]
    [InlineData("AUTH_DB", "banco'")]
    [InlineData("AUTH_APP_LOGIN", "login com espaco")]
    [InlineData("AUTH_APP_LOGIN", "x'")]
    public void Script_RefusesUnsafeValuesBeforeCallingTheSqlClient(string variable, string value)
    {
        var (code, error) = Run(variable, value);

        Assert.Equal(Refused, code);
        Assert.Contains(variable, error, StringComparison.Ordinal);
    }

    [Fact]
    public void Script_WithSafeValues_ReachesTheSqlClient()
    {
        var (code, _) = Run("AUTH_APP_PASSWORD", Valid);

        Assert.NotEqual(Refused, code);
    }

    private static (int Code, string Error) Run(string variable, string value)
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

        using var process = Process.Start(start)!;
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();

        return (process.ExitCode, error);
    }
}
