using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace Identity.UnitTests;

public sealed class VersionedFilesTests
{
    private const string VariableMarker =
        @"(?:\$\$?[A-Za-z_]\w*|\$env:[A-Za-z_]\w*|\$\{[A-Za-z_]\w*(?::?\?[^}\r\n]*)?\})(?=[;""'\s]|$)";

    private const string ScriptVariable = @"N'\$\([A-Za-z_]\w*\)'(?=[;,\s]|$)";

    private const string EmptyValue = @"\r?$";

    private static readonly string[] ForbiddenPatterns =
    [
        $@"(?i:Password|\bPwd)\s*=(?![ \t]*(?:{VariableMarker}|{ScriptVariable}|{EmptyValue}))",
        $@"(?i:User\s+ID|\bUID)\s*=(?![ \t]*(?:{VariableMarker}|sa\b|{EmptyValue}))",
        $@"[A-Z0-9]_PASSWORD[ \t]*:(?![ \t]+{VariableMarker})(?=[ \t]+\S)",
        @"(?i:[A-Z]:\\{1,2}Users\b)",
        $@"(?i:\b{Regex.Escape(Environment.MachineName)}\b)"
    ];

    [Fact]
    public void VersionedFiles_DoNotContainCredentialsOrMachineData()
    {
        var violations =
            from file in VersionedFiles()
            let content = File.ReadAllText(Path.Combine(Repository.Root, file))
            from pattern in ForbiddenPatterns
            where Matches(content, pattern)
            select $"{file}: {pattern}";

        Assert.Empty(violations);
    }

    [Fact]
    public void VersionedFiles_DoNotContainSessionKeys()
    {
        var violations = VersionedFiles().Where(file =>
            file.Split('/').Contains("data-protection-keys")
            || Regex.IsMatch(Path.GetFileName(file), @"^key-[0-9a-f-]{36}\.xml$")
            || File.ReadAllText(Path.Combine(Repository.Root, file)).Contains("<master" + "Key", StringComparison.Ordinal));

        Assert.Empty(violations);
    }

    [Theory]
    [InlineData("data-protection-keys/anything.txt")]
    [InlineData("src/key-00000000-0000-0000-0000-000000000000.xml")]
    public void SessionKeyFiles_AreIgnored(string file)
    {
        var start = new ProcessStartInfo("git", ["check-ignore", "--no-index", "-q", file])
        {
            WorkingDirectory = Repository.Root
        };

        using var git = Process.Start(start)!;
        git.WaitForExit();

        Assert.Equal(0, git.ExitCode);
    }

    [Theory]
    [InlineData(".github/workflows/ci.yml")]
    [InlineData("deploy/docker-compose.yml")]
    [InlineData("deploy/sql/criar-banco.sql")]
    [InlineData("deploy/.env.example")]
    [InlineData("docs/plano.md")]
    public void VersionedFiles_CoverEveryFolder(string file) => Assert.Contains(file, VersionedFiles());

    [Fact]
    public void VersionedFiles_SkipIgnoredFiles() =>
        Assert.DoesNotContain(VersionedFiles(), file => file.Split('/').Any(segment => segment is "bin" or "obj"));

    [Theory]
    [InlineData("Password" + "=abc123;")]
    [InlineData("password" + " = abc123")]
    [InlineData("Pwd" + "=abc123")]
    [InlineData("Password" + "=$abc!123")]
    [InlineData("Password" + "=${NAME:-abc123}")]
    [InlineData("MSSQL_SA_PASSWORD" + "=abc123")]
    [InlineData("MSSQL_SA_PASSWORD" + ": abc123")]
    [InlineData("User ID" + "=admin;")]
    [InlineData("PASSWORD" + " = N'abc123',")]
    [InlineData("C:" + @"\Users\someone")]
    public void Patterns_RejectLiteralValues(string content) =>
        Assert.Contains(ForbiddenPatterns, pattern => Matches(content, pattern));

    [Theory]
    [InlineData("Password" + "=$senha;Encrypt=True")]
    [InlineData("Password" + "=${password};")]
    [InlineData("Password" + "=$env:SENHA")]
    [InlineData("SQLCMDPASSWORD" + "=$$MSSQL_SA_PASSWORD sqlcmd")]
    [InlineData("MSSQL_SA_PASSWORD" + "=\r\n")]
    [InlineData("MSSQL_SA_PASSWORD" + ": ${MSSQL_SA_PASSWORD:?defina o valor}")]
    [InlineData("User ID" + "=sa;")]
    [InlineData("PASSWORD" + " = N'$(APP_SECRET)', CHECK_POLICY = ON")]
    public void Patterns_AcceptVariableMarkers(string content) =>
        Assert.DoesNotContain(ForbiddenPatterns, pattern => Matches(content, pattern));

    private static bool Matches(string content, string pattern) =>
        Regex.IsMatch(content, pattern, RegexOptions.Multiline);

    private static string[] VersionedFiles()
    {
        var start = new ProcessStartInfo("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        {
            WorkingDirectory = Repository.Root,
            RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.UTF8
        };

        using var git = Process.Start(start)!;
        var output = git.StandardOutput.ReadToEnd();
        git.WaitForExit();

        Assert.Equal(0, git.ExitCode);

        return [.. output.Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Where(file => File.Exists(Path.Combine(Repository.Root, file)))];
    }
}
