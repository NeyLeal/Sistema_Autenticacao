using System.Text.RegularExpressions;

namespace Identity.UnitTests;

public sealed class VersionedFilesTests
{
    private static readonly string[] SourceFolders = ["src", "tests"];
    private static readonly string[] IgnoredFolders = ["bin", "obj", "TestResults"];

    private static readonly string[] ForbiddenPatterns =
    [
        @"Password\s*=",
        @"\bPwd\s*=",
        @"User\s+ID\s*=",
        @"\bUID\s*=",
        @"[A-Za-z]:\\{1,2}Users\b",
        $@"\b{Regex.Escape(Environment.MachineName)}\b"
    ];

    [Fact]
    public void VersionedFiles_DoNotContainCredentialsOrMachineData()
    {
        var violations =
            from file in VersionedFiles()
            let content = File.ReadAllText(file)
            from pattern in ForbiddenPatterns
            where Regex.IsMatch(content, pattern, RegexOptions.IgnoreCase)
            select $"{Path.GetRelativePath(Repository.Root, file)}: {pattern}";

        Assert.Empty(violations);
    }

    private static IEnumerable<string> VersionedFiles()
    {
        var sources = SourceFolders
            .SelectMany(folder => Directory.EnumerateFiles(Path.Combine(Repository.Root, folder), "*", SearchOption.AllDirectories))
            .Where(file => !Path.GetRelativePath(Repository.Root, file)
                .Split(Path.DirectorySeparatorChar)
                .Any(segment => IgnoredFolders.Contains(segment)));

        return Directory.EnumerateFiles(Repository.Root)
            .Where(file => Path.GetFileName(file) != ".git")
            .Concat(sources);
    }
}
